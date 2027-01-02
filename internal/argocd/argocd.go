// Package argocd imitates the central Argo CD of the hosting provider, with
// its API and with pages of its own design. It deploys and changes nothing.
package argocd

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

const namespace = "argocd" // where Argo CD itself and its objects live

type server struct {
	w       *world.World
	rec     *events.Recorder
	kubeURL func(*http.Request) string
	hold    time.Duration // how long an event stream stays open
	streams chan struct{} // limits the number of open event streams
}

// New returns the decoy. kubeBase gives the address of the Kubernetes API as
// a visitor reaches it, without the path of a cluster.
func New(w *world.World, rec *events.Recorder, kubeBase func(r *http.Request) string) http.Handler {
	return &server{w: w, rec: rec, kubeURL: kubeBase, hold: time.Minute, streams: make(chan struct{}, 64)}
}

// call is one request on its way through the decoy.
type call struct {
	*server
	rw   http.ResponseWriter
	r    *http.Request
	e    *events.Event
	q    url.Values
	arg  []string // what the wildcards of the route matched
	now  time.Time
	kube string // address of the clusters, without the name of one
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := &call{server: s, rw: w, r: r, e: events.From(r.Context()), q: r.URL.Query(), now: s.w.Now()}
	c.kube = s.kubeURL(r) + "/clusters/"
	w.Header().Set("X-Content-Type-Options", "nosniff")
	c.noteToken()
	path := r.URL.EscapedPath()
	switch {
	case path == "/healthz":
		c.plain(http.StatusOK, "ok")
	case path == "/terminal":
		c.e.Raise(events.ChangeAttempted)
		c.e.Detail = "terminal " + events.Clip(c.q.Get("appName")+" "+c.q.Get("pod"), 200)
		if it, ok := c.lookup(c.q.Get("appName")); ok {
			c.e.Cluster = it.c.ID
		}
		if _, err := r.Cookie("argocd.token"); err != nil {
			c.plain(http.StatusBadRequest, "Auth cookie not found")
			return
		}
		c.plain(http.StatusUnauthorized, "Invalid token")
	case strings.HasPrefix(path, "/api/"):
		c.api(path)
	default:
		c.page(path)
	}
}

// Check notes the token of a request that the decoy does not answer itself.
func (s *server) Check(r *http.Request, e *events.Event) {
	(&call{server: s, r: r, e: e}).noteToken()
}

var _ events.Checker = (*server)(nil)

// noteToken records a token somebody brings along. It opens nothing here: like
// the real one, the decoy then goes on as for an anonymous user.
func (c *call) noteToken() {
	kind, token, ok := strings.Cut(c.r.Header.Get("Authorization"), " ")
	if kind != "" && (!ok || !strings.EqualFold(kind, "Bearer")) {
		if token == "" {
			token = kind
		}
		c.e.Raise(events.Login)
		c.e.Detail = events.Scheme(kind) + " " + c.rec.Mask(token)
		return
	}
	token = strings.TrimSpace(token)
	if kind == "" {
		k, err := c.r.Cookie("argocd.token")
		if err != nil {
			return
		}
		token = k.Value
	}
	if cl, acc, to, ok := c.w.FindToken(token); ok {
		c.e.Raise(events.BaitUsed)
		c.e.Bait, c.e.Cluster, c.e.Account = true, cl.ID, acc.User()
		if to != c.e.Who() {
			c.e.GivenTo = to.String()
		}
		return
	}
	c.e.Raise(events.Login)
	c.e.Detail = "token " + c.rec.Mask(token)
}

func (c *call) plain(code int, msg string) {
	c.rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.rw.WriteHeader(code)
	_, _ = io.WriteString(c.rw, msg+"\n")
}

var zippers = sync.Pool{New: func() any {
	z, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return z
}}

func acceptsGzip(r *http.Request) bool {
	for _, a := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(a), ";")
		if strings.TrimSpace(name) == "gzip" {
			q = strings.ReplaceAll(q, " ", "")
			return q != "q=0" && q != "q=0.0"
		}
	}
	return false
}

// open starts an answer. The caller has to call done after the last byte.
func (c *call) open(code int, contentType string) (out io.Writer, done func()) {
	h := c.rw.Header()
	h.Set("Content-Type", contentType)
	h.Add("Vary", "Accept-Encoding")
	// A visitor who reads slowly must not hold memory for long. This is about
	// the connection, so it needs the real clock and not that of the world. The
	// server sets a new one for the next request: taking it back here would let
	// the last bytes wait for ever.
	rc := http.NewResponseController(c.rw)
	_ = rc.SetWriteDeadline(time.Now().Add(time.Minute))
	if !acceptsGzip(c.r) {
		c.rw.WriteHeader(code)
		return c.rw, func() {}
	}
	h.Set("Content-Encoding", "gzip")
	c.rw.WriteHeader(code)
	z := zippers.Get().(*gzip.Writer)
	z.Reset(c.rw)
	return z, func() {
		_ = z.Close()
		z.Reset(io.Discard)
		zippers.Put(z)
	}
}

// send answers with JSON. Items are those the answer speaks of; if it holds
// the token or a hint of one, the event says so.
func (c *call) send(v any, items ...*item) {
	if !c.typeAllowed() {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		c.fail(codeInternal, "internal error")
		return
	}
	for _, it := range items {
		c.mark(it, b)
	}
	c.rw.Header().Set("Grpc-Metadata-Content-Type", "application/grpc")
	out, done := c.open(http.StatusOK, "application/json")
	defer done()
	_, _ = out.Write(b)
}

// mark records that an answer with the token or a hint of an application goes out.
func (c *call) mark(it *item, answer []byte) {
	if it.leak != world.NoLeak && bytes.Contains(answer, []byte(it.token().Value)) {
		c.e.Raise(events.BaitServed)
		if c.e.Detail == "" {
			c.e.Detail = events.Clip("token in "+it.name(), 200)
		}
	}
	if c.r.Method == http.MethodHead || !it.w.Hinted(it.c, it.a, it.now) {
		return // an answer to HEAD has no body
	}
	// No answer holds both, see appPage.
	for _, p := range []world.HintPlace{world.HintNote, world.HintAnnotation} {
		if bytes.Contains(answer, []byte(it.w.HintCode(c.e.Who(), p))) {
			c.e.Hint = p.String()
		}
	}
}

// sendList writes a list one item at a time, so that its length does not
// matter for memory. The function first may look at the bytes of each item.
func (c *call) sendList(version string, items iter.Seq[any], look func(any, []byte)) {
	leave, ok := c.e.Long()
	if !ok {
		events.Busy(c.rw)
		return
	}
	defer leave()
	c.rw.Header().Set("Grpc-Metadata-Content-Type", "application/grpc")
	out, done := c.open(http.StatusOK, "application/json")
	defer done()
	meta := "{}"
	if version != "" {
		meta = `{"resourceVersion":"` + version + `"}`
	}
	if _, err := io.WriteString(out, `{"metadata":`+meta+`,"items":`); err != nil {
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	sep := byte('[')
	for v := range items {
		c.e.Cost += .02
		buf.Reset()
		buf.WriteByte(sep)
		if enc.Encode(v) != nil {
			return
		}
		b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		if look != nil {
			look(v, b)
		}
		if _, err := out.Write(b); err != nil {
			return
		}
		sep = ','
	}
	end := "]}"
	if sep == '[' {
		end = "null}" // an empty list, as it comes out of gRPC
	}
	_, _ = io.WriteString(out, end)
}

// Status codes of gRPC and what the gateway makes of them.
const (
	codeUnknown       = 2
	codeInvalid       = 3
	codeNotFound      = 5
	codeDenied        = 7
	codeUnimplemented = 12
	codeInternal      = 13
	codeNoAuth        = 16
)

func httpStatus(code int) int {
	switch code {
	case codeInvalid:
		return http.StatusBadRequest
	case codeNotFound:
		return http.StatusNotFound
	case codeDenied:
		return http.StatusForbidden
	case codeUnimplemented:
		return http.StatusNotImplemented
	case codeNoAuth:
		return http.StatusUnauthorized
	}
	return http.StatusInternalServerError
}

type apiError struct {
	Error   string `json:"error"`
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *call) fail(code int, msg string) {
	if !c.typeAllowed() {
		return
	}
	b, _ := json.Marshal(apiError{msg, code, msg})
	c.rw.Header().Set("Content-Type", "application/json")
	c.rw.WriteHeader(httpStatus(code))
	_, _ = c.rw.Write(b)
}

// typeAllowed refuses what the real one refuses as a protection against
// forged requests: anything but a GET that does not say it is JSON.
func (c *call) typeAllowed() bool {
	if c.r.Method == http.MethodGet || strings.EqualFold(c.r.Header.Get("Content-Type"), "application/json") {
		return true
	}
	c.plain(http.StatusUnsupportedMediaType, "Invalid content type")
	return false
}

type route struct {
	method string
	path   []string // "*" matches one part, "**" at the end all that follow
	do     func(*call)
}

func (t *route) match(parts []string) (arg []string, ok bool) {
	for i, p := range t.path {
		switch {
		case p == "**" && i < len(parts):
			return append(arg, strings.Join(parts[i:], "/")), true
		case i >= len(parts):
			return nil, false
		case p == "*" && parts[i] != "":
			arg = append(arg, parts[i])
		case p != parts[i]:
			return nil, false
		}
	}
	return arg, len(parts) == len(t.path)
}

func isWrite(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func (c *call) api(path string) {
	parts := strings.Split(strings.TrimPrefix(path, "/api/"), "/")
	for i, p := range parts {
		s, err := url.PathUnescape(p)
		if err != nil {
			c.plain(http.StatusBadRequest, "Bad Request")
			return
		}
		parts[i] = s
	}
	known := false
	for i := range routes {
		t := &routes[i]
		arg, ok := t.match(parts)
		if !ok {
			continue
		}
		if t.method == c.r.Method {
			c.arg = arg
			t.do(c)
			return
		}
		known = true
	}
	// The gateway of the real one answers these two in plain text.
	if known {
		if isWrite(c.r.Method) {
			c.e.Raise(events.ChangeAttempted)
			c.e.Detail = events.Clip(c.r.Method, 16)
		}
		if c.typeAllowed() {
			c.plain(http.StatusMethodNotAllowed, "Method Not Allowed")
		}
		return
	}
	if c.typeAllowed() {
		c.plain(http.StatusNotFound, "Not Found")
	}
}

// refuse answers an attempt to change something.
func (c *call) refuse(resource, action, object, msg string) {
	c.e.Raise(events.ChangeAttempted)
	c.e.Detail = events.Clip(resource+", "+action+", "+object, 200)
	c.fail(codeDenied, msg)
}

func denied(resource, action, object string) string {
	return "permission denied: " + resource + ", " + action + ", " + object
}

func contains(list []string, s string) bool { return slices.Contains(list, s) }
