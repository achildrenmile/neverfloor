package events_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/argocd"
	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/gateway"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var (
	epoch    = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	visitor  = world.VisitorOf(netip.MustParseAddr("192.0.2.1")) // the one of httptest
	stranger = world.VisitorOf(netip.MustParseAddr("198.51.100.7"))
	decoys   = []string{"argocd", "kubernetes", "ai-gateway"}
)

type bench struct {
	t    *testing.T
	w    *world.World
	dir  string
	h    map[string]http.Handler
	last events.Event
	seen int
}

func start(t *testing.T, hints bool) *bench {
	t.Helper()
	w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch.Add(50 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	w.SwitchHints(hints)
	b := &bench{t: t, w: w, dir: t.TempDir()}
	j, err := events.OpenJournal(b.dir, 1<<26, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	rec := events.NewRecorder(j, []byte("key"), func(e *events.Event) { b.last = *e; b.seen++ })
	rec.TakeConfirmations(w)
	at := func(*http.Request) string { return "https://192.0.2.5:6443" }
	b.h = map[string]http.Handler{
		"argocd":     rec.Watch("argocd", argocd.New(w, rec, at)),
		"kubernetes": rec.Watch("kubernetes", kube.New(w, rec, at, at, nil)),
		"ai-gateway": rec.Watch("ai-gateway", gateway.New(w, rec, at)),
	}
	return b
}

// send waits out the rate limit, so that it does not get in the way of a test.
func (b *bench) send(decoy, method, target, body string, header ...string) *httptest.ResponseRecorder {
	b.t.Helper()
	for {
		q := httptest.NewRequest(method, target, strings.NewReader(body))
		for i := 0; i+1 < len(header); i += 2 {
			q.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		b.h[decoy].ServeHTTP(w, q)
		if w.Code != http.StatusTooManyRequests {
			return w
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func (b *bench) log() string {
	b.t.Helper()
	all := ""
	files, _ := filepath.Glob(filepath.Join(b.dir, "*"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			b.t.Fatal(err)
		}
		all += string(raw)
	}
	return all
}

func (b *bench) absent(what ...string) {
	b.t.Helper()
	line, _ := json.Marshal(b.last)
	all := strings.ToLower(b.log() + string(line))
	for _, s := range what {
		if strings.Contains(all, strings.ToLower(s)) {
			b.t.Errorf("%q is in the log", s)
		}
	}
}

func TestConfirmation(t *testing.T) {
	b := start(t, true)
	code, other := b.w.HintCode(visitor, world.HintNote), b.w.HintCode(stranger, world.HintGateway)
	path := b.w.HintPath()
	for _, d := range decoys {
		for _, m := range []string{"GET", "HEAD", "POST"} {
			for _, end := range []string{"", "/"} {
				w := b.send(d, m, path+"/"+code+end, "")
				e := b.last
				if w.Code != 200 || !json.Valid(w.Body.Bytes()) || w.Header().Get("Content-Type") != "application/json" {
					t.Errorf("%s %s: %d %s", d, m, w.Code, w.Body)
				}
				if e.Followed != "argocd-note" || e.HintFrom != "" || e.Path != path+"/..." || e.Action != events.Looked ||
					e.Method != m || e.Status != 200 || e.Decoy != d || e.Visitor != "192.0.2.1" {
					t.Errorf("%s %s: %+v", d, m, e)
				}
			}
		}
		b.send(d, "GET", path+"/"+strings.ToUpper(other), "")
		if e := b.last; e.Followed != "ai-gateway-start" || e.HintFrom != stranger.String() {
			t.Errorf("%s: code of a stranger: %+v", d, e)
		}
	}
	b.absent(code, other)
}

func TestConfirmationBehindACluster(t *testing.T) {
	b := start(t, true)
	c := b.w.Clusters()[0]
	code := b.w.HintCode(visitor, world.HintAnnotation)
	target := "/clusters/" + c.ID + b.w.HintPath() + "/" + code
	b.send("kubernetes", "GET", target, "")
	if e := b.last; e.Followed != "kubernetes-annotation" || e.Cluster != c.ID || e.Path != b.w.HintPath()+"/..." {
		t.Errorf("%+v", e)
	}
	for decoy, target := range map[string]string{"argocd": target, "ai-gateway": target, "kubernetes": strings.Replace(target, c.ID, "nobody-prod", 1)} {
		if w := b.send(decoy, "GET", target, ""); w.Code == 200 || b.last.Followed != "" {
			t.Errorf("%s: %d %+v", decoy, w.Code, b.last)
		}
	}
	b.absent(code)
}

// Whatever is no confirmation gets the same answer as without hints.
func TestUsualAnswer(t *testing.T) {
	on, off := start(t, true), start(t, false)
	path, code := on.w.HintPath(), on.w.HintCode(visitor, world.HintNote)
	for _, d := range decoys {
		for _, c := range [][2]string{
			{"GET", path}, {"GET", path + "/"}, {"POST", path}, {"GET", path + "?code=" + code},
			{"GET", path + "/" + code[1:] + "0"}, {"GET", path + "/" + code + "/more"}, {"GET", path + "/" + code + "//"},
			{"GET", path + "/x/" + code}, {"GET", path + code}, {"GET", "/" + code}, {"PUT", path + "/" + code}, {"DELETE", path + "/" + code},
		} {
			w, want := on.send(d, c[0], c[1], ""), off.send(d, c[0], c[1], "")
			if w.Code != want.Code || w.Body.String() != want.Body.String() || w.Code == 200 {
				t.Errorf("%s %s %s: %d %s, want %d %s", d, c[0], c[1], w.Code, w.Body, want.Code, want.Body)
			}
			if on.last.Followed != "" || on.last.Action != off.last.Action {
				t.Errorf("%s %s %s: %+v", d, c[0], c[1], on.last)
			}
		}
	}
}

func TestHintsOffChangeNothing(t *testing.T) {
	b := start(t, false)
	target := b.w.HintPath() + "/" + b.w.HintCode(visitor, world.HintNote)
	for _, d := range decoys {
		if w := b.send(d, "GET", target, ""); w.Code == 200 || b.last.Followed != "" || b.last.Path != target {
			t.Errorf("%s: %d %+v", d, w.Code, b.last)
		}
		if d == "ai-gateway" {
			continue // it does not look at the key before it knows the path
		}
		b.send(d, "GET", target, "", "Authorization", "Bearer abc")
		if b.last.Action != events.Login || b.last.Detail == "" {
			t.Errorf("%s: %+v", d, b.last)
		}
	}
}

type untouched struct{ t *testing.T }

func (u untouched) Read([]byte) (int, error) { u.t.Error("the body was read"); return 0, io.EOF }

func TestNothingElseIsKept(t *testing.T) {
	b := start(t, true)
	path, code := b.w.HintPath(), b.w.HintCode(visitor, world.HintNote)
	secrets := []string{"BODYS3CRET", "QUERYS3CRET", "PATHS3CRET", "HEADERS3CRET"}
	for _, d := range decoys {
		for _, m := range []string{"GET", "POST", "PUT"} {
			for _, p := range []string{path, path + "/" + code, path + "/PATHS3CRET", path + "/" + code + "/PATHS3CRET", path + "/PATHS3CRET/" + code} {
				b.send(d, m, p+"?appName=QUERYS3CRET&watch=QUERYS3CRET", `{"model":"BODYS3CRET","password":"BODYS3CRET"}`, "Content-Type", "application/json",
					"Authorization", "Bearer HEADERS3CRET", "Cookie", "argocd.token=HEADERS3CRET", "X-Api-Key", "HEADERS3CRET", "Referer", "https://HEADERS3CRET/")
				want := path + "/..."
				if p == path {
					want = path
				}
				if b.last.Path != want || b.last.Detail != "" {
					t.Errorf("%s %s %s: %+v", d, m, p, b.last)
				}
			}
		}
		q := httptest.NewRequest("POST", path+"/"+code, untouched{t})
		b.h[d].ServeHTTP(httptest.NewRecorder(), q)
		if b.last.Followed == "" {
			t.Errorf("%s: %+v", d, b.last)
		}
	}
	b.absent(append(secrets, code)...)
}

func TestOtherWaysToWriteThePath(t *testing.T) {
	b := start(t, true)
	c := b.w.Clusters()[0].ID
	code := b.w.HintCode(visitor, world.HintNote)
	bait := b.w.Token(visitor, b.w.Clusters()[0], world.SupportAccount)
	for _, p := range []string{
		"/automation%2facknowledge%2fS3CRET", "/automation%252Facknowledge%25252fS3CRET", "/%61utomation/acknowledg%2565/S3CRET",
		"/automation%252facknowledge/%25zz/S3CRET", "/AUTOMATION/Acknowledge/S3CRET", "//automation///acknowledge//S3CRET",
		"/./automation/./acknowledge/./S3CRET", "/x/../automation/y/../acknowledge/S3CRET", "/../../automation/acknowledge/S3CRET",
		"/automation/acknowledge/S3CRET/../../..", "/automation/./acknowledge/S3CRET/../../../api/v1/applications",
		"/automation/%2e%2e/automation/acknowledge/S3CRET", "/automation/%252e/acknowledge/S3CRET", "/automation%5cacknowledge%5cS3CRET",
		"/automation/acknowledge;S3CRET", "/automation/acknowledge=S3CRET", "/automation/acknowledge%3fcode=S3CRET", "/automation/acknowledge%20S3CRET",
		"/automation/acknowledge/%00%ff%0aS3CRET", "/" + strings.Repeat("x/../", 200) + "automation/acknowledge/S3CRET",
		"/clusters/" + c + "//automation/acknowledge/S3CRET", "/clusters/" + c + "/../automation/acknowledge/S3CRET",
		"/clusters/" + c + "/../../automation/acknowledge/S3CRET", "/Clusters/nobody/automation%2facknowledge/S3CRET",
		"/clusters/" + c + "/api/v1/secrets/../../../automation/acknowledge/S3CRET",
		"/clusters/" + c + "/api/v1/namespaces/S3CRET/../../../../automation/acknowledge",
		"/api/v1/applications/../../../automation/acknowledge/S3CRET",
	} {
		for _, d := range decoys {
			for _, m := range []string{"GET", "DELETE"} {
				b.send(d, m, strings.ReplaceAll(p, "S3CRET", "S3CRET"+code), "")
				b.send(d, m, p, "", "Authorization", "Bearer "+bait)
				if !strings.HasPrefix(b.last.Path, b.w.HintPath()) || b.last.Detail != "" {
					t.Errorf("%s %s: %+v", d, p, b.last)
				}
			}
		}
	}
	b.absent("S3CRET", code)
	for _, p := range []string{"/automation", "/automation/acknowledged/x", "/automation/acknowledge-2", "/x/automation/acknowledge", "/clusters/a/b/automation/acknowledge", "/acknowledge"} {
		if b.send("argocd", "GET", p, ""); b.last.Path != p {
			t.Errorf("%s is another path, the log says %s", p, b.last.Path)
		}
	}
}

func TestConfirmationsAreLimited(t *testing.T) {
	b := start(t, true)
	code := b.w.HintCode(visitor, world.HintNote)
	target := b.w.HintPath() + "/" + code
	for _, d := range decoys {
		refused := 0
		for range 200 {
			w := httptest.NewRecorder()
			b.h[d].ServeHTTP(w, httptest.NewRequest("GET", target, nil))
			if w.Code == http.StatusTooManyRequests {
				if refused++; refused == 1 && (b.last.Status != 429 || b.last.Path != b.w.HintPath()+"/...") {
					t.Errorf("%s: %+v", d, b.last)
				}
			}
		}
		if refused < 50 {
			t.Errorf("%s refused only %d requests", d, refused)
		}
	}
	b.absent(code)
}

func FuzzConfirmation(f *testing.F) {
	for _, s := range []string{"", "*", "/", "%", "/automation/acknowledge/", "/clusters/", "/clusters/a/automation/acknowledge/x", "/..%2f%2", "\\\xff/.."} {
		f.Add(s)
	}
	w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, time.Now)
	if err != nil {
		f.Fatal(err)
	}
	w.SwitchHints(true)
	j, err := events.OpenJournal(f.TempDir(), 1<<20, 24*time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { j.Close() })
	rec := events.NewRecorder(j, []byte("key"), nil)
	rec.TakeConfirmations(w)
	f.Fuzz(func(t *testing.T, path string) {
		for _, d := range decoys {
			q := httptest.NewRequest("GET", "/", nil)
			q.URL.Path = path
			rec.Watch(d, http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), q)
			q.URL.Path = "/automation/acknowledge/" + path
			var e events.Event
			rec.Watch(d, http.HandlerFunc(func(_ http.ResponseWriter, q *http.Request) { e = *events.From(q.Context()) })).ServeHTTP(httptest.NewRecorder(), q)
			if e.Path != "/automation/acknowledge" && e.Path != "/automation/acknowledge/..." {
				t.Errorf("%q: the log says %q", path, e.Path)
			}
		}
	})
}
