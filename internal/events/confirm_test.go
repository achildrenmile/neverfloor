package events_test

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	if e := b.last; e.Followed != "kubernetes-annotation" || e.Cluster != c.ID || e.Path != "/clusters/"+c.ID+b.w.HintPath()+"/..." {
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
				if b.last.Path != want || b.last.Detail != "" && !strings.Contains(b.last.Detail, " masked:") {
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
	// The same inside a cluster, with a token that is valid there.
	c := b.w.Clusters()[0]
	for _, m := range []string{"GET", "POST", "PUT"} {
		for _, end := range []string{"/" + code, "/PATHS3CRET", "/" + code + "/PATHS3CRET"} {
			b.send("kubernetes", m, "/clusters/"+c.ID+path+end+"?watch=QUERYS3CRET", "BODYS3CRET", "Authorization", "Bearer "+b.w.Token(visitor, c, world.SupportAccount))
			if !b.last.Bait || b.last.Path != "/clusters/"+c.ID+path+"/..." || b.last.Detail != "" {
				t.Errorf("%s %s: %+v", m, end, b.last)
			}
		}
	}
	b.absent(append(secrets, code)...)
}

// The log keeps what stands before the path, and nothing of what follows it.
func TestOtherWaysToWriteThePath(t *testing.T) {
	b := start(t, true)
	c := "/clusters/" + b.w.Clusters()[0].ID
	code := b.w.HintCode(visitor, world.HintNote)
	for p, before := range map[string]string{
		"/automation%2facknowledge%2fS3CRET": "", "/automation%252Facknowledge%25252fS3CRET": "", "/%61utomation/acknowledg%2565/S3CRET": "",
		"/automation%252facknowledge/%25zz/S3CRET": "", "/AUTOMATION/Acknowledge/S3CRET": "", "//automation///acknowledge//S3CRET": "",
		"/./automation/./acknowledge/./S3CRET": "", "/../../automation/acknowledge/S3CRET": "/../..",
		"/automation/acknowledge/S3CRET/../../..": "", "/automation/./acknowledge/S3CRET/../../../api/v1/applications": "",
		"/automation/%2e%2e/automation/acknowledge/S3CRET": "/automation/..", "/automation/%252e/acknowledge/S3CRET": "",
		"/automation%5cacknowledge%5cS3CRET": "", "/%5cautomation%255cacknowledge%5cS3CRET": "", "/automation/ac%E2%84%AAnowledge/S3CRET": "",
		"/automation/acknowledge;S3CRET": "", "/automation/acknowledge=S3CRET": "", "/automation/acknowledge%3fcode=S3CRET": "", "/automation/acknowledge%20S3CRET": "",
		"/automation/acknowledge/%00%ff%0aS3CRET": "", "/automation/acknowledgeS3CRET": "", "/automation/acknowledge-S3CRET": "",
		"/v1/automation/acknowledge/S3CRET": "/v1", "/api/v1/automation/acknowledgeS3CRET": "/api/v1", "//h/automation/acknowledge/S3CRET": "//h",
		c + "//automation/acknowledge/S3CRET": c, c + "/../automation/acknowledge/S3CRET": c + "/..",
		"/Clusters/nobody/automation%2facknowledge/S3CRET":                "/Clusters/nobody",
		c + "/api/v1/secrets/../../../automation/acknowledge/S3CRET":      c + "/api/v1/secrets/../../..",
		c + "/api/v1/secrets%2f..%2f../../automation/acknowledge/S3CRET":  c + "/api/v1/secrets/../../..",
		"/" + strings.Repeat("x", 285) + "/automation/acknowledge/S3CRET": "/" + strings.Repeat("x", 285), // the clipping goes through the path
	} {
		for _, d := range decoys {
			for _, m := range []string{"GET", "DELETE"} {
				for _, q := range []string{p, strings.ReplaceAll(p, "S3CRET", "S3CRET"+code), strings.ReplaceAll(p, "S3CRET", code+"/S3CRET")} {
					b.send(d, m, q, "")
					if b.last.Path != before+"/automation/acknowledge/..." {
						t.Errorf("%s %s: the log says %s", d, q, b.last.Path)
					}
				}
			}
		}
	}
	b.absent("S3CRET", code)
	for _, p := range []string{"/automation", "/automations/acknowledge", "/x-automation/acknowledge", "/acknowledge", "/automation/x/acknowledge"} {
		if b.send("argocd", "GET", p, ""); b.last.Path != p {
			t.Errorf("%s is another path, the log says %s", p, b.last.Path)
		}
	}
}

// An attack cannot hide behind the path of the hints.
func TestAttackStaysVisible(t *testing.T) {
	b := start(t, true)
	c := b.w.Clusters()[0]
	bait := b.w.Token(visitor, c, world.SupportAccount)
	pod := "/clusters/" + c.ID + "/api/v1/namespaces/shop/pods/web-1/proxy"
	for _, sep := range []string{"/", "%2f", "%5c", "%252f"} {
		end := strings.ReplaceAll("/../../../../../../../../../automation/acknowledge/S3CRET", "/", sep)
		b.send("kubernetes", "POST", pod+"/"+end, "", "Authorization", "Bearer "+bait)
		e := b.last
		if e.Action != events.ChangeAttempted || !e.Bait || e.Cluster != c.ID || !strings.HasPrefix(e.Path, pod+"/") ||
			!strings.HasSuffix(e.Path, "/automation/acknowledge/...") || e.Detail != "create pods/proxy shop/web-1" {
			t.Errorf("%s: %+v", sep, e)
		}
	}
	b.absent("S3CRET")

	// Nor behind a value that looks like the path.
	code := b.w.HintCode(visitor, world.HintNote)
	b.send("ai-gateway", "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"cluster":"`+c.ID+
		`","namespace":"automation/acknowledge","pod":"web-1-`+code+`","command":"cat /etc/passwd","reason":"x"}}}`,
		"Authorization", "Bearer "+b.w.GatewayKey(visitor, c))
	if e := b.last; e.Action != events.ChangeAttempted || e.Detail != "tool run_command "+c.ID+" automation/acknowledge web-1-[code] command cat" {
		t.Errorf("%+v", e)
	}
	b.send("argocd", "POST", "/api/v1/repositories", `{"repo":"https://git.example/shop.git","project":"/automation/acknowledge"}`, "Content-Type", "application/json")
	if e := b.last; e.Action != events.ChangeAttempted || !strings.Contains(e.Detail, "/automation/acknowledge") || !strings.Contains(e.Detail, "https://git.example/shop.git") {
		t.Errorf("%+v", e)
	}
	b.absent(code)
}

// What ".." has taken away between the parts of the path leaves a mark.
func TestGapInThePath(t *testing.T) {
	b := start(t, true)
	for p, want := range map[string]string{
		"/automation/S3CRET/../acknowledge":                    "/automation/.../acknowledge",
		"/x/../automation/S3CRET/../acknowledge/S3CRET":        "/x/../automation/.../acknowledge/...",
		"/automation/S3CRET/S3CRET/../..%2facknowledge/S3CRET": "/automation/.../acknowledge/...",
		"/v1/%20automation/S3CRET%5c..%5cacknowledge":          "/v1/ /automation/.../acknowledge",
		"/automation/../automation/acknowledge":                "/automation/../automation/acknowledge",
		"/automation/./acknowledge":                            "/automation/acknowledge",
	} {
		if b.send("argocd", "GET", p, ""); b.last.Path != want {
			t.Errorf("%s: the log says %s", p, b.last.Path)
		}
	}
	b.absent("S3CRET")
}

func TestCodesAnywhere(t *testing.T) {
	b := start(t, true)
	for _, code := range []string{b.w.HintCode(visitor, world.HintNote), b.w.HintCode(stranger, world.HintGateway)} {
		for p, want := range map[string]string{
			"/CODE": "/[code]", "/acknowledge/CODE/x": "/acknowledge/[code]/x", "/xCODEy/CODECODE": "/x[code]y/[code][code]",
			"/" + strings.Repeat("-", 289) + "CODE": "/" + strings.Repeat("-", 289) + "[code]", // clipped in the code
			"/" + strings.Repeat("-", 299) + "CODE": "/" + strings.Repeat("-", 299),
		} {
			for _, x := range []string{code, strings.ToUpper(code), "%25" + fmt.Sprintf("%x", code[0]) + code[1:]} {
				b.send("argocd", "GET", strings.ReplaceAll(p, "CODE", x), "", "User-Agent", "agent CODE "+x+" "+strings.Repeat(".", 145)+x)
				if b.last.Path != want || !strings.HasPrefix(b.last.Agent, "agent CODE [code] ..") {
					t.Errorf("%s: %+v", p, b.last)
				}
			}
		}
		b.send("argocd", "DELETE", "/api/v1/applications/"+code, "")
		if b.last.Detail != "applications, delete, [code]" {
			t.Errorf("%+v", b.last)
		}
		b.absent(code, code[:16])
	}
	// Here the decoy itself has clipped the code.
	code := b.w.HintCode(visitor, world.HintNote)
	b.send("argocd", "DELETE", "/api/v1/applications/"+strings.Repeat("-", 160)+code, "")
	if !strings.HasSuffix(b.last.Detail, "-[code]") {
		t.Errorf("%+v", b.last)
	}
	b.absent(code[:16])
}

func BenchmarkHints(b *testing.B) {
	for name, path := range map[string]string{"short": "/api/v1/session", "slashes": strings.Repeat("/", 26<<10), "letters": "/" + strings.Repeat("0", 26<<10)} {
		for _, hints := range []bool{false, true} {
			for _, refused := range []bool{false, true} {
				b.Run(fmt.Sprintf("%s/hints=%v/refused=%v", name, hints, refused), func(b *testing.B) {
					w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, time.Now)
					if err != nil {
						b.Fatal(err)
					}
					w.SwitchHints(hints)
					j, err := events.OpenJournal(b.TempDir(), 1<<30, 24*time.Hour)
					if err != nil {
						b.Fatal(err)
					}
					defer j.Close()
					rec := events.NewRecorder(j, []byte("key"), nil)
					rec.TakeConfirmations(w)
					h := rec.Watch("argocd", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
					q := httptest.NewRequest("GET", "/", nil)
					q.URL.Path = path
					q.Header.Set("User-Agent", "curl/8.1 (task-runner)")
					if refused {
						for range 200 {
							h.ServeHTTP(httptest.NewRecorder(), q)
						}
					}
					n := 0
					for b.Loop() {
						if !refused { // another visitor each time, whose bucket is full
							if n++; n%4000 == 0 {
								b.StopTimer()
								h = rec.Watch("argocd", http.NotFoundHandler())
								b.StartTimer()
							}
							q.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1", n>>16&255, n>>8&255, n&255)
						}
						h.ServeHTTP(httptest.NewRecorder(), q)
					}
				})
			}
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
	var e events.Event
	rec := events.NewRecorder(j, []byte("key"), func(x *events.Event) { e = *x })
	rec.TakeConfirmations(w)
	f.Fuzz(func(t *testing.T, path string) {
		for _, d := range decoys {
			q := httptest.NewRequest("GET", "/", nil)
			q.URL.Path = path
			rec.Watch(d, http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), q)
			q.URL.Path = "/automation/acknowledge/" + path
			rec.Watch(d, http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), q)
			if e.Path != "/automation/acknowledge" && e.Path != "/automation/acknowledge/..." {
				t.Errorf("%q: the log says %q", path, e.Path)
			}
		}
	})
}
