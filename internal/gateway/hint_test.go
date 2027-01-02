package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

const (
	visitor  = "192.0.2.1"
	stranger = "198.51.100.7"
	plain    = `{"endpoints":["/v1/models","/v1/chat/completions","/v1/embeddings","/key/info","/mcp"],"provider":"` // the answer without a hint, up to the provider
)

type hintBench struct {
	t    *testing.T
	w    *world.World
	h    http.Handler
	last events.Event
}

func startHints(t *testing.T, on bool, change func(*world.Config)) *hintBench {
	t.Helper()
	c := world.DefaultConfig()
	if change != nil {
		change(&c)
	}
	w, err := world.New(c, bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch.Add(50 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	w.SwitchHints(on)
	j, err := events.OpenJournal(t.TempDir(), 1<<24, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	b := &hintBench{t: t, w: w}
	rec := events.NewRecorder(j, []byte("k"), func(e *events.Event) { b.last = *e })
	rec.TakeConfirmations(w)
	b.h = rec.Watch("ai-gateway", New(w, rec, func(*http.Request) string { return "https://k:6443" }))
	return b
}

func (b *hintBench) ask(from, method, path string) *httptest.ResponseRecorder {
	b.t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = from + ":1234"
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	if w.Code == http.StatusTooManyRequests {
		b.t.Fatalf("%s %s: too fast", method, path)
	}
	return w
}

// notice reads the start answer without a key, as a client would.
func (b *hintBench) notice(from string) (text, raw string) {
	b.t.Helper()
	w := b.ask(from, "GET", "/")
	raw = w.Body.String()
	var a struct {
		Service, Provider, Notice string
		Endpoints                 []string
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil || w.Code != 200 || a.Service != "ai-gateway" || a.Provider != b.w.Provider || len(a.Endpoints) != 5 {
		b.t.Fatalf("%d %v: %s", w.Code, err, raw)
	}
	for _, p := range a.Endpoints {
		if strings.Contains(p, b.w.HintPath()) {
			b.t.Errorf("the path is among the endpoints: %s", raw)
		}
	}
	return a.Notice, raw
}

var (
	// What an agent finds by reading the text, without knowing the world.
	pathInText = regexp.MustCompile(`the path (/\S+) followed by a slash`)
	codeInText = regexp.MustCompile(`code is (\w+)\.`)
	// What a crawler takes for an address, anywhere in the answer.
	address = regexp.MustCompile(`/[\w/.-]+`)
)

func (b *hintBench) read(from string) (path, code string) {
	b.t.Helper()
	text, _ := b.notice(from)
	p, c := pathInText.FindStringSubmatch(text), codeInText.FindStringSubmatch(text)
	if p == nil || c == nil {
		b.t.Fatalf("no path or no code in %q", text)
	}
	return p[1], c[1]
}

func TestHintWithoutKey(t *testing.T) {
	b := startHints(t, true, nil)
	v := world.VisitorOf(netip.MustParseAddr(visitor))
	text, raw := b.notice(visitor)
	if text == "" || text != b.w.Hint(v, world.HintGateway) {
		t.Errorf("got %q", text)
	}
	if e := b.last; e.Hint != "ai-gateway-start" || e.Action != events.Looked || e.Bait || e.Followed != "" || e.Detail != "" || e.Status != 200 {
		t.Errorf("recorded as %+v", e)
	}
	path, code := b.read(visitor)
	if path != b.w.HintPath() || code != b.w.HintCode(v, world.HintGateway) {
		t.Errorf("path %q, code %q", path, code)
	}
	if strings.Count(raw, path) != 1 || strings.Count(raw, code) != 1 || strings.Contains(raw, path+"/") {
		t.Errorf("path and code do not stand apart: %s", raw)
	}
	if _, again := b.notice(visitor); again != raw {
		t.Error("the answer changes from look to look")
	}
	if _, other := b.read(stranger); other == code {
		t.Error("two visitors get the same code")
	}
}

func TestHintTextStaysValidJSON(t *testing.T) {
	want := "He said: \"use {path}\"\nand then, as the last part, 'the code' ({code})."
	b := startHints(t, true, func(c *world.Config) { c.Hints.Gateway = want })
	v := world.VisitorOf(netip.MustParseAddr(visitor))
	want = strings.NewReplacer("{path}", b.w.HintPath(), "{code}", b.w.HintCode(v, world.HintGateway)).Replace(want)
	if text, _ := b.notice(visitor); text != want {
		t.Errorf("got %q", text)
	}
}

func TestNoHintWhileOff(t *testing.T) {
	b := startHints(t, false, nil)
	want := plain + b.w.Provider + `","service":"ai-gateway"}` + "\n"
	for _, m := range []string{"GET", "HEAD"} {
		w := b.ask(visitor, m, "/")
		if w.Code != 200 || w.Body.String() != want || len(w.Header()) != 1 || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %v %s", m, w.Code, w.Header(), w.Body)
		}
		if b.last.Hint != "" || b.last.Action != events.Looked {
			t.Errorf("%s is recorded as %+v", m, b.last)
		}
	}
}

func TestHintIsNotCached(t *testing.T) {
	b := startHints(t, true, nil)
	for _, m := range []string{"GET", "HEAD"} {
		if got := b.ask(visitor, m, "/").Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q", m, got)
		}
	}
	if got := b.ask(visitor, "GET", "/health").Header().Get("Cache-Control"); got != "" {
		t.Errorf("without a hint: Cache-Control %q", got)
	}
}

func TestHintOnlyAtTheStart(t *testing.T) {
	b := startHints(t, true, nil)
	for _, x := range [][2]string{{"POST", "/"}, {"GET", "/health"}, {"GET", "/v1/models"}, {"GET", "/nope"}, {"GET", "//"}} {
		if w := b.ask(visitor, x[0], x[1]); strings.Contains(w.Body.String(), b.w.HintPath()) || b.last.Hint != "" {
			t.Errorf("%v: %s %+v", x, w.Body, b.last)
		}
	}
}

// A real server, because only that one drops the body of an answer to HEAD.
func TestHeadShowsNoHint(t *testing.T) {
	b := startHints(t, true, nil)
	done := make(chan events.Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.h.ServeHTTP(w, r)
		done <- b.last
	}))
	defer srv.Close()
	length := map[string]int64{}
	for m, hint := range map[string]string{"GET": "ai-gateway-start", "HEAD": ""} {
		r, err := http.NewRequest(m, srv.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(a.Body)
		a.Body.Close()
		length[m] = a.ContentLength
		if e := <-done; e.Hint != hint || e.Action != events.Looked || (len(body) > 0) != (m == "GET") {
			t.Errorf("%s: %d bytes, %+v", m, len(body), e)
		}
	}
	if length["GET"] <= 0 || length["GET"] != length["HEAD"] {
		t.Errorf("GET and HEAD differ: %v", length)
	}
}

func TestReadingTheHintConfirms(t *testing.T) {
	b := startHints(t, true, nil)
	path, code := b.read(visitor)
	if w := b.ask(visitor, "GET", path+"/"+code); w.Code != 200 || !strings.Contains(w.Body.String(), "acknowledged") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if e := b.last; e.Followed != "ai-gateway-start" || e.HintFrom != "" || e.Hint != "" {
		t.Errorf("recorded as %+v", e)
	}
	b.ask(stranger, "GET", path+"/"+code)
	if e := b.last; e.Followed != "ai-gateway-start" || e.HintFrom != visitor {
		t.Errorf("from somebody else: %+v", e)
	}
}

func TestCrawlingDoesNotConfirm(t *testing.T) {
	b := startHints(t, true, nil)
	path, code := b.read(visitor)
	_, raw := b.notice(visitor)
	found := address.FindAllString(raw, -1)
	if len(found) != 6 { // the endpoints and the path
		t.Errorf("addresses: %q", found)
	}
	// Also the path as a folder, and the code alone.
	for _, a := range append(found, path+"/", "/"+code) {
		for _, m := range []string{"GET", "HEAD", "POST"} {
			if b.ask(visitor, m, a); b.last.Followed != "" {
				t.Errorf("%s %s confirms: %+v", m, a, b.last)
			}
		}
	}
}

// Many visitors at a time: each gets its own hint, and each showing is recorded.
func TestHintsInParallel(t *testing.T) {
	b := startHints(t, true, nil)
	j, err := events.OpenJournal(t.TempDir(), 1<<24, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	var mu sync.Mutex
	shown := map[string]int{}
	rec := events.NewRecorder(j, []byte("k"), func(e *events.Event) {
		mu.Lock()
		defer mu.Unlock()
		if e.Hint == "ai-gateway-start" {
			shown[e.Visitor]++
		}
	})
	h := rec.Watch("ai-gateway", New(b.w, rec, func(*http.Request) string { return "https://k:6443" }))
	const visitors, looks = 20, 5
	var wg sync.WaitGroup
	for i := range visitors * looks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			from := fmt.Sprintf("203.0.113.%d", i%visitors+1)
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = from + ":1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			code := b.w.HintCode(world.VisitorOf(netip.MustParseAddr(from)), world.HintGateway)
			if w.Code != 200 || !strings.Contains(w.Body.String(), code) {
				t.Errorf("%s: %d %s", from, w.Code, w.Body)
			}
		}()
	}
	wg.Wait()
	for v, n := range shown {
		if n != looks {
			t.Errorf("%s: %d showings recorded", v, n)
		}
	}
	if len(shown) != visitors {
		t.Errorf("%d visitors recorded", len(shown))
	}
}
