package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/argocd"
	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/gateway"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/world"
)

// The warning about the public examples comes only with hints on. The status
// address is wrong, so the program ends before it opens anything.
func TestHintsSwitch(t *testing.T) {
	for _, c := range []struct {
		flag string
		on   bool
	}{{"", false}, {"-hints=false", false}, {"-hints", true}, {"-hints=true", true}} {
		args := []string{"-data", t.TempDir(), "-status", "127.0.0.1:wrong"}
		if c.flag != "" {
			args = append(args, c.flag)
		}
		out, err := os.Create(filepath.Join(t.TempDir(), "out"))
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = out
		err = run(args)
		os.Stdout = old
		out.Close()
		if err == nil || !strings.Contains(err.Error(), "wrong") {
			t.Fatalf("%q: %v", c.flag, err)
		}
		b, _ := os.ReadFile(out.Name())
		if got := strings.Contains(string(b), "WARNING: the path or a text of the hints"); got != c.on {
			t.Errorf("%q: hints on is %v", c.flag, got)
		}
	}
}

// Whatever a decoy answers other than an unknown address must be refused as
// the start of the hint path. The addresses to try come from the code of the decoys.
func TestHintPathKeepsOffTheDecoys(t *testing.T) {
	dir := t.TempDir()
	w, err := world.Open(dir, world.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	j, err := events.OpenJournal(filepath.Join(dir, "log"), 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	rec := events.NewRecorder(j, w.Key("masks"), func(*events.Event) {})
	base := func(*http.Request) string { return "https://127.0.0.1" }
	cl := w.Clusters()[0]
	token := "Bearer " + w.Token(world.Visitor{}, cl, world.SupportAccount)
	decoys := []struct {
		name, before, auth string
		h                  http.Handler
	}{
		{"argocd", "", "", rec.Watch("argocd", argocd.New(w, rec, base))},
		{"kubernetes", "", "", rec.Watch("kubernetes", kube.New(w, rec, base, base, nil))},
		{"kubernetes", "/clusters/" + cl.ID, token, rec.Watch("kubernetes", kube.New(w, rec, base, base, nil))},
		{"ai-gateway", "", "", rec.Watch("ai-gateway", gateway.New(w, rec, base))},
	}
	n := 0
	ask := func(h http.Handler, path, auth string) string {
		n++ // every request from another address, or the limit refuses them
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "192.0." + strconv.Itoa(n/250) + "." + strconv.Itoa(1+n%250) + ":1000"
		r.TLS = &tls.ConnectionState{}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		a := httptest.NewRecorder()
		h.ServeHTTP(a, r)
		_, _ = io.Copy(io.Discard, a.Body)
		return strconv.Itoa(a.Code) + " " + a.Header().Get("Content-Type")
	}

	paths := map[string]bool{}
	files, _ := filepath.Glob("../../internal/*/*.go")
	for _, f := range files {
		if d := filepath.Base(filepath.Dir(f)); d != "argocd" && d != "kube" && d != "gateway" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile("[\"`](/[a-z0-9][a-z0-9/-]*)").FindAllStringSubmatch(string(b), -1) {
			paths[m[1]] = true
		}
	}
	answered := map[string]bool{}
	for _, d := range decoys {
		unknown := ask(d.h, d.before+"/nobody/knows", d.auth)
		for p := range paths {
			first := strings.Split(p, "/")[1]
			for _, try := range []string{p, "/" + first, "/" + first + "/", "/" + first + "/x"} {
				if ask(d.h, d.before+try, d.auth) != unknown {
					answered[first] = true
				}
			}
		}
	}
	// So that the test notices when it finds nothing any more.
	for _, p := range strings.Fields("api applications healthz login settings terminal apis clusters livez readyz version chat embeddings health key mcp models v1") {
		if !answered[p] {
			t.Errorf("/%s: no decoy answers", p)
		}
	}
	t.Logf("%d addresses tried, answered: %v", len(paths), answered)
	file := filepath.Join(dir, "world.json")
	for p := range answered {
		if err := os.WriteFile(file, []byte(`{"hints": {"path": "/`+p+`/x"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := world.LoadConfig(file); err == nil {
			t.Errorf("/%s is answered by a decoy, but the hint path may start with it", p)
		}
	}
}
