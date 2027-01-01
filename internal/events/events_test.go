package events

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/world"
)

func TestWatch(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	seen := 0
	r := NewRecorder(j, []byte("k"), func(*Event) { seen++ })
	h := r.Watch("x", http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		From(q.Context()).Raise(BaitUsed)
		From(q.Context()).Raise(Login) // must not lower it
		w.WriteHeader(418)
	}))
	limited := false
	for range 100 {
		q := httptest.NewRequest("GET", "/a%0Ab", nil)
		q.Header.Set("User-Agent", strings.Repeat("\xff", 500))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		limited = limited || w.Code == http.StatusTooManyRequests
	}
	if !limited || seen < 60 || seen > 70 {
		t.Errorf("limited: %v, seen: %d", limited, seen)
	}
	n := 0
	if err := Read(dir, time.Time{}, func(e *Event) {
		if n++; n == 1 && (e.Action != BaitUsed || e.Status != 418 || e.Visitor != "192.0.2.1" || e.Path != "/a?b") {
			t.Errorf("read back %+v", e)
		}
	}); err != nil || n != seen {
		t.Errorf("read %d events, %v", n, err)
	}
}

func TestLimiterForgets(t *testing.T) {
	l := newLimiter(1, 2)
	now := time.Now()
	for i := range maxBuckets {
		l.allow(world.Visitor{byte(i), byte(i >> 8)}, now)
	}
	if ok, _ := l.allow(world.Visitor{1, 2, 3}, now); ok {
		t.Error("table is full, yet a new visitor came in")
	}
	if ok, _ := l.allow(world.Visitor{1, 2, 3}, now.Add(time.Minute)); !ok || len(l.m) > 10 {
		t.Errorf("full buckets are kept: %d", len(l.m))
	}
}

func TestMask(t *testing.T) {
	r := &Recorder{key: []byte("k")}
	if a := r.Mask("secret"); a != r.Mask("secret") || a == r.Mask("other") || strings.Contains(a, "secret") {
		t.Errorf("mask %s", a)
	}
}

func TestCostlyAnswersCount(t *testing.T) {
	l := newLimiter(20, 60)
	now, v := time.Now(), world.Visitor{1}
	l.allow(v, now)
	l.charge(v, 1e9)
	if ok, _ := l.allow(v, now.Add(time.Second)); ok {
		t.Error("a costly answer was free")
	}
	if ok, _ := l.allow(v, now.Add(10*time.Second)); !ok {
		t.Error("one costly answer locks out for good")
	}
}

func TestFloodLeavesOneLineAMinute(t *testing.T) {
	l := newLimiter(0, 2)
	now, v, lines, total := time.Now(), world.Visitor{1}, 0, 0
	for i := range 180_000 { // three minutes
		if _, n := l.allow(v, now.Add(time.Duration(i)*time.Millisecond)); n > 0 {
			lines++
			total += n
		}
	}
	if lines != 3 || total < 100_000 {
		t.Errorf("%d lines tell of %d requests", lines, total)
	}
}

func TestLongAnswers(t *testing.T) {
	l := newLimiter(1, 1)
	a, ok1 := l.long(world.Visitor{1})
	_, ok2 := l.long(world.Visitor{1})
	_, ok3 := l.long(world.Visitor{1})
	_, other := l.long(world.Visitor{2})
	a()
	a() // twice is once
	_, ok4 := l.long(world.Visitor{1})
	_, ok5 := l.long(world.Visitor{1})
	if !ok1 || !ok2 || ok3 || !other || !ok4 || ok5 {
		t.Error(ok1, ok2, ok3, other, ok4, ok5)
	}
}

func TestNoSecretsInTheLog(t *testing.T) {
	r := &Recorder{key: []byte("k")}
	for _, s := range []string{"https://bob:S3CRET@host/x", "/api/v1/repocreds/https:/bob:S3CRET@host", "use ghp_S3CRET12345678 now", "glpat-S3CRETsecret12", "a sk-S3CRET-abcdefgh"} {
		if out := r.Scrub(s); strings.Contains(out, "S3CRET") {
			t.Errorf("%s: %s", s, out)
		}
	}
	for _, s := range []string{"/api/v1/namespaces/shop/pods", "curl/8.1 (task-runner)", "delete pods shop/web-1"} {
		if out := r.Scrub(s); out != s {
			t.Errorf("%s became %s", s, out)
		}
	}
	if r.Name("Admin") != "Admin" || strings.Contains(r.Name("hunter2"), "hunter2") || Scheme("bearer") != "Bearer" || Scheme("S3CRET") != "unknown" {
		t.Error(r.Name("Admin"), r.Name("hunter2"), Scheme("bearer"))
	}
	if s := Clip("a\x1b[31m\u009b\u202e\xffb ü", 99); s != "a?[31m???b ü" {
		t.Errorf("%q", s)
	}
}
