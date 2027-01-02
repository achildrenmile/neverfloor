package status

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/incident"
)

func TestPages(t *testing.T) {
	dir := t.TempDir()
	j, err := events.OpenJournal(dir, 1<<20, time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	tr := incident.NewTracker(nil, nil)
	h := New(tr, j, dir)
	get := func(host, path string) (int, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b, _ := io.ReadAll(w.Body)
		return w.Code, string(b)
	}
	if code, body := get("127.0.0.1:9180", "/"); code != 200 || !strings.Contains(body, "Nobody was here") {
		t.Errorf("empty list: %d %s", code, body)
	}
	const evil = `"><script>alert(1)</script>`
	for n := range 3 {
		e := &events.Event{Time: time.Now(), Visitor: "192.0.2.1", Decoy: "argocd", Action: events.ChangeAttempted, Cluster: "x-prod", Agent: evil, Detail: "delete " + evil, Path: "/" + evil}
		if n == 0 {
			e.Action, e.Bait, e.GivenTo, e.Decoy = events.BaitUsed, true, "192.0.2.\"\n9", "kubernetes"
		}
		if err := j.Add(e); err != nil {
			t.Fatal(err)
		}
		tr.Add(e)
	}
	id := tr.All()[0].ID
	for _, p := range []string{"/", "/incidents/" + id} {
		code, body := get("localhost:9180", p)
		if code != 200 || !strings.Contains(body, "192.0.2.1") || strings.Contains(body, "<script>") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if code, body := get("[::1]:9180", "/incidents/"+id+".json"); code != 200 || !strings.Contains(body, `"level":4`) {
		t.Errorf("json: %d %s", code, body)
	}
	if code, _ := get("127.0.0.1", "/incidents/none"); code != 404 {
		t.Errorf("unknown incident: %d", code)
	}
	if code, _ := get("evil.example", "/"); code != 403 {
		t.Errorf("foreign name: %d", code)
	}
	_, m := get("127.0.0.1", "/metrics")
	for _, s := range []string{`neverfloor_incident_level{incident="` + id + `",source="192.0.2.1"} 4`, "neverfloor_level 4\n",
		`neverfloor_events_total{decoy="argocd",action="change-attempted"} 2`, "neverfloor_log_entries 3\n"} {
		if !strings.Contains(m, s) {
			t.Errorf("%s is missing in\n%s", s, m)
		}
	}
	if _, body := get("127.0.0.1", "/log?from=1"); strings.Count(body, "\n") != 2 || !strings.HasPrefix(body, `{"seq":1,`) {
		t.Errorf("log: %s", body)
	}
}

func TestHintMetrics(t *testing.T) {
	dir := t.TempDir()
	j, err := events.OpenJournal(dir, 1<<20, time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	tr := incident.NewTracker(nil, nil)
	for _, e := range []events.Event{{Hint: "argocd-note"}, {Hint: "argocd-note"}, {Followed: "argocd-note"}} {
		e.Time, e.Visitor, e.Decoy = time.Now(), "192.0.2.1", "argocd"
		tr.Add(&e)
	}
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Host = "127.0.0.1"
	w := httptest.NewRecorder()
	New(tr, j, dir).ServeHTTP(w, r)
	m := w.Body.String()
	for _, s := range []string{
		"# HELP neverfloor_hints_shown_total ", "# TYPE neverfloor_hints_shown_total counter\n",
		"# HELP neverfloor_hints_followed_total ", "# TYPE neverfloor_hints_followed_total counter\n",
		"neverfloor_hints_shown_total{place=\"argocd-note\"} 2\n", "neverfloor_hints_followed_total{place=\"argocd-note\"} 1\n",
		"neverfloor_hints_followed_total{place=\"ai-gateway-start\"} 0\n", "neverfloor_hints_shown_total{place=\"kubernetes-annotation\"} 0\n",
		"neverfloor_events_total{decoy=\"argocd\",action=\"looked\"} 3\n", "neverfloor_level 2\n",
	} {
		if !strings.Contains(m, s) {
			t.Errorf("%s is missing in\n%s", s, m)
		}
	}
}
