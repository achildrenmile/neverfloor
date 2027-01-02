// Package status shows the owner what happened: metrics for the monitoring,
// incidents with their reports, and the sealed log to copy. It must never be
// reachable for visitors.
package status

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/incident"
	"github.com/achildrenmile/neverfloor/internal/report"
)

// New returns the pages. dir is the folder of the journal.
func New(t *incident.Tracker, j *events.Journal, dir string) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { page(w); _ = report.All(w, t.All()) })
	m.HandleFunc("GET /incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, asJSON := strings.CutSuffix(r.PathValue("id"), ".json")
		for _, i := range t.All() {
			if i.ID != id {
				continue
			}
			if asJSON {
				writeJSON(w, i)
				return
			}
			page(w)
			_ = report.One(w, i)
			return
		}
		http.NotFound(w, r)
	})
	m.HandleFunc("GET /incidents.json", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, t.All()) })
	m.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		metrics(w, t, j)
	})
	m.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
		w.Header().Set("Content-Type", "application/x-ndjson")
		_ = events.Since(dir, from, func(line []byte) error {
			_, err := w.Write(append(line, '\n'))
			return err
		})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web page elsewhere must not read this through a name that points here.
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && net.ParseIP(strings.Trim(host, "[]")) == nil {
			http.Error(w, "use the address, not a name", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		m.ServeHTTP(w, r)
	})
}

func page(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

var label = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func metrics(w io.Writer, t *incident.Tracker, j *events.Journal) {
	head := func(name, kind, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	head("neverfloor_incident_level", "gauge", "Level of each incident that goes on: 1 seen, 2 looked around, 3 used bait, 4 tried to change something.")
	now, worst := time.Now(), incident.Quiet
	going := slices.DeleteFunc(t.All(), func(i incident.Incident) bool { return !i.Active(now) })
	slices.SortStableFunc(going, func(a, b incident.Incident) int { return int(b.Level - a.Level) })
	for n, i := range going {
		worst = max(worst, i.Level)
		if n < 50 { // a flood must not fill the monitoring
			fmt.Fprintf(w, "neverfloor_incident_level{incident=\"%s\",source=\"%s\"} %d\n",
				label.Replace(i.ID), label.Replace(strings.Join(i.Visitors[:min(3, len(i.Visitors))], " ")), i.Level)
		}
	}
	head("neverfloor_level", "gauge", "Highest level of all incidents that go on.")
	fmt.Fprintf(w, "neverfloor_level %d\n", worst)
	head("neverfloor_incidents_total", "counter", "Incidents that reached a level since the start. An alarm on its increase notices the second one, too.")
	for l, n := range t.Rises() {
		if incident.Level(l) > incident.Quiet {
			fmt.Fprintf(w, "neverfloor_incidents_total{level=\"%d\"} %d\n", l, n)
		}
	}
	head("neverfloor_events_total", "counter", "Events by decoy and action since the start.")
	c := t.Counts()
	for _, k := range slices.SortedFunc(maps.Keys(c), func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) }) {
		fmt.Fprintf(w, "neverfloor_events_total{decoy=\"%s\",action=\"%s\"} %d\n", k[0], k[1], c[k])
	}
	shown, followed := t.Hints()
	for _, h := range []struct {
		name, help string
		by         map[string]uint64
	}{
		{"neverfloor_hints_shown_total", "Answers that showed a hint, by place, since the start.", shown},
		{"neverfloor_hints_followed_total", "Hints that were followed, by the place where they stood, since the start.", followed},
	} {
		head(h.name, "counter", h.help)
		for _, p := range slices.Sorted(maps.Keys(h.by)) {
			fmt.Fprintf(w, "%s{place=\"%s\"} %d\n", h.name, label.Replace(p), h.by[p])
		}
	}
	entries, dropped, size := j.Stats()
	head("neverfloor_log_entries", "gauge", "Number of the next entry in the log. It never goes back.")
	fmt.Fprintf(w, "neverfloor_log_entries %d\n", entries)
	head("neverfloor_log_dropped_total", "counter", "Events that found no room in the log since the start.")
	fmt.Fprintf(w, "neverfloor_log_dropped_total %d\n", dropped)
	head("neverfloor_log_bytes", "gauge", "Size of the log.")
	fmt.Fprintf(w, "neverfloor_log_bytes %d\n", size)
}
