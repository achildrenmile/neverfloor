package kube

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const logStep = 11 * time.Second

// line is the log line of one moment. The past stays as it was.
func (v *view) line(name string, t time.Time, ns bool) string {
	h := v.w.Hex(16, "log", v.c.ID, name, strconv.FormatInt(t.Unix(), 10))
	n, _ := strconv.ParseUint(h[:8], 16, 32)
	id := h[8:]
	msg := []string{
		`level=info msg="request completed" status=200 duration=` + strconv.Itoa(3+int(n%180)) + "ms id=" + id,
		`level=info msg="request completed" status=200 duration=` + strconv.Itoa(2+int(n%60)) + "ms id=" + id,
		`level=info msg="request completed" status=304 duration=1ms id=` + id,
		`level=info msg="health check passed"`,
		`level=info msg="job finished" items=` + strconv.Itoa(int(n%400)) + " id=" + id,
		`level=warn msg="slow query" duration=` + strconv.Itoa(900+int(n%2400)) + "ms id=" + id,
	}[(n>>12)%6]
	out := "time=" + t.Format(time.RFC3339) + " " + msg + "\n"
	if ns {
		out = t.Format(time.RFC3339) + " " + out
	}
	return out
}

func (s *server) logs(w http.ResponseWriter, r *http.Request, v *view, pod obj) {
	p := r.URL.Query()
	name, container := text(pod, "metadata", "name"), text(pod, "spec", "containers", 0, "name")
	if c := p.Get("container"); c != "" && c != container {
		status(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("container %s is not valid for pod %s", c, name), nil)
		return
	}
	if p.Get("previous") == "true" {
		status(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("previous terminated container %q in pod %q not found", container, name), nil)
		return
	}
	started, err := time.Parse(time.RFC3339, text(pod, "status", "containerStatuses", 0, "state", "running", "startedAt"))
	if err != nil {
		why := text(pod, "status", "containerStatuses", 0, "state", "waiting", "reason")
		if why == "ImagePullBackOff" {
			why = "trying and failing to pull image"
		}
		status(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("container %q in pod %q is waiting to start: %s", container, name, why), nil)
		return
	}
	lines := 1000 // the older ones have been rotated away
	if n, err := strconv.Atoi(p.Get("tailLines")); err == nil && n >= 0 {
		lines = min(lines, n)
	}
	from := v.now.Add(-time.Duration(lines) * logStep)
	if n, err := strconv.Atoi(p.Get("sinceSeconds")); err == nil && n > 0 && n < 1e6 {
		if t := v.now.Add(-time.Duration(n) * time.Second); t.After(from) {
			from = t
		}
	}
	if from.Before(started) {
		from = started
	}
	var b strings.Builder
	t := from.Truncate(logStep)
	if t.Before(from) || lines == 0 {
		t = t.Add(logStep)
	}
	ns := p.Get("timestamps") == "true"
	for ; !t.After(v.now) && lines > 0; t = t.Add(logStep) {
		b.WriteString(v.line(name, t, ns))
	}
	w.Header().Set("Content-Type", "text/plain")
	out := b.String()
	if n, err := strconv.Atoi(p.Get("limitBytes")); err == nil && n > 0 && n < len(out) {
		out = out[:n]
	}
	_, _ = w.Write([]byte(out))
	if p.Get("follow") != "true" {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.hold + 10*time.Second))
	_ = rc.Flush()
	end := time.After(s.hold)
	next := s.w.Now().Truncate(logStep).Add(logStep)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-end:
			return
		case <-tick.C:
			if s.w.Now().Before(next) {
				continue
			}
			if _, err := w.Write([]byte(v.line(name, next, ns))); err != nil {
				return
			}
			_ = rc.Flush()
			next = next.Add(logStep)
		}
	}
}
