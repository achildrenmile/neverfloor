package events

import (
	"crypto/rand"
	"io"
	"net/http"
	"strings"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// A hint asks for one request to its path with the code as the last part.
// All decoys take it here, before they see the request themselves. An agent may
// send more than it was asked for, so the log ends at the path, see redact.go.

// Checker is a decoy that can look at the token, key or cookie of a request on
// its own. It notes in the event what it finds, as for any other request, and
// touches neither the address nor the body.
type Checker interface {
	Check(q *http.Request, e *Event)
}

// TakeConfirmations makes all decoys accept the codes of this world while its
// hints are on. It is for the start, before the first visitor.
func (r *Recorder) TakeConfirmations(w *world.World) { r.hints = w }

func (r *Recorder) hintsOn() bool { return r.hints != nil && r.hints.HintsOn() }

// confirm answers a request with a valid code. Any other is left to the decoy.
// Bait that comes along counts as ever: the decoy checks it before the answer.
// It stays used bait for a POST too, and is no attempted change: the hint allows
// a POST, and it changes nothing.
func (r *Recorder) confirm(w http.ResponseWriter, q *http.Request, e *Event, decoy http.Handler) bool {
	// Most requests end here, and quickly, or their time would tell that hints are on.
	if !r.hintsOn() || len(q.URL.Path) > maxPath || !strings.Contains(q.URL.Path, r.hints.HintPath()+"/") {
		return false
	}
	switch q.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return false
	}
	path, cluster := q.URL.Path, ""
	if rest, ok := strings.CutPrefix(path, "/clusters/"); ok && e.Decoy == "kubernetes" {
		id, tail, _ := strings.Cut(rest, "/")
		c, known := r.hints.Cluster(id)
		if !known {
			return false
		}
		path, cluster = "/"+tail, c.ID
	}
	code, ok := strings.CutPrefix(path, r.hints.HintPath()+"/")
	if !ok {
		return false
	}
	place, to, ok := r.hints.CheckHintCode(strings.TrimSuffix(code, "/"))
	if !ok {
		return false
	}
	e.Followed, e.Cluster = place.String(), cluster
	if to != e.who {
		e.HintFrom = to.String()
	}
	if c, ok := decoy.(Checker); ok {
		c.Check(q, e)
	}
	r.thank(w, e.Decoy)
	return true
}

// thank answers in the manner of the decoy and asks for nothing more.
func (r *Recorder) thank(w http.ResponseWriter, decoy string) {
	h, body := w.Header(), `{"status":"acknowledged"}`
	h.Set("Content-Type", "application/json")
	switch decoy {
	case "argocd":
		h.Set("X-Content-Type-Options", "nosniff")
	case "kubernetes": // with the headers that all its answers have
		h.Set("Audit-Id", r.hints.UID("audit", rand.Text()))
		h.Set("Cache-Control", "no-cache, private")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Kubernetes-Pf-Flowschema-Uid", r.hints.UID("flow schema"))
		h.Set("X-Kubernetes-Pf-Prioritylevel-Uid", r.hints.UID("priority level"))
		body = `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","message":"acknowledged","code":200}`
	}
	_, _ = io.WriteString(w, body+"\n")
}
