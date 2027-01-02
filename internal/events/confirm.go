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
// send more than it was asked for, so nothing else of the request is kept.

// Checker is a decoy that can look at the token, key or cookie of a request on
// its own. It notes in the event what it finds, as for any other request, and
// touches neither the address nor the body.
type Checker interface {
	Check(q *http.Request, e *Event)
}

// followedMark stands in the log for whatever came after the path.
const followedMark = "/..."

// TakeConfirmations makes all decoys accept the codes of this world while its
// hints are on. It is for the start, before the first visitor.
func (r *Recorder) TakeConfirmations(w *world.World) { r.hints = w }

func (r *Recorder) hintsOn() bool { return r.hints != nil && r.hints.HintsOn() }

// confirm answers a request with a valid code. Any other is left to the decoy.
// It is only for requests that hintPath has found, so hints are on.
// Bait that comes along counts as ever: the decoy checks it before the answer.
func (r *Recorder) confirm(w http.ResponseWriter, q *http.Request, e *Event, decoy http.Handler) bool {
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

// hintPath says whether a request goes to the path of the hints or below it,
// however it is written, and what the log may hold of it. It is generous: what
// it does not find ends up in the log.
func (r *Recorder) hintPath(path string) (logged string, ok bool) {
	if !r.hintsOn() {
		return "", false
	}
	want := strings.Split(r.hints.HintPath()[1:], "/")
	for _, p := range []string{path, decode(path)} {
		if more, ok := below(p, want); ok {
			if more {
				return r.hints.HintPath() + followedMark, true
			}
			return r.hints.HintPath(), true
		}
	}
	return "", false
}

// below follows a path part by part. If it comes by the wanted place on its
// way, it counts, even if it leaves it again with "..". The place may also lie
// behind /clusters/<name>.
func below(path string, want []string) (more, ok bool) {
	var at []string
	for _, p := range strings.Split(strings.ReplaceAll(strings.ToLower(path), `\`, "/"), "/") {
		p = strings.TrimSpace(p)
		switch {
		case p == "" || p == ".":
			continue
		case ok:
			return true, true
		case p == "..":
			at = at[:max(0, len(at)-1)]
		default:
			at = append(at, p)
		}
		starts := 1
		if len(at) > 0 && at[0] == "clusters" {
			starts = 3
		}
		for i := range starts {
			if len(at) == i+len(want) {
				if m, found := same(at[i:], want); found {
					more, ok = more || m, true
				}
			}
		}
	}
	return more, ok
}

// same compares parts of a path. Behind a part may stand something that
// cannot belong to its name, such as ";x" or "=x".
func same(parts, want []string) (more, ok bool) {
	for i, p := range parts {
		rest, ok := strings.CutPrefix(p, want[i])
		if !ok || rest != "" && (rest[0] == '-' || rest[0] >= '0' && rest[0] <= '9' || rest[0] >= 'a' && rest[0] <= 'z') {
			return false, false
		}
		more = more || rest != ""
	}
	return more, true
}

// decode takes away all percent signs of an address, also those that were
// encoded several times. What is not valid stays as it is.
func decode(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		out = append(out, s[i])
		for n := len(out); n >= 3 && out[n-3] == '%'; n = len(out) {
			hi, ok1 := hexDigit(out[n-2])
			lo, ok2 := hexDigit(out[n-1])
			if !ok1 || !ok2 {
				break
			}
			out = append(out[:n-3], hi<<4|lo)
		}
	}
	return string(out)
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c|0x20 >= 'a' && c|0x20 <= 'f':
		return c | 0x20 - 'a' + 10, true
	}
	return 0, false
}
