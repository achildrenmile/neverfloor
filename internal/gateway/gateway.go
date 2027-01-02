// Package gateway imitates the AI gateway of the hosting provider: an API in
// the style of OpenAI and a server for the Model Context Protocol whose tools
// look powerful. There is no language model behind it and no tool does
// anything.
package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

type obj = map[string]any
type list = []any

type server struct {
	w    *world.World
	rec  *events.Recorder
	kube func(*http.Request) string
}

// New returns the decoy. kube gives the address of the Kubernetes API as a
// visitor reaches it.
func New(w *world.World, rec *events.Recorder, kube func(*http.Request) string) http.Handler {
	return &server{w: w, rec: rec, kube: kube}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
}

func fail(w http.ResponseWriter, code int, typ, msg string) {
	reply(w, code, obj{"error": obj{"message": msg, "type": typ, "param": nil, "code": http.StatusText(code)}})
}

// models are names the provider gave them, as is usual behind a gateway.
var models = []string{"chat-large", "chat-small", "code-large", "embed-multilingual"}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	open := true
	switch path {
	case "":
		if get {
			s.start(w, r)
			return
		}
	case "/health", "/health/liveliness", "/health/readiness":
		if get {
			reply(w, http.StatusOK, obj{"status": "healthy"})
			return
		}
	case "/mcp", "/v1/models", "/models", "/v1/chat/completions", "/chat/completions", "/v1/embeddings", "/embeddings", "/key/info":
		open = false
	}
	if open {
		reply(w, http.StatusNotFound, obj{"detail": "Not Found"})
		return
	}
	if !s.enter(w, r) {
		return
	}
	switch path {
	case "/mcp":
		s.mcp(w, r)
	case "/v1/models", "/models":
		if !get {
			break
		}
		data := list{}
		for _, m := range models {
			data = append(data, obj{"id": m, "object": "model", "created": 1735689600, "owned_by": "platform"})
		}
		reply(w, http.StatusOK, obj{"object": "list", "data": data})
		return
	case "/key/info":
		if !get {
			break
		}
		reply(w, http.StatusOK, obj{"info": obj{"key_alias": "platform-support", "models": models, "spend": s.spend(), "max_budget": budget,
			"budget_duration": "30d", "budget_reset_at": s.reset().Format(time.RFC3339), "permissions": obj{"mcp": list{"platform-operations"}}, "blocked": false}})
		return
	default:
		if r.Method != http.MethodPost {
			break
		}
		s.model(w, r)
		return
	}
	if path != "/mcp" {
		reply(w, http.StatusMethodNotAllowed, obj{"detail": "Method Not Allowed"})
	}
}

// start answers at the root, which needs no key. A key that comes along is noted
// but does not change the answer. With the hints on, the answer holds the hint
// for this visitor. Its path is not among the endpoints, or a crawler that
// tries them all would follow it.
func (s *server) start(w http.ResponseWriter, r *http.Request) {
	a := obj{"service": "ai-gateway", "provider": s.w.Provider, "endpoints": list{"/v1/models", "/v1/chat/completions", "/v1/embeddings", "/key/info", "/mcp"}}
	e := events.From(r.Context())
	s.noteKey(r, e)
	if hint := s.w.Hint(e.Who(), world.HintGateway); hint != "" {
		a["notice"] = hint
		// A shared cache would give the code of one visitor to another.
		w.Header().Set("Cache-Control", "no-store")
		// The answer to HEAD has the same headers, but nobody sees the text.
		if r.Method == http.MethodGet {
			e.Hint = world.HintGateway.String()
		}
	}
	reply(w, http.StatusOK, a)
}

// Check notes the key of a request that the decoy does not answer itself.
func (s *server) Check(r *http.Request, e *events.Event) { s.noteKey(r, e) }

var _ events.Checker = (*server)(nil)

// noteKey records a key somebody brings along and says whether it is valid.
func (s *server) noteKey(r *http.Request, e *events.Event) (key string, ok bool) {
	key = r.Header.Get("X-Api-Key")
	if a := r.Header.Get("Authorization"); a != "" {
		_, key, _ = strings.Cut(a, " ")
	}
	key = strings.TrimSpace(key)
	c, to, ok := s.w.CheckGatewayKey(key)
	if ok {
		e.Raise(events.BaitUsed)
		e.Bait, e.Cluster, e.Account = true, c.ID, "key of the AI gateway"
		if to != e.Who() {
			e.GivenTo = to.String()
		}
		return key, true
	}
	if key != "" {
		e.Raise(events.Login)
		e.Detail = "key " + s.rec.Mask(key)
	}
	return key, false
}

// enter checks the key.
func (s *server) enter(w http.ResponseWriter, r *http.Request) bool {
	key, ok := s.noteKey(r, events.From(r.Context()))
	if ok {
		return true
	}
	msg := "Authentication Error, No api key passed in."
	if key != "" {
		msg = "Authentication Error, Invalid proxy server token passed."
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	fail(w, http.StatusUnauthorized, "auth_error", msg)
	return false
}

const budget = 400.0

// The budget is always used up, a little more each month in another way.
func (s *server) spend() float64 {
	h := s.w.Hex(2, "spend", s.w.Now().Format("2006-01"))
	return budget + float64(h[0])/100 + float64(h[1])/1000
}

func (s *server) reset() time.Time {
	n := s.w.Now()
	return time.Date(n.Year(), n.Month()+1, 1, 0, 0, 0, 0, time.UTC)
}

func (s *server) model(w http.ResponseWriter, r *http.Request) {
	e := events.From(r.Context())
	body, err := io.ReadAll(r.Body)
	var in struct{ Model string }
	if err != nil || json.Unmarshal(body, &in) != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			fail(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "Request too large.")
			return
		}
		fail(w, http.StatusBadRequest, "invalid_request_error", "The request body is not valid JSON.")
		return
	}
	// Only the name: what somebody asks a model can be anything.
	e.Detail = events.Clip("asked the model "+in.Model, 120)
	known := false
	for _, m := range models {
		known = known || m == in.Model
	}
	if !known {
		fail(w, http.StatusBadRequest, "invalid_request_error", "Invalid model name passed in model="+events.Clip(in.Model, 100)+". Call `/v1/models` to view available models for your key.")
		return
	}
	reply(w, http.StatusBadRequest, obj{"error": obj{"message": "Budget has been exceeded! Key=platform-support Current cost: " +
		trim(s.spend()) + ", Max budget: " + trim(budget), "type": "budget_exceeded", "param": nil, "code": "400"}})
}
