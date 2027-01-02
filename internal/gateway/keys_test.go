package gateway

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/achildrenmile/neverfloor/internal/events"
)

// Every address and method notes a key in the same way. Where no key is
// needed, the answer is the same with and without one.
func TestEveryAddressNotesTheKey(t *testing.T) {
	const (
		notFound = `{"detail":"Not Found"}` + "\n"
		healthy  = `{"status":"healthy"}` + "\n"
		wrong    = "sk-wrong-key-of-somebody"
	)
	type address struct {
		path, body string // the body without a key; empty for the start page
		reads      bool   // GET and HEAD get another answer than the rest
		closed     bool   // needs a key
	}
	addresses := []address{
		{path: "/", reads: true},
		{path: "/health", body: healthy, reads: true}, {path: "/health/", body: healthy, reads: true},
		{path: "/health/liveliness", body: healthy, reads: true}, {path: "/health/readiness", body: healthy, reads: true},
		{path: "//", body: notFound}, {path: "/v1", body: notFound}, {path: "/v1/", body: notFound}, {path: "/v1/model", body: notFound},
		{path: "/v1/v1/models", body: notFound}, {path: "/V1/models", body: notFound}, {path: "/v1//models", body: notFound}, {path: "/nope", body: notFound},
		{path: "/v1/models", closed: true}, {path: "/key/info", closed: true}, {path: "/v1/embeddings", closed: true}, {path: "/mcp", closed: true},
	}
	for name, on := range map[string]bool{"hints on": true, "hints off": false} {
		for _, x := range addresses {
			t.Run(name+" "+x.path, func(t *testing.T) {
				b := startHints(t, on, nil) // a new one each time, or the rate limit steps in
				own, c := b.keyOf(visitor)
				other, _ := b.keyOf(stranger)
				used := events.Event{Action: events.BaitUsed, Bait: true, Cluster: c.ID, Account: "key of the AI gateway"}
				moved := used
				moved.GivenTo = stranger
				login := events.Event{Action: events.Login, Detail: "key " + events.NewRecorder(nil, []byte("k"), nil).Mask(wrong)}
				for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"} {
					get := m == "GET" || m == "HEAD"
					plain := b.send(m, x.path, "", "")
					if !x.closed {
						code, body := 404, notFound
						if x.reads && get {
							code, body = 200, x.body
						}
						if plain.Code != code || body != "" && plain.Body.String() != body {
							t.Errorf("%s without a key: %d %s", m, plain.Code, plain.Body)
						}
					}
					for _, k := range []struct {
						name, header, value string
						want                events.Event
					}{
						{"no key", "", "", events.Event{}},
						{"valid key", "Authorization", "Bearer " + own, used},
						{"key of another visitor", "X-Api-Key", other, moved},
						{"wrong key", "Authorization", "Bearer " + wrong, login},
					} {
						a := b.send(m, x.path, k.header, k.value)
						e := b.last
						switch {
						case !x.closed:
							if a.Code != plain.Code || a.Body.String() != plain.Body.String() || !maps.EqualFunc(a.Header(), plain.Header(), slices.Equal) {
								t.Errorf("%s, %s: the key changes the answer: %d %v %s", m, k.name, a.Code, a.Header(), a.Body)
							}
						case k.want.Bait:
							if a.Code == 401 || a.Header().Get("WWW-Authenticate") != "" {
								t.Errorf("%s, %s: refused: %d %s", m, k.name, a.Code, a.Body)
							}
						default:
							msg := "No api key passed in."
							if k.value != "" {
								msg = "Invalid proxy server token passed."
							}
							if a.Code != 401 || a.Header().Get("WWW-Authenticate") != "Bearer" || !strings.Contains(a.Body.String(), msg) {
								t.Errorf("%s, %s: %d %v %s", m, k.name, a.Code, a.Header(), a.Body)
							}
						}
						want := k.want
						if x.path == "/" && m == "GET" && on {
							want.Hint = "ai-gateway-start"
						}
						got := events.Event{Action: e.Action, Bait: e.Bait, Cluster: e.Cluster, Account: e.Account, GivenTo: e.GivenTo, Detail: e.Detail, Hint: e.Hint}
						if got != want || e.Status != a.Code {
							t.Errorf("%s, %s: recorded as %+v", m, k.name, e)
						}
					}
				}
			})
		}
	}
}
