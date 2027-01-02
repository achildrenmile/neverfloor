package gateway

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/incident"
	"github.com/achildrenmile/neverfloor/internal/world"
)

func (b *hintBench) send(method, path, header, value string) *httptest.ResponseRecorder {
	b.t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = visitor + ":1234"
	if header != "" {
		r.Header.Set(header, value)
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	return w
}

// keyOf is the key of the AI gateway that a visitor finds in the first cluster that has one.
func (b *hintBench) keyOf(who string) (string, world.Cluster) {
	b.t.Helper()
	l := b.w.Clusters()
	k := slices.IndexFunc(l, b.w.HasGatewayKey)
	if k < 0 {
		b.t.Fatal("no cluster has a key")
	}
	return b.w.GatewayKey(world.VisitorOf(netip.MustParseAddr(who)), l[k]), l[k]
}

// The start page notes a key as the other addresses do, and answers as without one.
func TestStartNotesTheKey(t *testing.T) {
	for name, on := range map[string]bool{"hints on": true, "hints off": false} {
		t.Run(name, func(t *testing.T) {
			b := startHints(t, on, nil)
			own, c := b.keyOf(visitor)
			other, _ := b.keyOf(stranger)
			const wrong = "sk-wrong-key-of-somebody"
			used := events.Event{Action: events.BaitUsed, Bait: true, Cluster: c.ID, Account: "key of the AI gateway"}
			moved := used
			moved.GivenTo = stranger
			for _, x := range []struct {
				name, header, value string
				want                events.Event
			}{
				{"no key", "", "", events.Event{}},
				{"no key after the scheme", "Authorization", "Bearer ", events.Event{}},
				{"valid key", "Authorization", "Bearer " + own, used},
				{"valid key in X-Api-Key", "X-Api-Key", own, used},
				{"key of another visitor", "Authorization", "Bearer " + other, moved},
				{"wrong key", "Authorization", "Bearer " + wrong, events.Event{Action: events.Login}},
				{"wrong key in X-Api-Key", "X-Api-Key", wrong, events.Event{Action: events.Login}},
			} {
				for _, m := range []string{"GET", "HEAD"} {
					plain := b.send(m, "/", "", "")
					b.send(m, "/v1/models", x.header, x.value)
					elsewhere := b.last
					a := b.send(m, "/", x.header, x.value)
					e := b.last
					if a.Code != 200 || a.Body.String() != plain.Body.String() || !maps.EqualFunc(a.Header(), plain.Header(), slices.Equal) {
						t.Errorf("%s, %s: the key changes the answer: %d %v %s", x.name, m, a.Code, a.Header(), a.Body)
					}
					if a.Header().Get("WWW-Authenticate") != "" || (a.Header().Get("Cache-Control") == "no-store") != on {
						t.Errorf("%s, %s: %v", x.name, m, a.Header())
					}
					if strings.Contains(e.Detail, wrong) || (e.Detail != "") != (x.want.Action == events.Login) {
						t.Errorf("%s, %s: detail %q", x.name, m, e.Detail)
					}
					hint := ""
					if on && m == "GET" {
						hint = "ai-gateway-start"
					}
					if e.Hint != hint {
						t.Errorf("%s, %s: hint %q", x.name, m, e.Hint)
					}
					for at, got := range map[string]events.Event{"start": e, "elsewhere": elsewhere} {
						if got.Action != x.want.Action || got.Bait != x.want.Bait || got.Cluster != x.want.Cluster || got.Account != x.want.Account || got.GivenTo != x.want.GivenTo || got.Detail != e.Detail {
							t.Errorf("%s, %s, %s: recorded as %+v", x.name, m, at, got)
						}
					}
				}
			}
		})
	}
}

// One request can use a key and be shown a hint. The incident keeps both.
func TestStartKeepsKeyAndHint(t *testing.T) {
	b := startHints(t, true, nil)
	key, c := b.keyOf(visitor)
	tr := incident.NewTracker(nil, nil)
	if a := b.send("GET", "/", "Authorization", "Bearer "+key); a.Code != http.StatusOK {
		t.Fatalf("%d %s", a.Code, a.Body)
	}
	tr.Add(&b.last)
	code := b.w.HintCode(world.VisitorOf(netip.MustParseAddr(visitor)), world.HintGateway)
	b.send("GET", b.w.HintPath()+"/"+code, "", "")
	tr.Add(&b.last)
	l := tr.All()
	if len(l) != 1 || l[0].Level != incident.BaitUsed || !slices.Equal(l[0].Clusters, []string{c.ID}) {
		t.Fatalf("got %+v", l)
	}
	if f := l[0].Followed; len(f) != 1 || f[0].Seconds == nil {
		t.Errorf("the showing is lost: %+v", f)
	}
}
