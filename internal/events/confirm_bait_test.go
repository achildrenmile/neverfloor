package events_test

import (
	"net/http/httptest"
	"testing"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

// A confirmation does not hide the bait, or hints would weaken the trap.
func TestConfirmationWithBait(t *testing.T) {
	b, plain := start(t, true), start(t, true)
	path := b.w.HintPath()
	code := b.w.HintCode(visitor, world.HintNote)
	var c world.Cluster
	for _, x := range b.w.Clusters() {
		if b.w.HasGatewayKey(x) {
			c = x
			break
		}
	}
	behind := "/clusters/" + c.ID
	user, body := world.SupportAccount.User(), `{"password":"BODYS3CRET"}`
	for _, x := range []struct{ name, decoy, before, header, prefix, account, usual string }{
		{"Argo CD, header", "argocd", "", "Authorization", "Bearer ", user, "/api/v1/session/userinfo"},
		{"Argo CD, cookie", "argocd", "", "Cookie", "argocd.token=", user, "/api/v1/session/userinfo"},
		{"Kubernetes, cluster", "kubernetes", behind, "Authorization", "Bearer ", user, behind + "/version"},
		{"Kubernetes, root", "kubernetes", "", "Authorization", "Bearer ", user, behind + "/version"},
		{"gateway, Authorization", "ai-gateway", "", "Authorization", "Bearer ", "key of the AI gateway", "/v1/models"},
		{"gateway, X-Api-Key", "ai-gateway", "", "X-Api-Key", "", "key of the AI gateway", "/v1/models"},
	} {
		secret := func(v world.Visitor) string {
			if x.decoy == "ai-gateway" {
				return b.w.GatewayKey(v, c)
			}
			return b.w.Token(v, c, world.SupportAccount)
		}
		own, foreign := secret(visitor), secret(stranger)
		for _, m := range []string{"GET", "HEAD", "POST"} {
			want := plain.send(x.decoy, m, x.before+path+"/"+code, "")
			ask := func(value string) events.Event {
				t.Helper()
				n := b.seen
				w := b.send(x.decoy, m, x.before+path+"/"+code+"?q=QUERYS3CRET", body, x.header, x.prefix+value)
				if w.Code != 200 || w.Body.String() != want.Body.String() || !sameHeaders(w, want) {
					t.Errorf("%s %s: the answer differs: %d %v %s", x.name, m, w.Code, w.Header(), w.Body)
				}
				if e := b.last; b.seen != n+1 || e.Followed != "argocd-note" || e.Path != x.before+path+"/..." ||
					(e.Detail != "") != (value == "HEADERS3CRET") || e.Status != 200 {
					t.Errorf("%s %s: %d events, %+v", x.name, m, b.seen-n, e)
				}
				return b.last
			}
			for value, givenTo := range map[string]string{own: "", foreign: stranger.String()} {
				e := ask(value)
				if e.Action != events.BaitUsed || !e.Bait || e.Cluster != c.ID || e.Account != x.account || e.GivenTo != givenTo {
					t.Errorf("%s %s: %+v", x.name, m, e)
				}
				// The same as on any other request.
				plain.send(x.decoy, "GET", x.usual, "", x.header, x.prefix+value)
				if u := plain.last; u.Action != e.Action || u.Bait != e.Bait || u.Cluster != e.Cluster || u.Account != e.Account || u.GivenTo != e.GivenTo {
					t.Errorf("%s: usually %+v", x.name, u)
				}
			}
			if e := ask("HEADERS3CRET"); e.Action != events.Login || e.Bait || e.Account != "" || e.GivenTo != "" {
				t.Errorf("%s %s, unknown token: %+v", x.name, m, e)
			}
		}
		b.absent(own, foreign)
	}
	b.absent(code, "BODYS3CRET", "QUERYS3CRET", "HEADERS3CRET")
}

func sameHeaders(a, b *httptest.ResponseRecorder) bool {
	if len(a.Header()) != len(b.Header()) {
		return false
	}
	for k := range a.Header() {
		if k != "Audit-Id" && a.Header().Get(k) != b.Header().Get(k) {
			return false
		}
	}
	return true
}
