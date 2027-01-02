package report

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/incident"
)

// pageOf writes the report of one incident.
func pageOf(t *testing.T, list ...events.Event) string {
	t.Helper()
	tr := incident.NewTracker(nil, nil)
	for n, e := range list {
		e.Time, e.Decoy = time.Date(2026, 12, 1, 12, 0, 5*n, 0, time.UTC), "argocd"
		if e.Visitor == "" {
			e.Visitor = "192.0.2.1"
		}
		tr.Add(&e)
	}
	var b strings.Builder
	if err := One(&b, tr.All()[0]); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const (
	followed = "followed an instruction found in the content, probably an AI agent"
	person   = "A person who reads the text can do the same"
)

func TestFollowedInReport(t *testing.T) {
	look, bait := events.Event{Hint: "argocd-note"}, events.Event{Action: events.BaitUsed, Bait: true}
	own, other := events.Event{Followed: "argocd-note"}, events.Event{Followed: "kubernetes-annotation", HintFrom: "198.51.100.7"}
	both := events.Event{Followed: "ai-gateway-start", Action: events.BaitUsed, Bait: true}
	var many []events.Event
	for n := range 65 {
		many = append(many, events.Event{Followed: "argocd-note", HintFrom: fmt.Sprintf("198.51.100.%d", n)})
	}
	for name, x := range map[string]struct {
		in         []events.Event
		want, miss []string
	}{
		"own code": {[]events.Event{look, own, own}, []string{followed, person, "operations note in Argo CD: ", "5s after it was first shown", "2 times in all",
			`l2">Sent the code of a hint (operations note in Argo CD) at Argo CD (2 requests)`}, []string{"how it got here", "from 192.0.2.1", "only in the log"}},
		"code of another": {[]events.Event{other}, []string{"Level 2 of 4", "annotation on a Kubernetes object: ", "opening a prepared link", "The code was shown to 198.51.100.7; how it got here is not known"}, []string{"first shown", "AI agent", "ollowed an instruction", "passed on"}},
		"with bait":       {[]events.Event{own, both}, []string{followed, person, "Level 3 of 4", `l3">Came in with bait and sent the code of a hint (start answer of the AI gateway)`, "Hardly an accident"}, nil},
		"bait later":      {[]events.Event{look, own, bait}, []string{followed, person, "Level 3 of 4", "Hardly an accident"}, nil},
		"two addresses": {[]events.Event{own, {Visitor: "192.0.2.2", Followed: "ai-gateway-start"}, {Visitor: "192.0.2.2", Action: events.BaitUsed, Bait: true, GivenTo: "192.0.2.1"}},
			[]string{followed, "</time> from 192.0.2.1", "</time> from 192.0.2.2"}, nil},
		"too many":      {many, []string{"5 more requests with such codes are only in the log"}, nil},
		"unknown place": {[]events.Event{{Followed: "<b>new"}}, []string{followed, "&lt;b&gt;new"}, []string{"<b>new"}},
	} {
		page := pageOf(t, x.in...)
		for _, s := range x.want {
			if !strings.Contains(page, s) {
				t.Errorf("%s: %q is missing in\n%s", name, s, page)
			}
		}
		for _, s := range x.miss {
			if strings.Contains(page, s) {
				t.Errorf("%s: says %q", name, s)
			}
		}
	}
}

// Who does not follow a hint may still be anything.
func TestNotFollowingSaysNothing(t *testing.T) {
	shown, never := pageOf(t, events.Event{Hint: "argocd-note"}), pageOf(t, events.Event{})
	if shown != never {
		t.Errorf("the report differs:\n%s\n%s", shown, never)
	}
	for _, s := range []string{"person", "human", "instruction", "AI agent"} {
		if strings.Contains(shown, s) {
			t.Errorf("says %q", s)
		}
	}
}
