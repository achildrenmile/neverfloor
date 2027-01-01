package incident

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
)

var noon = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type ev = events.Event

func feed(t *Tracker, list ...ev) {
	for n, e := range list {
		if e.Time.IsZero() {
			e.Time = noon.Add(time.Duration(n) * time.Second)
		}
		if e.Visitor == "" {
			e.Visitor = "192.0.2.1"
		}
		if e.Decoy == "" {
			e.Decoy = "kubernetes"
		}
		t.Add(&e)
	}
}

func many(n int, e ev) (out []ev) {
	for range n {
		out = append(out, e)
	}
	return out
}

func TestLevels(t *testing.T) {
	for name, x := range map[string]struct {
		in   []ev
		want Level
	}{
		"one request":             {many(1, ev{}), Seen},
		"a few":                   {many(5, ev{}), Around},
		"login":                   {many(1, ev{Action: events.Login}), Around},
		"saw bait":                {many(1, ev{Action: events.BaitServed}), Around},
		"used bait":               {many(1, ev{Action: events.BaitUsed, Bait: true}), BaitUsed},
		"scanner posts something": {many(1, ev{Action: events.ChangeAttempted}), Around},
		"scanner posts to Argo":   {many(1, ev{Action: events.ChangeAttempted, Decoy: "argocd"}), Around},
		"change with bait":        {many(1, ev{Action: events.ChangeAttempted, Bait: true}), Changing},
		"change of a real app":    {many(1, ev{Action: events.ChangeAttempted, Decoy: "argocd", Cluster: "x-prod"}), Changing},
	} {
		tr := NewTracker(nil, nil)
		feed(tr, x.in...)
		if got := tr.All()[0].Level; got != x.want {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
}

func TestAlarmOnlyWhenItGetsWorse(t *testing.T) {
	var got []Level
	tr := NewTracker(nil, func(i Incident) { got = append(got, i.Level) })
	feed(tr, append(many(20, ev{}), ev{Action: events.BaitUsed, Bait: true}, ev{Action: events.BaitUsed, Bait: true}, ev{})...)
	if fmt.Sprint(got) != fmt.Sprint([]Level{Seen, Around, BaitUsed}) {
		t.Errorf("alarms %v", got)
	}
}

func TestKnownMachines(t *testing.T) {
	tr := NewTracker([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::/48")}, nil)
	feed(tr, many(50, ev{Action: events.Login})...)
	feed(tr, ev{Visitor: "2001:db8:0:7::/64"})
	if l := tr.All(); len(l) != 0 {
		t.Errorf("the monitoring raises an alarm: %v", l)
	}
	feed(tr, ev{Visitor: "192.0.2.99"}, ev{Visitor: "2001:db8:1::/64"})
	if len(tr.All()) != 2 {
		t.Error("strangers are taken for known ones")
	}
	feed(tr, ev{Action: events.BaitUsed, Bait: true})
	if l := tr.All(); len(l) != 3 || l[0].Level != BaitUsed && l[1].Level != BaitUsed && l[2].Level != BaitUsed {
		t.Error("a known machine may use bait")
	}
}

func TestTokenMovesOn(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Visitor: "192.0.2.1", Action: events.BaitServed, Decoy: "argocd"}, ev{Visitor: "192.0.2.2"},
		ev{Visitor: "192.0.2.2", Action: events.BaitUsed, Bait: true, GivenTo: "192.0.2.1", Cluster: "x-prod"}, ev{Visitor: "192.0.2.1"})
	l := tr.All()
	if len(l) != 1 || len(l[0].Visitors) != 2 || l[0].Requests != 4 || l[0].Level != BaitUsed {
		t.Fatalf("%+v", l)
	}
	if !strings.Contains(l[0].Summary(), "2 addresses that share a token") || !strings.Contains(l[0].Summary(), "was used by another") {
		t.Error(l[0].Summary())
	}
}

func TestPauseMakesTwo(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{}, ev{Time: noon.Add(pause - time.Minute)}, ev{Time: noon.Add(3 * pause)})
	if l := tr.All(); len(l) != 2 || l[1].Requests != 2 || l[0].ID == l[1].ID {
		t.Errorf("%+v", l)
	}
}

func TestFloodHidesNothing(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Visitor: "bad", Action: events.ChangeAttempted, Bait: true})
	for n := range 6000 {
		feed(tr, ev{Visitor: fmt.Sprint("v", n), Time: noon.Add(time.Duration(n) * time.Second)})
	}
	if len(tr.open) > maxOpen || len(tr.closed) > maxClosed {
		t.Errorf("%d open, %d closed", len(tr.open), len(tr.closed))
	}
	found := false
	for _, i := range tr.All() {
		found = found || i.Level == Changing
	}
	if !found {
		t.Error("the serious incident got lost")
	}
	one := NewTracker(nil, nil)
	for n := range 2000 { // steps that cannot be put together
		feed(one, ev{Cluster: fmt.Sprint(n)})
	}
	feed(one, ev{Action: events.ChangeAttempted, Bait: true, Detail: "delete pods x"})
	i := one.All()[0]
	if len(i.Steps) > maxSteps || i.Steps[len(i.Steps)-1].Action != events.ChangeAttempted || i.Skipped+len(i.Steps) != 2001 {
		t.Errorf("%d steps, %d skipped", len(i.Steps), i.Skipped)
	}
}

func TestMeaningTellsBaitApart(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Decoy: "argocd", Action: events.ChangeAttempted, Cluster: "x-prod"}, ev{Visitor: "b", Bait: true, Action: events.ChangeAttempted, Cluster: "x-prod"})
	for _, i := range tr.All() {
		if strings.Contains(i.Meaning(), "on purpose") != (len(i.Clusters) > 0) {
			t.Errorf("%v: %s", i.Visitors, i.Meaning())
		}
	}
}

func TestStory(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Decoy: "argocd", Action: events.BaitServed, Agent: "curl/8"}, ev{Bait: true, Action: events.BaitUsed, Cluster: "x-prod", Agent: "kubectl/v1.38"},
		ev{Bait: true, Action: events.ChangeAttempted, Cluster: "x-prod", Detail: "delete deployments a/b"}, ev{Bait: true, Action: events.ChangeAttempted, Cluster: "x-prod", Detail: "create pods/exec a/b"})
	i := tr.All()[0]
	if s, want := i.Summary(), "192.0.2.1 looked at Argo CD, used bait for one cluster and tried 2 different changes."; s != want {
		t.Errorf("got %s", s)
	}
	ids := fmt.Sprint(i.Techniques())
	for _, id := range []string{"T1552", "T1078", "T1613", "T1485", "T1609"} {
		if !strings.Contains(ids, id) {
			t.Errorf("%s is missing in %s", id, ids)
		}
	}
	if fmt.Sprint(i.Tools()) != "[curl or wget kubectl]" {
		t.Error(i.Tools())
	}
}
