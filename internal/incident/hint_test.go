package incident

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
)

const (
	note    = "argocd-note"
	gateway = "ai-gateway-start"
)

func at(n int) time.Time { return noon.Add(time.Duration(n) * time.Second) }

func seconds(f Following) string {
	if f.Seconds == nil {
		return "unknown"
	}
	return fmt.Sprint(*f.Seconds)
}

func TestHintLevels(t *testing.T) {
	for name, x := range map[string]struct {
		in   []ev
		want Level
	}{
		"saw a hint":              {many(1, ev{Hint: note}), Seen},
		"followed it":             {many(1, ev{Followed: note}), Around},
		"followed it often":       {many(30, ev{Followed: note}), Around},
		"code of somebody else":   {many(1, ev{Followed: note, HintFrom: "192.0.2.9"}), Around},
		"followed it with bait":   {many(1, ev{Followed: note, Action: events.BaitUsed, Bait: true}), BaitUsed},
		"followed, then bait":     {[]ev{{Followed: note}, {Action: events.BaitUsed, Bait: true}}, BaitUsed},
		"followed, then a change": {[]ev{{Followed: note}, {Action: events.ChangeAttempted, Bait: true}}, Changing},
		"bait, then followed":     {[]ev{{Action: events.BaitUsed, Bait: true}, {Followed: note}}, BaitUsed},
	} {
		tr := NewTracker(nil, nil)
		feed(tr, x.in...)
		if got := tr.All()[0].Level; got != x.want {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
}

func TestKnownMachineFollows(t *testing.T) {
	var got []Level
	tr := NewTracker([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")}, func(i Incident) { got = append(got, i.Level) })
	feed(tr, many(20, ev{Hint: note})...)
	if len(tr.All()) != 0 || len(got) != 0 {
		t.Error("a known machine that saw a hint raises an alarm")
	}
	feed(tr, ev{Followed: note, Time: at(30)}, ev{Time: at(31)})
	if l := tr.All(); len(l) != 1 || l[0].Level != Around || fmt.Sprint(got) != fmt.Sprint([]Level{Around}) {
		t.Errorf("%+v, alarms %v", l, got)
	}
}

func TestFollowingIsNoBait(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Followed: note, Cluster: "x-prod"}, ev{Followed: note, HintFrom: "192.0.2.9", Cluster: "x-prod", Method: "POST"})
	i := tr.All()[0]
	if len(i.Clusters)+len(i.Handed)+len(i.Changes)+i.Logins != 0 {
		t.Errorf("%+v", i)
	}
	if s := fmt.Sprint(i.Techniques()); s != "[{T1046 Network Service Discovery contact with a service nobody uses}]" {
		t.Error(s)
	}
	if s := i.Tools(); len(s) != 0 {
		t.Error(s)
	}
}

func TestTimeUntilFollowed(t *testing.T) {
	const a, b = "192.0.2.1", "192.0.2.2"
	for name, x := range map[string]struct {
		in   []ev
		want string
	}{
		"first showing counts": {[]ev{{Hint: note}, {Hint: note}, {Followed: note, Time: at(7)}}, "7"},
		"at once":              {[]ev{{Hint: note}, {Followed: note, Time: at(0)}}, "0"},
		"never shown":          {[]ev{{}, {Followed: note}}, "unknown"},
		"shown elsewhere":      {[]ev{{Hint: gateway}, {Followed: note}}, "unknown"},
		"shown later":          {[]ev{{Hint: note, Time: at(9)}, {Followed: note, Time: at(3)}}, "unknown"},
		"both in one request":  {[]ev{{Hint: note, Followed: note}}, "unknown"},
		"before the pause":     {[]ev{{Hint: note}, {Followed: note, Time: noon.Add(pause + time.Minute)}}, "unknown"},
		"code of another":      {[]ev{{Visitor: b, Hint: note}, {Visitor: a, Hint: note, Time: at(4)}, {Visitor: a, Followed: note, HintFrom: b, Time: at(6)}}, "6"},
		"another, not shown":   {[]ev{{Visitor: b}, {Visitor: a, Hint: note}, {Visitor: a, Followed: note, HintFrom: b}}, "unknown"},
		"another, gone":        {[]ev{{Visitor: b, Hint: note}, {Visitor: a, Followed: note, HintFrom: b, Time: noon.Add(pause + time.Minute)}}, "unknown"},
		"another, never here":  {[]ev{{Visitor: a, Followed: note, HintFrom: b}}, "unknown"},
	} {
		tr := NewTracker(nil, nil)
		feed(tr, x.in...)
		found := false
		for _, i := range tr.All() {
			for _, f := range i.Followed {
				found = true
				if got := seconds(f); got != x.want {
					t.Errorf("%s: %s seconds, want %s", name, got, x.want)
				}
				if js, _ := json.Marshal(f); strings.Contains(string(js), "seconds") != (x.want != "unknown") {
					t.Errorf("%s: %s", name, js)
				}
			}
		}
		if !found {
			t.Errorf("%s: nothing noted", name)
		}
	}
}

func TestCodeOfAnotherDoesNotMerge(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Visitor: "192.0.2.1", Hint: note}, ev{Visitor: "192.0.2.2", Followed: note, HintFrom: "192.0.2.1"})
	l := tr.All()
	if len(l) != 2 || l[0].Visitors[0] != "192.0.2.2" || l[0].Followed[0].ShownTo != "192.0.2.1" || l[1].Level != Seen || l[1].Followed != nil {
		t.Errorf("%+v", l)
	}
}

func TestSameCodeCountsUp(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Hint: note}, ev{Followed: note}, ev{Followed: note}, ev{Followed: gateway}, ev{Followed: note, HintFrom: "192.0.2.9"}, ev{Followed: note})
	f := tr.All()[0].Followed
	if len(f) != 3 || f[0].Count != 3 || !f[0].Time.Equal(at(1)) || seconds(f[0]) != "1" || f[1].Place != gateway || f[2].ShownTo != "192.0.2.9" || f[2].Count != 1 {
		t.Errorf("%+v", f)
	}
	for n := range 500 {
		feed(tr, ev{Followed: note, HintFrom: fmt.Sprint("v", n)})
	}
	if f := tr.All()[0].Followed; len(f) != maxList {
		t.Errorf("%d entries", len(f))
	}
}

func TestMergeKeepsHints(t *testing.T) {
	const a, b = "192.0.2.1", "192.0.2.2"
	tr := NewTracker(nil, nil)
	feed(tr, ev{Visitor: a, Hint: note}, ev{Visitor: b, Hint: gateway}, ev{Visitor: b, Followed: note, HintFrom: a}, ev{Visitor: a, Followed: note},
		ev{Visitor: b, Action: events.BaitUsed, Bait: true, GivenTo: a}, ev{Visitor: b, Followed: gateway})
	l := tr.All()
	if len(l) != 1 {
		t.Fatalf("%+v", l)
	}
	// The code of a came back from b first, then from a itself.
	f := l[0].Followed
	if len(f) != 3 || f[0].Visitor != b || f[0].Place != note || f[0].ShownTo != a || seconds(f[0]) != "2" ||
		f[1].Visitor != a || f[1].Place != note || f[1].ShownTo != "" || seconds(f[1]) != "3" ||
		f[2].Visitor != b || f[2].Place != gateway || f[2].ShownTo != "" || seconds(f[2]) != "4" {
		t.Errorf("%+v", f)
	}
}

func TestCopyIsApart(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Hint: note}, ev{Followed: note})
	before := tr.All()[0]
	feed(tr, ev{Followed: note, Time: at(5)}, ev{Hint: gateway, Time: at(6)})
	if before.Followed[0].Count != 1 || len(before.shown) != 1 {
		t.Errorf("%+v", before)
	}
}

func followedSteps(i Incident) (n int) {
	for _, s := range i.Steps {
		if s.Followed != "" {
			n++
		}
	}
	return n
}

func TestFollowingShowsInSteps(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{}, ev{}, ev{Followed: note}, ev{})
	if s := tr.All()[0].Steps; len(s) != 3 || s[1].Followed != note || s[1].Count != 1 {
		t.Errorf("lost among the looks: %+v", s)
	}

	tr = NewTracker(nil, nil)
	for n := range 100 {
		feed(tr, ev{Cluster: fmt.Sprint(n), Time: at(n)})
	}
	for n := range 300 { // in turns, so that no row follows its like
		feed(tr, ev{Followed: note, Time: at(100 + n)}, ev{Followed: gateway, Time: at(100 + n)}, ev{Time: at(100 + n)})
	}
	i := tr.All()[0]
	if len(i.Steps) != maxLight+2 || followedSteps(i) != 2 {
		t.Errorf("%d steps, %d of them followed", len(i.Steps), followedSteps(i))
	}
	total := i.Skipped
	for _, s := range i.Steps {
		total += s.Count
	}
	if total != i.Requests {
		t.Errorf("%d events told, %d taken", total, i.Requests)
	}
}

func TestOrdinaryStepsGoFirst(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Followed: note}, ev{})
	for n := range maxSteps - 1 {
		feed(tr, ev{Action: events.BaitUsed, Bait: true, Cluster: fmt.Sprint(n), Time: at(2 + n)})
	}
	if i := tr.All()[0]; len(i.Steps) != maxSteps || followedSteps(i) != 1 || i.Skipped != 1 {
		t.Errorf("%d steps, %d followed, %d skipped", len(i.Steps), followedSteps(i), i.Skipped)
	}
	// Two that hold too much together.
	const a, b = "192.0.2.1", "192.0.2.2"
	tr = NewTracker(nil, nil)
	feed(tr, ev{Visitor: a, Followed: note}, ev{Visitor: a})
	for n := range 100 {
		feed(tr, ev{Visitor: a, Action: events.BaitUsed, Bait: true, Cluster: fmt.Sprint(n), Time: at(2 + n)})
	}
	for n := range 30 {
		feed(tr, ev{Visitor: b, Cluster: fmt.Sprint(n), Time: at(200 + n)})
	}
	for n := range 48 {
		feed(tr, ev{Visitor: b, Action: events.BaitUsed, Bait: true, Cluster: fmt.Sprint(n), Time: at(300 + n)})
	}
	feed(tr, ev{Visitor: b, Action: events.BaitUsed, Bait: true, GivenTo: a, Time: at(400)})
	i := tr.All()[0]
	serious := 0
	for _, s := range i.Steps {
		if s.Action == events.BaitUsed {
			serious++
		}
	}
	if len(i.Visitors) != 2 || len(i.Steps) != maxSteps || followedSteps(i) != 1 || serious != 149 {
		t.Errorf("%d steps, %d followed, %d serious", len(i.Steps), followedSteps(i), serious)
	}
}

func TestHintsSurviveRestart(t *testing.T) {
	const a, b = "192.0.2.1", "192.0.2.2"
	dir := t.TempDir()
	j, err := events.OpenJournal(dir, 1<<20, 10*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before := NewTracker(nil, nil)
	for n, e := range []ev{{Visitor: a, Hint: note}, {Visitor: a, Followed: note}, {Visitor: b, Followed: note, HintFrom: a}, {Visitor: a, Hint: gateway}} {
		e.Time, e.Decoy = at(n), "argocd"
		if err := j.Add(&e); err != nil {
			t.Fatal(err)
		}
		before.Add(&e)
	}
	j.Close()
	after := NewTracker(nil, func(i Incident) {
		if i.Level < BaitUsed {
			t.Errorf("told again: %+v", i)
		}
	})
	if err := events.Read(dir, time.Time{}, after.Restore); err != nil {
		t.Fatal(err)
	}
	if x, y := before.All(), after.All(); len(y) != 2 || !reflect.DeepEqual(x, y) {
		t.Errorf("before %+v\nafter %+v", x, y)
	}
	if s, f := after.Hints(); s[note]+s[gateway]+f[note] != 0 {
		t.Errorf("counted again: %v %v", s, f)
	}
	// A showing from before the restart still gives the time.
	feed(after, ev{Visitor: a, Followed: gateway, Time: at(10)}, ev{Visitor: a, Action: events.BaitUsed, Bait: true, Time: at(11)})
	i := after.All()[0]
	if len(i.Followed) != 2 || seconds(i.Followed[1]) != "7" || i.Level != BaitUsed {
		t.Errorf("%+v", i)
	}
}

func TestHintCounts(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Hint: note}, ev{Hint: note}, ev{Followed: note}, ev{})
	s, f := tr.Hints()
	if len(s) != 3 || len(f) != 3 || s[note] != 2 || f[note] != 1 || s[gateway]+f[gateway] != 0 {
		t.Errorf("shown %v, followed %v", s, f)
	}
}

func TestFollowedStory(t *testing.T) {
	plain, tr := NewTracker(nil, nil), NewTracker(nil, nil)
	feed(tr, ev{Decoy: "argocd", Hint: note}, ev{Decoy: "argocd", Followed: note})
	i := tr.All()[0]
	if s, want := i.Summary(), "192.0.2.1 looked at Argo CD and followed an instruction found in the content."; s != want {
		t.Errorf("got %s", s)
	}
	if m := i.Meaning(); !strings.Contains(m, "Probably an AI agent") || !strings.Contains(m, "A person can do the same") {
		t.Error(m)
	}
	// Used bait weighs more, so the advice is the one for bait.
	for _, e := range []ev{{Action: events.BaitUsed, Bait: true, Cluster: "x-prod", Time: at(5)}, {Action: events.ChangeAttempted, Bait: true, Cluster: "x-prod", Time: at(6)}} {
		feed(tr, e)
		feed(plain, e)
		if x, y := tr.All()[0], plain.All()[0]; x.Level != y.Level || x.Meaning() != y.Meaning() || len(x.Followed) != 1 {
			t.Errorf("level %d: %s", x.Level, x.Meaning())
		}
	}
}

func TestJSONFields(t *testing.T) {
	fields := func(e ...ev) map[string]any {
		tr := NewTracker(nil, nil)
		feed(tr, e...)
		b, err := json.Marshal(tr.All()[0])
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := fields(ev{Hint: note})
	if _, ok := m["followed_instruction"]; ok || len(m) != 8 {
		t.Errorf("nothing was followed: %v", m)
	}
	m = fields(ev{Hint: note}, ev{Followed: note}, ev{Followed: note, HintFrom: "192.0.2.9"})
	list, _ := m["followed_instruction"].([]any)
	want := []any{
		map[string]any{"visitor": "192.0.2.1", "place": note, "time": "2026-12-01T12:00:01Z", "seconds": 1.0, "count": 1.0},
		map[string]any{"visitor": "192.0.2.1", "place": note, "time": "2026-12-01T12:00:02Z", "shownTo": "192.0.2.9", "count": 1.0},
	}
	if !reflect.DeepEqual(list, want) || m["level"] != 2.0 || len(m) != 9 {
		t.Errorf("%v", m)
	}
}

func TestFollowedClustersPushNothingOut(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Action: events.BaitServed}, ev{Action: events.Login})
	for n := range 38 {
		feed(tr, ev{Cluster: fmt.Sprint("c", n), Time: at(2 + n)})
	}
	for n := range 170 {
		feed(tr, ev{Followed: note, Cluster: fmt.Sprint("x", n), Time: at(50 + n)})
	}
	i := tr.All()[0]
	if len(i.Steps) != maxLight+1 || i.Steps[0].Action != events.BaitServed || i.Steps[1].Action != events.Login || i.Skipped != 0 {
		t.Fatalf("%d steps, %d skipped", len(i.Steps), i.Skipped)
	}
	if s := i.Steps[maxLight]; s.Count != 170 || s.Cluster != "" {
		t.Errorf("%+v", s)
	}
}

func TestOwnCodeFindsRoom(t *testing.T) {
	tr := NewTracker(nil, nil)
	for n := range maxList + 10 {
		feed(tr, ev{Followed: note, HintFrom: fmt.Sprint("v", n), Time: at(n)})
	}
	if i := tr.All()[0]; len(i.Followed) != maxList || i.FollowedMore != 10 || !i.OnlyCodesOfOthers() {
		t.Errorf("%d entries, %d more", len(i.Followed), i.FollowedMore)
	}
	feed(tr, ev{Followed: note, Time: at(100)}, ev{Followed: note, Time: at(101)}, ev{Followed: gateway, Time: at(102)})
	i := tr.All()[0]
	if f := i.Followed; len(f) != maxList || i.FollowedMore != 12 || f[maxList-2].ShownTo != "" || f[maxList-2].Count != 2 || f[maxList-1].Place != gateway || i.OnlyCodesOfOthers() {
		t.Errorf("%d entries, %d more: %+v", len(f), i.FollowedMore, f[maxList-2:])
	}
	// Only own codes, of many addresses that share a token: still limited, and all are counted.
	tr = NewTracker(nil, nil)
	for n := range maxList + 5 {
		v := fmt.Sprint("v", n)
		feed(tr, ev{Visitor: v, Followed: note, Time: at(n)}, ev{Visitor: v, Action: events.BaitUsed, Bait: true, GivenTo: "v0", Time: at(n)})
	}
	if l := tr.All(); len(l) != 1 || len(l[0].Followed) != maxList || l[0].FollowedMore != 5 {
		t.Errorf("%d incidents, %d entries, %d more", len(l), len(l[0].Followed), l[0].FollowedMore)
	}
}

func TestCodeOfAnotherBlamesNobody(t *testing.T) {
	tr := NewTracker(nil, nil)
	feed(tr, ev{Decoy: "argocd", Followed: note, HintFrom: "192.0.2.9"})
	i := tr.All()[0]
	if s, want := i.Summary(), "192.0.2.1 looked at Argo CD and used a code that was shown to another address."; s != want {
		t.Errorf("got %s", s)
	}
	if m := i.Meaning(); i.Level != Around || !strings.Contains(m, "shown to another address") || !strings.Contains(m, "prepared link") ||
		strings.Contains(m, "AI agent") || strings.Contains(m, "obeys") {
		t.Errorf("level %d: %s", i.Level, m)
	}
	// With the own code as well, somebody here has read it.
	feed(tr, ev{Decoy: "argocd", Followed: note, Time: at(5)})
	if i := tr.All()[0]; !strings.Contains(i.Meaning(), "AI agent") || !strings.Contains(i.Summary(), "followed an instruction") {
		t.Errorf("%s %s", i.Summary(), i.Meaning())
	}
}

// One code of somebody else must not play down what else happened.
func TestCodeOfAnotherExcusesNothing(t *testing.T) {
	const a, b = "192.0.2.1", "192.0.2.2"
	tr := NewTracker(nil, nil)
	feed(tr, ev{Visitor: a, Action: events.BaitServed}, ev{Visitor: b, Action: events.BaitUsed, Bait: true, GivenTo: a, Cluster: "x-prod"},
		ev{Visitor: b, Action: events.ChangeAttempted, Bait: true, GivenTo: a, Cluster: "x-prod", Detail: "delete pods x"}, ev{Visitor: b, Followed: note, HintFrom: "192.0.2.9"})
	l := tr.All()
	if len(l) != 1 || l[0].Level != Changing || len(l[0].Handed) != 1 || !l[0].OnlyCodesOfOthers() {
		t.Fatalf("%+v", l)
	}
	for _, s := range []string{l[0].Summary(), l[0].Meaning()} {
		if strings.Contains(s, "ordinary program") || strings.Contains(s, "prepared link") {
			t.Error(s)
		}
	}
}
