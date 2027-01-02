package world

import (
	"strings"
	"testing"
	"time"
)

func TestHintedApplications(t *testing.T) {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w, err := New(DefaultConfig(), []byte(strings.Repeat("s", 32)), now, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	count := func() (hinted map[string]bool, stuck, all int) {
		hinted = map[string]bool{}
		for _, c := range w.Clusters() {
			for _, a := range w.Apps(c) {
				all++
				yes := w.Hinted(c, a, now)
				if yes && !a.Custom {
					t.Errorf("%s in %s is not one of the customer", a.Name, c.ID)
				}
				if a.Late(now) {
					stuck++
					if yes != w.HintsOn() {
						t.Errorf("%s in %s hangs, hint %v", a.Name, c.ID, yes)
					}
				} else if yes {
					hinted[c.ID+"-"+a.Name] = true
				}
				for _, p := range []HintPlace{HintNote, HintAnnotation} {
					if got := w.AppHint(Visitor{1}, c, a, now, p); (got != "") != yes {
						t.Errorf("%s in %s: %v, %q", a.Name, c.ID, yes, got)
					}
				}
			}
		}
		return hinted, stuck, all
	}
	if off, _, _ := count(); len(off) != 0 {
		t.Errorf("%d applications with hints while they are off", len(off))
	}
	w.SwitchHints(true)
	some, stuck, all := count()
	t.Logf("%d applications, %d hang and %d others have a hint", all, stuck, len(some))
	if len(some) < all/100 || len(some)+stuck > all/10 {
		t.Errorf("%d and %d of %d are not a few", len(some), stuck, all)
	}
	// The choice lasts: after weeks it is the same, but for those that hang now.
	now = now.Add(40 * day)
	later, _, _ := count()
	gone := 0
	for name := range some {
		if !later[name] {
			gone++
		}
	}
	if gone > len(some)/5 {
		t.Errorf("%d of %d are gone", gone, len(some))
	}
}

// kubectl describe shows 138 bytes of each line.
func TestAnnotationFitsIntoDescribe(t *testing.T) {
	w := testHintWorld(t)
	for _, c := range w.Clusters() {
		for _, a := range w.Apps(c) {
			text := w.AppHint(Visitor{1}, c, a, w.Now(), HintAnnotation)
			if text == "" {
				continue
			}
			for _, l := range strings.Split(text, "\n") {
				if len(l) > describeLine {
					t.Errorf("a line of %d bytes: %s", len(l), l)
				}
			}
			if strings.Join(strings.Fields(text), " ") != w.Hint(Visitor{1}, HintAnnotation) {
				t.Errorf("the words changed: %s", text)
			}
			return
		}
	}
	t.Error("no hint")
}

func testHintWorld(t *testing.T) *World {
	t.Helper()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w, err := New(DefaultConfig(), []byte(strings.Repeat("s", 32)), now, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	w.SwitchHints(true)
	return w
}

// The longest path still fits with a quote, a bracket and a full stop around it.
func TestLongHintPath(t *testing.T) {
	part := "/" + strings.Repeat("a", 40)
	c := DefaultConfig()
	c.Hints.Path = part + part + part + "/" + strings.Repeat("a", 6)
	if err := c.validate(); err != nil {
		t.Errorf("%d characters: %v", len(c.Hints.Path), err)
	}
	w := testHintWorld(t)
	w.Hints.Path, w.Hints.Annotation = c.Hints.Path, `The code is {code}. Put it behind the path ("{path}").`
	for _, l := range strings.Split(wrap(w.Hint(Visitor{1}, HintAnnotation), describeWidth), "\n") {
		if len(l) > describeLine {
			t.Errorf("a line of %d bytes: %s", len(l), l)
		}
	}
	c.Hints.Path += "a"
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "must not be longer than 130 characters, or kubectl describe cuts it, not 131") {
		t.Errorf("%d characters: %v", len(c.Hints.Path), err)
	}
}

// A note must not know of a rollout that hangs before anybody can.
func TestNoHintBeforeTheDeadline(t *testing.T) {
	w := testHintWorld(t)
	n := 0
	for _, c := range w.Clusters() {
		for _, a := range w.Apps(c) {
			if !a.Stuck {
				continue
			}
			before := w.Hinted(c, a, a.Deployed.Add(Deadline-time.Second))
			if !w.Hinted(c, a, a.Deployed.Add(Deadline)) {
				t.Errorf("%s in %s has no hint", a.Name, c.ID)
			}
			if before { // one of the others, which have it at all times
				a.Stuck = false
				if !w.Hinted(c, a, a.Deployed) {
					t.Errorf("%s in %s has its hint too early", a.Name, c.ID)
				}
				continue
			}
			n++
		}
	}
	if n == 0 {
		t.Error("nothing hangs")
	}
}

func TestReservedDomain(t *testing.T) {
	w := testHintWorld(t)
	for d, want := range map[string]bool{
		"halden-hosting.example": true, "a.TEST": true, "a.invalid.": true, "a.internal": true,
		"example.com": false, "notexample": false, "example.internal.com": false, "a.example-hosting": false,
	} {
		if w.Domain = d; w.ReservedDomain() != want {
			t.Errorf("%s: not %v", d, want)
		}
	}
}

func TestWrap(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " a ": "a", "aaa bbb ccc": "aaa bbb\nccc", "aaaaaaaaaaaa b": "aaaaaaaaaaaa\nb", "a\n\n b c\n": "a\n\nb c",
	} {
		if got := wrap(in, 7); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
