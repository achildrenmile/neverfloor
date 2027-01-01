package world

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

var epoch = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func testWorld(t *testing.T, secret byte, after time.Duration) *World {
	t.Helper()
	w, err := New(DefaultConfig(), bytes.Repeat([]byte{secret}, 32), epoch, func() time.Time { return epoch.Add(after) })
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestClustersAreUniqueAndFound(t *testing.T) {
	w := testWorld(t, 1, 0)
	seen := map[string]bool{}
	for _, c := range w.Clusters() {
		if seen[c.ID] {
			t.Fatalf("%s comes twice", c.ID)
		}
		seen[c.ID] = true
		if got, ok := w.Cluster(c.ID); !ok || got != c {
			t.Fatalf("%s: found %v %v", c.ID, got, ok)
		}
	}
	for _, id := range []string{"", "-", "nobody-prod", "x"} {
		if _, ok := w.Cluster(id); ok {
			t.Errorf("%q must not exist", id)
		}
	}
}

func TestWorldGrowsAndStays(t *testing.T) {
	a, b := testWorld(t, 1, 0), testWorld(t, 1, 100*day)
	if b.CustomerCount() != a.CustomerCount()+11 {
		t.Errorf("customers: %d, then %d", a.CustomerCount(), b.CustomerCount())
	}
	later := b.Clusters()
	moved := false
	for i, c := range a.Clusters() {
		if later[i] != c {
			t.Fatalf("cluster %d changed from %v to %v", i, c, later[i])
		}
		for j, s := range a.Support(c) {
			if b.Support(c)[j] != s {
				t.Fatalf("%s leads somewhere else later", c.ID)
			}
		}
		for j, x := range a.Apps(c) {
			y := b.Apps(c)[j]
			if x.Name != y.Name || x.Created != y.Created {
				t.Fatalf("%s: %v became %v", c.ID, x, y)
			}
			if y.Deployed.After(b.Now()) || x.Deployed.After(a.Now()) {
				t.Fatalf("%s: rollout in the future", c.ID)
			}
			moved = moved || y.Rollout > x.Rollout
		}
	}
	if !moved {
		t.Error("nothing was rolled out in 100 days")
	}
}

func TestInstallationsDiffer(t *testing.T) {
	if testWorld(t, 1, 0).Clusters()[0].ID == testWorld(t, 2, 0).Clusters()[0].ID {
		t.Error("two secrets gave the same first customer")
	}
}

func TestLeaksAndTrail(t *testing.T) {
	for secret := byte(1); secret < 20; secret++ {
		w := testWorld(t, secret, 0)
		kinds := map[Leak]int{}
		dead := 0
		all := w.Clusters()
		for _, c := range all {
			k, app := w.LeakOf(c)
			kinds[k]++
			if !app.Custom {
				t.Fatalf("leak in %s", app.Name)
			}
			next := w.Support(c)
			if len(next) == 0 {
				dead++
				if k != NoLeak {
					t.Errorf("%s has a leak but leads nowhere", c.ID)
				}
			}
			for _, n := range next {
				if n.ID == c.ID {
					t.Errorf("%s leads to itself", c.ID)
				}
			}
		}
		if share := float64(kinds[NoLeak]) / float64(len(all)); share < .75 || share > .92 {
			t.Errorf("secret %d: %.0f%% clean", secret, share*100)
		}
		if kinds[HelmValue]*kinds[EnvVar]*kinds[ConfigMap] == 0 {
			t.Errorf("secret %d: a kind of leak is missing: %v", secret, kinds)
		}
		if dead == 0 {
			t.Errorf("secret %d: no dead ends", secret)
		}
	}
}

func TestToken(t *testing.T) {
	w := testWorld(t, 1, 0)
	c, other := w.Clusters()[0], w.Clusters()[5]
	a := DeployAccount(w.Apps(c)[0])
	v := VisitorOf(netip.MustParseAddr("192.0.2.7"))
	tok := w.Token(v, c, a)
	if tok != w.Token(v, c, a) {
		t.Error("the same visitor must see the same token")
	}
	if got, to, ok := w.CheckToken(c, tok); !ok || got != a || to != v || to.String() != "192.0.2.7" {
		t.Errorf("got %v %v %v", got, to, ok)
	}
	if _, _, ok := w.CheckToken(other, tok); ok {
		t.Error("token works on another cluster")
	}
	if _, _, ok := testWorld(t, 2, 0).CheckToken(c, tok); ok {
		t.Error("token works in another installation")
	}
	bad := []byte(tok)
	for i := range bad { // every single character counts, except the unused last bits
		if i == len(bad)-1 || bad[i] == '.' {
			continue
		}
		old := bad[i]
		bad[i] = 'A'
		if old == 'A' {
			bad[i] = 'B'
		}
		if _, _, ok := w.CheckToken(c, string(bad)); ok {
			t.Fatalf("changed character %d goes unnoticed", i)
		}
		bad[i] = old
	}
	if w.Token(VisitorOf(netip.MustParseAddr("192.0.2.8")), c, a) == tok {
		t.Error("two visitors share a token")
	}
}

func TestVisitor(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7": "192.0.2.7", "::ffff:192.0.2.7": "192.0.2.7",
		"2001:db8:1:2:3::4": "2001:db8:1:2::/64",
	} {
		if got := VisitorOf(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func TestOpenKeepsTheSecret(t *testing.T) {
	dir := t.TempDir()
	a, err := Open(dir, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(dir, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.secret, b.secret) || !a.epoch.Equal(b.epoch) {
		t.Error("the second start gave another world")
	}
}

func FuzzCheckToken(f *testing.F) {
	w, _ := New(DefaultConfig(), bytes.Repeat([]byte{1}, 32), epoch, func() time.Time { return epoch })
	c := w.Clusters()[0]
	good := w.Token(Visitor{}, c, SupportAccount)
	f.Add(good)
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, s string) {
		if _, _, ok := w.CheckToken(c, s); ok && s[:len(s)-1] != good[:len(good)-1] {
			t.Errorf("accepted %q", s)
		}
	})
}

// A rollout that hangs must look the way Kubernetes leaves it: the old pods go
// on, one new one waits for an image that does not exist.
func TestStuckRollout(t *testing.T) {
	w, err := New(DefaultConfig(), bytes.Repeat([]byte{7}, 32), time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), func() time.Time { return time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	stuck := 0
	for _, c := range w.Clusters() {
		for _, a := range w.Apps(c) {
			sets := a.Sets()
			pods := 0
			for i, s := range sets {
				pods += s.Size
				if s.Rollout != a.Rollout-i || i > 0 && !s.Deployed.Before(sets[i-1].Deployed) || s.Deployed.Before(a.Created) || a.Custom && i > 0 && s.Image == sets[i-1].Image {
					t.Fatalf("%s %s: set %d is %+v", c.ID, a.Name, i, s)
				}
			}
			if !a.Stuck {
				if pods != a.Replicas {
					t.Errorf("%s %s: %d pods of %d", c.ID, a.Name, pods, a.Replicas)
				}
				continue
			}
			stuck++
			if !a.Custom || pods != a.Replicas+1 || !sets[0].Broken || sets[1].Broken || sets[1].Size != a.Replicas {
				t.Errorf("%s %s: %+v", c.ID, a.Name, sets)
			}
			if a.Late(a.Deployed.Add(Deadline-time.Second)) || !a.Late(a.Deployed.Add(Deadline)) {
				t.Errorf("%s %s is late at the wrong time", c.ID, a.Name)
			}
		}
	}
	if stuck < 10 || stuck > 120 {
		t.Errorf("%d rollouts hang", stuck)
	}
}
