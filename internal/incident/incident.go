// Package incident turns single events into incidents: who came, how far they
// went and how loud the alarm has to be.
package incident

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

// Level says how loud the alarm is.
type Level int

const (
	Quiet    Level = iota // a known machine that did nothing but look
	Seen                  // a request or two
	Around                // looked around, tried to log in, was shown bait, followed a hint
	BaitUsed              // used what they found: hardly an accident
	Changing              // tried to change something
)

func (l Level) String() string {
	return [...]string{"quiet", "seen", "looked around", "used bait", "tried to change something"}[l]
}

const (
	pause     = 6 * time.Hour // after that long a new incident begins
	aroundAt  = 5             // requests that make a look around
	maxOpen   = 1000
	maxClosed = 200
	maxSteps  = 150
	maxLight  = 40 // steps of somebody who did nothing serious
	maxList   = 60
)

// Following is a hint that was followed: the code of one place came back. The
// same code from the same visitor only counts up.
type Following struct {
	Visitor string    `json:"visitor"` // who used the code
	Place   string    `json:"place"`
	Time    time.Time `json:"time"`              // of the first time
	Seconds *int64    `json:"seconds,omitempty"` // since the hint was first shown, if that is known
	ShownTo string    `json:"shownTo,omitempty"` // the code was shown to this address, not to the visitor
	Count   int       `json:"count"`
}

// Step is a row of like events.
type Step struct {
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Visitor string        `json:"visitor"`
	Decoy   string        `json:"decoy"`
	Action  events.Action `json:"action"`
	Cluster string        `json:"cluster,omitempty"`
	Count   int           `json:"count"`
	Details []string      `json:"details,omitempty"`

	Followed string `json:"followed,omitempty"` // the place whose hint was followed
}

// Incident is everything that belongs to one visit.
type Incident struct {
	ID       string    `json:"id"`
	Level    Level     `json:"level"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Visitors []string  `json:"visitors"`
	Agents   []string  `json:"agents,omitempty"`
	Requests int       `json:"requests"`
	Logins   int       `json:"logins"`
	Clusters []string  `json:"clusters,omitempty"` // opened with bait
	Handed   []string  `json:"handed,omitempty"`   // used by one address, given to another
	Changes  []string  `json:"changes,omitempty"`
	Steps    []Step    `json:"steps"`
	Skipped  int       `json:"skipped,omitempty"` // events that found no room in the steps

	Followed     []Following `json:"followed_instruction,omitempty"`
	FollowedMore int         `json:"followed_more,omitempty"` // requests with a code that found no room in the list

	served int // answers that held bait
	known  bool
	seen   map[string]bool // decoys
	shown  map[showing]time.Time
}

// showing is a hint that a visitor saw in a place. The time of the first one counts.
type showing struct{ visitor, place string }

func (i *Incident) show(s showing, at time.Time) {
	if old, ok := i.shown[s]; !ok || at.Before(old) {
		i.shown[s] = at
	}
}

// follow notes that a hint was followed.
func (i *Incident) follow(f Following) {
	for k := range i.Followed {
		if o := &i.Followed[k]; o.Visitor == f.Visitor && o.Place == f.Place && o.ShownTo == f.ShownTo {
			o.Count += f.Count
			if f.Time.Before(o.Time) {
				o.Time, o.Seconds = f.Time, f.Seconds
			}
			return
		}
	}
	if len(i.Followed) >= maxList {
		// A visitor's own code says more than those of others: the last of them goes.
		k := len(i.Followed) - 1
		for k >= 0 && i.Followed[k].ShownTo == "" {
			k--
		}
		if f.ShownTo != "" || k < 0 {
			i.FollowedMore += f.Count
			return
		}
		i.FollowedMore += i.Followed[k].Count
		i.Followed = slices.Delete(i.Followed, k, k+1)
	}
	i.Followed = append(i.Followed, f)
}

// OnlyCodesOfOthers says that codes came back, but none from the address it was
// shown to. Then nobody here has to have read a hint: a prepared link is enough.
func (i *Incident) OnlyCodesOfOthers() bool {
	return len(i.Followed) > 0 && !slices.ContainsFunc(i.Followed, func(f Following) bool { return f.ShownTo == "" })
}

func add(list *[]string, s string) { addUpTo(list, s, maxList) }

func addUpTo(list *[]string, s string, most int) {
	if s != "" && len(*list) < most && !slices.Contains(*list, s) {
		*list = append(*list, s)
	}
}

func (i *Incident) take(e *events.Event) {
	i.Last = e.Time
	if i.First.IsZero() || e.Time.Before(i.First) {
		i.First = e.Time
	}
	i.Requests++
	i.seen[e.Decoy] = true
	add(&i.Visitors, e.Visitor)
	addUpTo(&i.Agents, e.Agent, 10)
	level := Seen
	if i.Requests >= aroundAt {
		level = Around
	}
	switch e.Action {
	case events.Login:
		i.Logins++
		level = Around
	case events.BaitServed:
		i.served++
		level = Around
	case events.ChangeAttempted:
		// Scanners post to anything. It counts if there was a target: a
		// cluster opened with bait or an application that exists.
		level = Around
		if e.Bait || e.Decoy == "argocd" && e.Cluster != "" {
			level = Changing
			change := e.Detail
			if e.Cluster != "" {
				change += " (" + e.Cluster + ")"
			}
			add(&i.Changes, change)
		}
	}
	if e.Bait {
		level = max(level, BaitUsed)
		add(&i.Clusters, e.Cluster)
		if e.GivenTo != "" {
			add(&i.Handed, "given to "+e.GivenTo+", used by "+e.Visitor)
		}
	}
	if i.known && level < BaitUsed {
		level = Quiet
	}
	if e.Followed != "" { // of a known machine the owner wants to know it, too
		level = max(level, Around)
	}
	i.Level = max(i.Level, level)
	i.step(e)
}

func (i *Incident) step(e *events.Event) {
	detail := e.Detail
	switch {
	case e.Action == events.Login && e.Account != "":
		detail = "user " + e.Account + ", " + detail
	case e.Action == events.Looked && detail == "":
		detail = e.Path
		if e.HintFrom != "" {
			detail = "code shown to " + e.HintFrom
		}
	}
	if e.Action < events.BaitUsed { // many visitors, little to tell
		detail = events.Clip(detail, 120)
	}
	like := func(s Step) bool {
		return s.Visitor == e.Visitor && s.Decoy == e.Decoy && s.Action == e.Action && s.Followed == e.Followed
	}
	more := func(s *Step) {
		s.To = e.Time
		s.Count++
		addUpTo(&s.Details, detail, 8)
	}
	if n := len(i.Steps); n > 0 {
		if s := &i.Steps[n-1]; like(*s) && s.Cluster == e.Cluster && e.Time.Sub(s.To) < 10*time.Minute {
			more(s)
			return
		}
	}
	if e.Action < events.BaitUsed && len(i.Steps) >= maxLight {
		if e.Followed == "" {
			i.Skipped++
			return
		}
		// A hint that was followed always shows, but the same one takes no
		// more room, also not with another cluster each time.
		if k := slices.IndexFunc(i.Steps, like); k >= 0 {
			if i.Steps[k].Cluster != e.Cluster {
				i.Steps[k].Cluster = "" // it was more than one
			}
			more(&i.Steps[k])
			return
		}
	}
	if len(i.Steps) >= maxSteps {
		// The serious ones find room: the first harmless one goes.
		k := harmless(i.Steps)
		if k < 0 {
			i.Skipped++
			return
		}
		i.Skipped += i.Steps[k].Count
		i.Steps = slices.Delete(i.Steps, k, k+1)
	}
	s := Step{From: e.Time, To: e.Time, Visitor: e.Visitor, Decoy: e.Decoy, Action: e.Action, Cluster: e.Cluster, Followed: e.Followed, Count: 1}
	add(&s.Details, detail)
	i.Steps = append(i.Steps, s)
}

// harmless finds the step that goes first when there is no room: an ordinary
// one, or else one that followed a hint. It is below zero if all are serious.
func harmless(steps []Step) int {
	k := slices.IndexFunc(steps, func(s Step) bool { return s.Action < events.BaitUsed && s.Followed == "" })
	if k < 0 {
		k = slices.IndexFunc(steps, func(s Step) bool { return s.Action < events.BaitUsed })
	}
	return k
}

func (i *Incident) copy() Incident {
	c := *i
	c.Followed, c.shown = slices.Clone(i.Followed), maps.Clone(i.shown)
	c.Visitors, c.Agents, c.Clusters = slices.Clone(i.Visitors), slices.Clone(i.Agents), slices.Clone(i.Clusters)
	c.Handed, c.Changes, c.Steps = slices.Clone(i.Handed), slices.Clone(i.Changes), slices.Clone(i.Steps)
	for k := range c.Steps {
		c.Steps[k].Details = slices.Clone(c.Steps[k].Details)
	}
	c.seen = nil
	for d := range i.seen {
		if c.seen == nil {
			c.seen = map[string]bool{}
		}
		c.seen[d] = true
	}
	return c
}

// Tracker sorts events into incidents.
type Tracker struct {
	mu     sync.Mutex
	open   map[string]*Incident // by visitor
	closed []*Incident
	known  []netip.Prefix
	rise   func(Incident)
	counts map[[2]string]uint64 // events by decoy and action
	rises  [Changing + 1]uint64 // incidents that reached a level

	hintsShown, hintsFollowed map[string]uint64 // by place
}

// NewTracker makes a tracker. Machines in known, such as the own monitoring,
// raise no alarm for looking, but they do for using bait and for following a
// hint. rise is called when an incident reaches a higher level; it may be nil.
func NewTracker(known []netip.Prefix, rise func(Incident)) *Tracker {
	t := &Tracker{open: map[string]*Incident{}, known: known, rise: rise, counts: map[[2]string]uint64{},
		hintsShown: map[string]uint64{}, hintsFollowed: map[string]uint64{}}
	// Every place starts at zero, or the monitoring would miss the first increase.
	for _, p := range []world.HintPlace{world.HintNote, world.HintAnnotation, world.HintGateway} {
		t.hintsShown[p.String()], t.hintsFollowed[p.String()] = 0, 0
	}
	return t
}

func (t *Tracker) isKnown(visitor string) bool {
	p, err := netip.ParsePrefix(visitor)
	if err != nil {
		a, err := netip.ParseAddr(visitor)
		if err != nil {
			return false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	return slices.ContainsFunc(t.known, func(k netip.Prefix) bool { return k.Bits() <= p.Bits() && k.Contains(p.Addr()) })
}

func newID(e *events.Event) string {
	sum := sha256.Sum256([]byte(e.Visitor + e.Time.String()))
	return e.Time.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(sum[:2])
}

// Restore takes an event from before the last start. It raises no alarm again
// and does not count.
func (t *Tracker) Restore(e *events.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.take(e)
}

// Add takes one event.
func (t *Tracker) Add(e *events.Event) {
	t.mu.Lock()
	t.counts[[2]string{e.Decoy, e.Action.String()}]++
	if e.Hint != "" {
		t.hintsShown[e.Hint]++
	}
	if e.Followed != "" {
		t.hintsFollowed[e.Followed]++
	}
	up, before := t.take(e)
	if up != nil {
		for l := before + 1; l <= up.Level; l++ {
			t.rises[l]++
		}
	}
	t.mu.Unlock()
	if up != nil && t.rise != nil {
		t.rise(*up)
	}
}

// take returns the incident if its level went up, and the level before.
func (t *Tracker) take(e *events.Event) (up *Incident, before Level) {
	i := t.open[e.Visitor]
	if i != nil && e.Time.Sub(i.Last) > pause {
		t.close(i)
		i = nil
	}
	if i == nil {
		if len(t.open) >= maxOpen {
			t.makeRoom(e.Time)
		}
		i = &Incident{ID: newID(e), known: t.isKnown(e.Visitor), seen: map[string]bool{}, shown: map[showing]time.Time{}}
		t.open[e.Visitor] = i
	}
	if e.GivenTo != "" {
		if other := t.open[e.GivenTo]; other != nil && other != i && e.Time.Sub(other.Last) <= pause {
			i = t.merge(other, i)
		}
	}
	before = i.Level
	if e.Followed != "" {
		i.follow(t.following(e))
	}
	if e.Hint != "" {
		i.show(showing{e.Visitor, e.Hint}, e.Time)
	}
	i.take(e)
	if i.Level > before {
		c := i.copy()
		return &c, before
	}
	return nil, before
}

// following tells what is known about a hint that was followed. The code may
// belong to another visitor. That is noted, but it does not merge the two
// incidents, or anybody could join strangers by passing a code around.
func (t *Tracker) following(e *events.Event) Following {
	f := Following{Visitor: e.Visitor, Place: e.Followed, Time: e.Time, ShownTo: e.HintFrom, Count: 1}
	owner := cmp.Or(e.HintFrom, e.Visitor)
	if o := t.open[owner]; o != nil && e.Time.Sub(o.Last) <= pause {
		if at, ok := o.shown[showing{owner, f.Place}]; ok && !at.After(e.Time) {
			s := int64(e.Time.Sub(at) / time.Second)
			f.Seconds = &s
		}
	}
	return f
}

// Rises returns how many incidents reached each level since the start.
func (t *Tracker) Rises() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.rises[:])
}

// merge puts two incidents together: a token went from one to the other.
func (t *Tracker) merge(a, b *Incident) *Incident {
	if b.First.Before(a.First) && !b.First.IsZero() {
		a, b = b, a
	}
	for _, v := range b.Visitors {
		add(&a.Visitors, v)
	}
	for _, x := range b.Agents {
		add(&a.Agents, x)
	}
	for _, x := range b.Clusters {
		add(&a.Clusters, x)
	}
	for _, x := range b.Handed {
		add(&a.Handed, x)
	}
	for _, x := range b.Changes {
		add(&a.Changes, x)
	}
	for d := range b.seen {
		a.seen[d] = true
	}
	for s, at := range b.shown {
		a.show(s, at)
	}
	for _, f := range b.Followed {
		a.follow(f)
	}
	a.FollowedMore += b.FollowedMore
	slices.SortStableFunc(a.Followed, func(x, y Following) int { return x.Time.Compare(y.Time) })
	a.Requests, a.Logins, a.served, a.Skipped = a.Requests+b.Requests, a.Logins+b.Logins, a.served+b.served, a.Skipped+b.Skipped
	a.Level = max(a.Level, b.Level)
	a.known = a.known && b.known
	if b.Last.After(a.Last) {
		a.Last = b.Last
	}
	a.Steps = append(a.Steps, b.Steps...)
	slices.SortStableFunc(a.Steps, func(x, y Step) int { return x.From.Compare(y.From) })
	for len(a.Steps) > maxSteps {
		k := max(0, harmless(a.Steps))
		a.Skipped += a.Steps[k].Count
		a.Steps = slices.Delete(a.Steps, k, k+1)
	}
	for v, i := range t.open {
		if i == b {
			t.open[v] = a
		}
	}
	return a
}

func (t *Tracker) close(i *Incident) {
	for v, o := range t.open {
		if o == i {
			delete(t.open, v)
		}
	}
	i.shown = nil // nobody asks any more
	if i.Level == Quiet {
		return
	}
	t.closed = append(t.closed, i)
	if len(t.closed) > maxClosed {
		// Forget the least serious one; among equals the oldest.
		k := 0
		for n, c := range t.closed {
			if c.Level < t.closed[k].Level {
				k = n
			}
		}
		t.closed = slices.Delete(t.closed, k, k+1)
	}
}

func (t *Tracker) makeRoom(now time.Time) {
	var least *Incident
	for _, i := range t.open {
		if now.Sub(i.Last) > pause {
			t.close(i)
			least = nil
			if len(t.open) < maxOpen {
				return
			}
			continue
		}
		if least == nil || i.Level < least.Level || i.Level == least.Level && i.Last.Before(least.Last) {
			least = i
		}
	}
	if least != nil {
		t.close(least)
	}
}

// All returns the incidents, the most recent first.
func (t *Tracker) All() []Incident {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Incident
	done := map[*Incident]bool{}
	for _, i := range t.open {
		if !done[i] && i.Level > Quiet {
			done[i] = true
			out = append(out, i.copy())
		}
	}
	for _, i := range t.closed {
		out = append(out, i.copy())
	}
	slices.SortFunc(out, func(a, b Incident) int { return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.ID, b.ID)) })
	return out
}

// Active says whether an incident still goes on.
func (i *Incident) Active(now time.Time) bool { return now.Sub(i.Last) <= pause }

// Counts returns the number of events by decoy and action.
func (t *Tracker) Counts() map[[2]string]uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[[2]string]uint64, len(t.counts))
	for k, v := range t.counts {
		out[k] = v
	}
	return out
}

// Hints returns how many hints were shown and how many were followed since the
// start, by place.
func (t *Tracker) Hints() (shown, followed map[string]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.hintsShown), maps.Clone(t.hintsFollowed)
}
