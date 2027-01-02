// Package events records what visitors do and shields the decoys from floods.
package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// Action is what a request amounts to. A higher one replaces a lower one.
type Action int

const (
	Looked          Action = iota // an ordinary request
	Login                         // tried a name and password, or an unknown token
	BaitServed                    // was shown a bait value
	BaitUsed                      // came with a bait value
	ChangeAttempted               // tried to change something
)

var actionNames = [...]string{"looked", "login", "bait-served", "bait-used", "change-attempted"}

func (a Action) String() string { return actionNames[a] }

// MarshalText writes the name of the action.
func (a Action) MarshalText() ([]byte, error) { return []byte(actionNames[a]), nil }

// UnmarshalText reads the name of an action.
func (a *Action) UnmarshalText(b []byte) error {
	i := slices.Index(actionNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("unknown action %.40q", b)
	}
	*a = Action(i)
	return nil
}

// Event is one line in the log. Handlers fill in what they learn.
type Event struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Visitor string    `json:"visitor"`
	Decoy   string    `json:"decoy"`
	Action  Action    `json:"action"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Status  int       `json:"status"`
	Agent   string    `json:"agent,omitempty"`
	Cluster string    `json:"cluster,omitempty"`
	Account string    `json:"account,omitempty"`
	Bait    bool      `json:"bait,omitempty"`    // came with a bait value
	GivenTo string    `json:"givenTo,omitempty"` // the bait was given to somebody else
	Detail  string    `json:"detail,omitempty"`

	Hint     string `json:"hint,omitempty"`     // the place whose hint this answer showed
	Followed string `json:"followed,omitempty"` // the place whose code came back
	HintFrom string `json:"hintFrom,omitempty"` // the code was shown to somebody else

	Cost float64 `json:"-"` // counts against the rate limit, on top of one per request

	who world.Visitor
	lim *limiter
}

// Raise notes an action unless a more serious one is known already.
func (e *Event) Raise(a Action) { e.Action = max(e.Action, a) }

// Who is the visitor, for values that belong to one.
func (e *Event) Who() world.Visitor { return e.who }

// maxLong is how many long answers one visitor gets at a time.
const maxLong = 2

// Long asks for leave to give a long answer. The caller calls done at its end.
func (e *Event) Long() (done func(), ok bool) {
	if e.lim == nil {
		return func() {}, true
	}
	return e.lim.long(e.who)
}

// Busy answers a visitor who asks for too much at a time.
func Busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "Too many requests, please try again later.", http.StatusTooManyRequests)
}

type key struct{}

// From returns the event of a request. Without the middleware it is a blank
// one, so handlers never have to check.
func From(ctx context.Context) *Event {
	if e, ok := ctx.Value(key{}).(*Event); ok {
		return e
	}
	return &Event{}
}

// Recorder takes the events of all decoys.
type Recorder struct {
	log  *Journal
	key  []byte
	seen func(*Event)
	open crowd

	hints *world.World // whose codes count, see TakeConfirmations
}

// NewRecorder writes events to the journal. key is for masks, and seen, which
// may be nil, gets every event after that, also those the journal has no room for.
func NewRecorder(log *Journal, key []byte, seen func(*Event)) *Recorder {
	return &Recorder{log: log, key: key, seen: seen, open: crowd{m: map[world.Visitor]int{}}}
}

var (
	// name:password@ in front of a host, also with a slash lost on the way.
	login = regexp.MustCompile(`(:/{1,2})[^/@\s]+@`)
	// Keys that say themselves what they are.
	secret = regexp.MustCompile(`\b(?:gh[a-z]_|github_pat_|glpat-|xox[a-z]-|sk-|hf_|npm_|AKIA|ASIA|eyJ)[\w.-]{8,}`)
)

// Scrub takes the secrets out of a text that nobody meant to be one.
func (r *Recorder) Scrub(s string) string {
	return secret.ReplaceAllStringFunc(login.ReplaceAllString(s, "$1***@"), r.Mask)
}

// Names that everybody tries. Any other may be a password in the wrong field.
var commonNames = strings.Fields("admin administrator root user test guest demo operator dev devops deploy deployer ci argocd argo k8s kubernetes kube ubuntu support")

// Name is a user name for the log.
func (r *Recorder) Name(s string) string {
	if s == "" || slices.Contains(commonNames, strings.ToLower(s)) {
		return s
	}
	return r.Mask(s)
}

// Scheme tells the kind of an Authorization header, if it is one.
func Scheme(s string) string {
	for _, k := range []string{"Bearer", "Basic", "Token", "Digest"} {
		if strings.EqualFold(s, k) {
			return k
		}
	}
	return "unknown"
}

func (r *Recorder) write(e *Event) {
	e.Path, e.Agent, e.Detail = r.Scrub(e.Path), r.Scrub(e.Agent), r.Scrub(e.Detail)
	_ = r.log.Add(e) // counted there; a full disk must not stop the alarm
	if r.seen != nil {
		r.seen(e)
	}
}

// Mask replaces a secret somebody typed. The same one gives the same mark.
func (r *Recorder) Mask(s string) string {
	if s == "" {
		return ""
	}
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(s))
	return "masked:" + hex.EncodeToString(m.Sum(nil))[:12]
}

// Clip shortens a value from outside for the log and replaces what a terminal
// could take for a command.
func Clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Map(func(c rune) rune {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, s)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

const maxBody = 64 << 10

// Watch records every request to a decoy and limits its rate and size.
func (r *Recorder) Watch(decoy string, next http.Handler) http.Handler {
	lim := newLimiter(20, 60)
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		host, _, _ := net.SplitHostPort(q.RemoteAddr)
		addr, _ := netip.ParseAddr(host)
		who := world.VisitorOf(addr.WithZone(""))
		e := &Event{
			Time: time.Now().UTC(), who: who, lim: lim, Visitor: who.String(), Decoy: decoy,
			Method: Clip(q.Method, 16), Path: Clip(q.URL.Path, 300), Agent: Clip(q.UserAgent(), 200),
		}
		path, toHint := r.hintPath(q.URL.Path)
		if toHint {
			e.Path = path
		}
		// A flood leaves one line a minute, or it would fill the log.
		ok, refused := lim.allow(who, e.Time)
		if !ok {
			Busy(w)
			if refused > 0 {
				e.Status, e.Detail = http.StatusTooManyRequests, fmt.Sprintf("too fast, %d requests refused", refused)
				r.write(e)
			}
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			e.Status = sw.status
			if toHint { // a decoy may have put parts of the address there
				e.Detail = ""
			}
			lim.charge(who, e.Cost)
			r.write(e)
		}()
		// An answer stays in memory until it is read, and nobody has to read it.
		leave, ok := r.open.enter(who)
		if !ok {
			Busy(sw)
			return
		}
		defer leave()
		q.Body = http.MaxBytesReader(sw, q.Body, maxBody)
		if toHint && r.confirm(sw, q, e, next) {
			return
		}
		next.ServeHTTP(sw, q.WithContext(context.WithValue(q.Context(), key{}, e)))
	})
}

// Requests that are being answered, by all decoys together and for one visitor.
const (
	maxOpen    = 192
	maxOpenOne = 24
)

type crowd struct {
	mu  sync.Mutex
	all int
	m   map[world.Visitor]int
}

func (c *crowd) enter(v world.Visitor) (leave func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.all >= maxOpen || c.m[v] >= maxOpenOne {
		return nil, false
	}
	c.all++
	c.m[v]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.all--
		if c.m[v]--; c.m[v] == 0 {
			delete(c.m, v)
		}
	}, true
}

type bucket struct {
	tokens  float64
	last    time.Time
	refused int       // requests since they were last told of
	told    time.Time // when that was
}

type limiter struct {
	mu          sync.Mutex
	rate, burst float64
	m           map[world.Visitor]bucket
	busy        map[world.Visitor]int // long answers on their way
	crowd       bucket                // those who find no room in m
}

const maxBuckets = 4096

func newLimiter(rate, burst float64) *limiter {
	return &limiter{rate: rate, burst: burst, m: map[world.Visitor]bucket{}, busy: map[world.Visitor]int{}}
}

func (l *limiter) long(v world.Visitor) (done func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[v] >= maxLong {
		return nil, false
	}
	l.busy[v]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.busy[v]--; l.busy[v] == 0 {
			delete(l.busy, v)
		}
	}), true
}

// refuse counts a request that is refused. Now and then it returns the count
// for the log.
func (b *bucket) refuse(now time.Time) int {
	b.refused++
	if now.Sub(b.told) < time.Minute {
		return 0
	}
	n := b.refused
	b.refused, b.told = 0, now
	return n
}

// charge makes a visitor wait longer after a costly answer.
func (l *limiter) charge(v world.Visitor, cost float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.m[v]; ok && cost > 0 {
		b.tokens = max(-2*l.burst, b.tokens-cost)
		l.m[v] = b
	}
}

// allow says whether a visitor may ask now. If not, refused is above zero when
// it is time to tell of the requests refused since the last time.
func (l *limiter) allow(v world.Visitor, now time.Time) (ok bool, refused int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.m[v]
	if !ok {
		if len(l.m) >= maxBuckets {
			for k, x := range l.m { // forget the ones that are full again
				if x.tokens+now.Sub(x.last).Seconds()*l.rate >= l.burst {
					delete(l.m, k)
				}
			}
			if len(l.m) >= maxBuckets {
				return false, l.crowd.refuse(now)
			}
		}
		b = bucket{tokens: l.burst, last: now}
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	ok = b.tokens >= 1
	if ok {
		b.tokens--
	} else {
		refused = b.refuse(now)
	}
	l.m[v] = b
	return ok, refused
}
