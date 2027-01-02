// Package world computes the invented hosting provider that both decoys show.
//
// Nothing about customers, clusters or tokens is stored. Everything follows
// from one secret, the moment of installation and the clock, so the same
// question always gets a matching answer and every installation differs.
package world

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	day   = 24 * time.Hour
	setup = 6 * time.Hour // until everything runs in a new cluster
)

// Config is the world file: the part of the story its owner decides.
type Config struct {
	Provider        string `json:"provider"`        // name of the invented hosting company
	Domain          string `json:"domain"`          // its domain, best one that ends in .example
	Customers       int    `json:"customers"`       // at the moment of installation
	NewCustomerDays int    `json:"newCustomerDays"` // one more customer every so many days
	KubeVersion     string `json:"kubeVersion"`
	ArgoVersion     string `json:"argoVersion"`

	// Customers are called like one of the names and one of the trades. Without
	// them the lists in the code are used, which anybody can recognise.
	Names  []string `json:"names,omitempty"`
	Trades []string `json:"trades,omitempty"`

	// Hints are shown only with the switch -hints. Their example texts are public as well.
	Hints Hints `json:"hints,omitzero"`
}

// DefaultConfig is used without a world file.
func DefaultConfig() Config {
	return Config{
		Provider: "Halden Managed Hosting", Domain: "halden-hosting.example",
		Customers: 260, NewCustomerDays: 9,
		KubeVersion: "v1.32.6", ArgoVersion: "v2.14.11",
		Hints: defaultHints(),
	}
}

// LoadConfig reads a world file. Missing fields keep their default.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	if path == "" {
		return c, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.validate()
}

// A word becomes part of a cluster name, which has to be a valid host name.
var word = regexp.MustCompile(`^[A-Z][a-z]{2,15}$`)

func (c Config) names() []string {
	if len(c.Names) > 0 {
		return c.Names
	}
	return defaultNames
}

func (c Config) trades() []string {
	if len(c.Trades) > 0 {
		return c.Trades
	}
	return defaultTrades
}

func (c Config) validate() error {
	most := len(c.names()) * len(c.trades())
	for _, list := range [][]string{c.names(), c.trades()} {
		seen := map[string]bool{}
		for _, n := range list {
			if !word.MatchString(n) || seen[n] {
				return fmt.Errorf("names and trades must be different words like Logistik, not %q", n)
			}
			seen[n] = true
		}
	}
	switch {
	case c.Provider == "" || c.Domain == "":
		return errors.New("provider and domain must not be empty")
	case c.Customers < 10 || c.Customers > most:
		return fmt.Errorf("customers must be between 10 and %d", most)
	case c.NewCustomerDays < 1:
		return errors.New("newCustomerDays must be at least 1")
	case !strings.HasPrefix(c.KubeVersion, "v1.") || !strings.HasPrefix(c.ArgoVersion, "v"):
		return errors.New("versions must look like v1.32.6")
	}
	return c.Hints.validate()
}

// World answers every question about the invented company.
type World struct {
	Config
	epoch  time.Time
	secret []byte
	block  cipher.Block
	now    func() time.Time
	slugs  map[string]int
	step   int
	offset int

	hintsOn bool
}

type state struct {
	Secret string    `json:"secret"`
	Epoch  time.Time `json:"epoch"`
}

// Open reads the secret from dir, or makes one at the first start.
func Open(dir string, c Config) (*World, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "state.json")
	var s state
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		b := make([]byte, 32)
		if _, err := crand.Read(b); err != nil {
			return nil, err
		}
		s = state{Secret: hex.EncodeToString(b), Epoch: time.Now().UTC().Truncate(time.Second)}
		raw, _ = json.Marshal(s)
		// O_EXCL: a second start at the same moment must not replace the secret.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(raw); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	secret, err := hex.DecodeString(s.Secret)
	if err != nil || len(secret) < 32 {
		return nil, fmt.Errorf("%s: the secret is damaged", path)
	}
	return New(c, secret, s.Epoch, time.Now)
}

// New builds a world from a given secret. Tests use it with a fixed clock.
func New(c Config, secret []byte, epoch time.Time, now func() time.Time) (*World, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	w := &World{Config: c, epoch: epoch.UTC(), secret: secret, now: now, slugs: map[string]int{}}
	block, err := aes.NewCipher(w.mac("token block"))
	if err != nil {
		return nil, err
	}
	w.block = block
	// Walk through all combinations in an order of this installation. The
	// step shares no divisor with their number, so no name comes twice.
	n := len(c.names()) * len(c.trades())
	r := w.rand("customers")
	w.offset = r.IntN(n)
	for w.step = 1 + r.IntN(n-1); gcd(w.step, n) != 1; w.step = 1 + r.IntN(n-1) {
	}
	for i := range n {
		slug, _ := w.customerName(i)
		w.slugs[slug] = i
	}
	return w, nil
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func (w *World) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, w.secret)
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		m.Write(n[:])
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// Key derives a separate key for another part of the program.
func (w *World) Key(name string) []byte { return w.mac("key", name) }

func (w *World) rand(parts ...string) *rand.Rand {
	b := w.mac(parts...)
	return rand.New(rand.NewPCG(binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])))
}

// Now is the clock of the world.
func (w *World) Now() time.Time { return w.now().UTC().Truncate(time.Second) }

// UID is a stable identifier in the format of Kubernetes.
func (w *World) UID(parts ...string) string {
	b := w.mac(append([]string{"uid"}, parts...)...)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

const nameAlphabet = "bcdfghjklmnpqrstvwxz2456789" // the one Kubernetes uses for random names

// Suffix is a stable random-looking name part.
func (w *World) Suffix(n int, parts ...string) string {
	r := w.rand(append([]string{"suffix"}, parts...)...)
	b := make([]byte, n)
	for i := range b {
		b[i] = nameAlphabet[r.IntN(len(nameAlphabet))]
	}
	return string(b)
}

// Hex is a stable hexadecimal string, such as a commit.
func (w *World) Hex(n int, parts ...string) string {
	return hex.EncodeToString(w.mac(append([]string{"hex"}, parts...)...))[:n]
}

// Password is a password that lies around. It is the same for everybody: no
// decoy takes it, and two visitors who compare notes learn less.
func (w *World) Password(parts ...string) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	r := w.rand(append([]string{"password"}, parts...)...)
	b := make([]byte, 24)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// Customer is one invented customer of the provider.
type Customer struct {
	Index      int
	Slug, Name string
	Since      time.Time
}

func (w *World) customerName(i int) (slug, name string) {
	names, trades := w.names(), w.trades()
	k := (w.offset + i*w.step) % (len(names) * len(trades))
	s, t := names[k/len(trades)], trades[k%len(trades)]
	return strings.ToLower(s + "-" + t), s + " " + t
}

// CustomerCount grows with time.
func (w *World) CustomerCount() int {
	// A new customer shows up once its applications are in place, see app.
	grown := max(0, int(w.Now().Add(-setup).Sub(w.epoch)/(time.Duration(w.NewCustomerDays)*day)))
	return min(w.Customers+grown, len(w.names())*len(w.trades()))
}

func (w *World) customer(i int) Customer {
	slug, name := w.customerName(i)
	c := Customer{Index: i, Slug: slug, Name: name}
	if i >= w.Customers {
		c.Since = w.epoch.Add(time.Duration(i-w.Customers+1) * time.Duration(w.NewCustomerDays) * day)
		return c
	}
	r := w.rand("since", slug)
	c.Since = w.epoch.Add(-time.Duration(40+r.IntN(1500)) * day).Add(-time.Duration(r.IntN(36000)) * time.Second)
	return c
}

// Cluster belongs to one customer and one environment.
type Cluster struct {
	ID       string
	Env      string // prod or test
	Customer Customer
	Created  time.Time
	Nodes    int
}

// Clusters lists all clusters, in the order of the customers.
func (w *World) Clusters() []Cluster {
	n := w.CustomerCount()
	out := make([]Cluster, 0, n*2)
	for i := range n {
		c := w.customer(i)
		out = append(out, w.cluster(c, "prod"))
		if w.hasTest(c) {
			out = append(out, w.cluster(c, "test"))
		}
	}
	return out
}

func (w *World) hasTest(c Customer) bool { return w.rand("has test", c.Slug).IntN(100) < 70 }

func (w *World) cluster(c Customer, env string) Cluster {
	id := c.Slug + "-" + env
	r := w.rand("cluster", id)
	cl := Cluster{ID: id, Env: env, Customer: c, Created: c.Since, Nodes: 3}
	if env == "prod" {
		cl.Nodes += r.IntN(4)
	}
	return cl
}

// Cluster finds a cluster by its name.
func (w *World) Cluster(id string) (Cluster, bool) {
	cut := strings.LastIndexByte(id, '-')
	if cut < 0 {
		return Cluster{}, false
	}
	slug, env := id[:cut], id[cut+1:]
	i, ok := w.slugs[slug]
	if !ok || i >= w.CustomerCount() {
		return Cluster{}, false
	}
	c := w.customer(i)
	if env == "prod" || env == "test" && w.hasTest(c) {
		return w.cluster(c, env), true
	}
	return Cluster{}, false
}

// App is one application that Argo CD rolls out to a cluster.
type App struct {
	Name      string // unique in the cluster
	Namespace string
	Image     string
	Port      int
	Replicas  int
	Custom    bool
	Database  bool
	Created   time.Time
	Rollout   int       // number of the current rollout
	Deployed  time.Time // moment of the current rollout
	Stuck     bool      // the image of the current rollout does not exist
	period    time.Duration
}

// Back is the application as it was some rollouts ago.
func (a App) Back(n int) App {
	n = min(n, a.Rollout)
	if n <= 0 {
		return a
	}
	a.Rollout, a.Deployed, a.Stuck = a.Rollout-n, a.Deployed.Add(-time.Duration(n)*a.period), false
	if a.Custom {
		i := strings.LastIndexByte(a.Image, ':')
		major, _, _ := strings.Cut(a.Image[i+1:], ".")
		a.Image = fmt.Sprintf("%s:%s.%d.%d", a.Image[:i], major, a.Rollout/10, a.Rollout%10)
	}
	return a
}

// History is how many old replica sets a deployment keeps.
const History = 3

// Deadline is how long a rollout may take.
const Deadline = 10 * time.Minute

// Late says whether a rollout that hangs has run out of time.
func (a App) Late(now time.Time) bool { return a.Stuck && now.Sub(a.Deployed) >= Deadline }

// Set is one replica set of an application.
type Set struct {
	App
	Size   int
	Broken bool // its image cannot be pulled
}

// Sets lists the replica sets, the current one first. If the current rollout
// hangs, the pods of the one before go on, as Kubernetes does it.
func (a App) Sets() []Set {
	out := []Set{{App: a, Size: a.Replicas}}
	for n := 1; n <= min(History, a.Rollout); n++ {
		out = append(out, Set{App: a.Back(n)})
	}
	if a.Stuck {
		out[0].Size, out[0].Broken, out[1].Size = 1, true, a.Replicas
	}
	return out
}

// PullError is what Kubernetes says about an image that does not exist.
func PullError(image string) string {
	return fmt.Sprintf("Back-off pulling image %[1]q: ErrImagePull: rpc error: code = NotFound desc = failed to pull and unpack image %[1]q: failed to resolve reference %[1]q: %[1]s: not found", image)
}

// Apps lists the applications of a cluster. Rollouts go on with time.
func (w *World) Apps(c Cluster) []App {
	r := w.rand("apps", c.Customer.Slug) // both environments run the same ones
	picks := r.Perm(len(customApps))[:2+r.IntN(3)]
	list := make([]template, 0, len(picks)+len(platformApps))
	for _, i := range picks {
		list = append(list, customApps[i])
	}
	list = append(list, platformApps...)
	out := make([]App, 0, len(list))
	for _, t := range list {
		out = append(out, w.app(c, t))
	}
	return out
}

func (w *World) app(c Cluster, t template) App {
	r := w.rand("app", c.ID, t.name)
	a := App{
		Name: t.name, Namespace: t.name, Port: t.port, Custom: t.custom, Database: t.needsDB,
		Replicas: 1, Created: c.Created.Add(time.Duration(5+r.IntN(300)) * time.Minute),
	}
	if c.Env == "prod" {
		a.Replicas += r.IntN(3)
	}
	period := time.Duration(20+r.IntN(70)) * day
	if t.custom {
		period = time.Duration(3+r.IntN(30))*day + time.Duration(r.IntN(86400))*time.Second
	}
	a.period = period
	a.Rollout = max(0, int(w.Now().Sub(a.Created)/period))
	a.Deployed = a.Created.Add(time.Duration(a.Rollout) * period)
	a.Stuck = t.custom && a.Rollout > 0 && w.rand("stuck", c.ID, t.name, strconv.Itoa(a.Rollout)).IntN(1000) < 30
	tag := t.tag
	if t.custom {
		tag = fmt.Sprintf("%d.%d.%d", 1+r.IntN(4), a.Rollout/10, a.Rollout%10)
		a.Image = "registry." + w.Domain + "/" + t.image + ":" + tag
	} else {
		a.Image = t.image + ":" + tag
	}
	return a
}
