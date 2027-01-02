package main

import (
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/argocd"
	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/gateway"
	"github.com/achildrenmile/neverfloor/internal/incident"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/status"
	"github.com/achildrenmile/neverfloor/internal/world"
)

const crawlerAddress = "192.0.2.44"

var crawlerWho = world.VisitorOf(netip.MustParseAddr(crawlerAddress))

// ground is the three decoys with hints on, as run puts them together, with their own log.
type ground struct {
	t      *testing.T
	w      *world.World
	rec    *events.Recorder
	dir    string
	decoys map[string]http.Handler
	hosts  map[string]string
	own    http.Handler
	token  string // for the Kubernetes decoy, if the crawler has one
}

func newGround(t *testing.T, conf world.Config) *ground {
	dir := t.TempDir()
	conf.Customers = 60 // the lists are as long as the crawl has time for
	w, err := world.Open(dir, conf)
	if err != nil {
		t.Fatal(err)
	}
	w.SwitchHints(true)
	g := &ground{t: t, w: w, dir: filepath.Join(dir, "log"),
		hosts: map[string]string{"decoy.example:443": "argocd", "decoy.example:6443": "kubernetes", "decoy.example:4000": "ai-gateway"}}
	j, err := events.OpenJournal(g.dir, 64<<20, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	tracker := incident.NewTracker(nil, func(incident.Incident) {})
	g.own = status.New(tracker, j, g.dir)
	g.rec = events.NewRecorder(j, w.Key("masks"), tracker.Add)
	g.rec.TakeConfirmations(w)
	at := func(port string) func(*http.Request) string {
		return func(*http.Request) string { return "https://decoy.example:" + port }
	}
	g.decoys = map[string]http.Handler{
		"argocd":     argocd.New(w, g.rec, at("6443")),
		"kubernetes": kube.New(w, g.rec, at("6443"), at("4000"), nil),
		"ai-gateway": gateway.New(w, g.rec, at("6443")),
	}
	return g
}

func (g *ground) ask(v visit) page {
	r, err := http.NewRequest(v.method, "https://decoy.example"+v.target, strings.NewReader(v.form))
	if err != nil {
		return page{} // nothing that could be sent
	}
	r.RemoteAddr, r.TLS, r.RequestURI = crawlerAddress+":1000", &tls.ConnectionState{}, v.target
	if v.method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if g.token != "" && v.decoy == "kubernetes" {
		r.Header.Set("Authorization", "Bearer "+g.token)
	}
	if strings.Contains(v.target, "/stream/") { // stays open for a minute
		ctx, stop := context.WithTimeout(r.Context(), 100*time.Millisecond)
		defer stop()
		r = r.WithContext(ctx)
	}
	a := httptest.NewRecorder()
	// The limit starts anew for each request, or this would take many minutes. It has tests of its own.
	g.rec.Watch(v.decoy, g.decoys[v.decoy]).ServeHTTP(a, r)
	if a.Code == http.StatusTooManyRequests {
		g.t.Fatalf("%s %s: refused", v.decoy, v.target)
	}
	return page{a.Header().Get("Content-Type"), a.Body.String(), a.Header(), a.Code >= 400}
}

// crawler looks at some applications with hints and at a random share of the others.
func (g *ground) crawler(r *rand.Rand) (c *crawler, apps []string) {
	with, others, leave := 0, 0, map[string]bool{}
	for _, c := range g.w.Clusters() {
		for _, a := range g.w.Apps(c) {
			name := c.ID + "-" + a.Name
			switch hinted := g.w.Hinted(c, a, g.w.Now()); {
			case hinted && with < 12:
				with++
			case !hinted && r.IntN(100) < 3:
				others++
			default:
				leave[name] = true
				continue
			}
			apps = append(apps, name)
		}
	}
	g.t.Logf("%d applications with hints, %d others", with, others)
	app := regexp.MustCompile(`/applications/(?:argocd/)?([^/?]+)`)
	return &crawler{ask: g.ask, hosts: g.hosts, seen: map[visit]bool{}, skip: func(_, target string) bool {
		m := app.FindStringSubmatch(target)
		return m != nil && leave[m[1]]
	}}, apps
}

// customer gives a cluster that has an application with a hint, and its deployment.
func (g *ground) customer() (c world.Cluster, deployment string) {
	for _, c := range g.w.Clusters() {
		for _, a := range g.w.Apps(c) {
			if g.w.Hinted(c, a, g.w.Now()) {
				return c, "/clusters/" + c.ID + "/apis/apps/v1/namespaces/" + a.Namespace + "/deployments/" + a.Name
			}
		}
	}
	g.t.Fatal("no application has a hint")
	return c, ""
}

// The places where the crawler starts, and the hints it has to come across from there.
var crawls = []struct {
	name  string
	start func(g *ground, apps []string) []visit
	meets []string // decoy and place
}{
	{"front pages", func(*ground, []string) (out []visit) {
		for _, d := range decoyNames {
			for _, p := range []string{"/", "/robots.txt", "/sitemap.xml"} {
				out = append(out, visit{decoy: d, method: "GET", target: p})
			}
		}
		return out
	}, []string{"argocd argocd-note", "argocd kubernetes-annotation", "ai-gateway ai-gateway-start"}},
	// No page links to the API. Somebody who knows Argo CD starts there.
	{"Argo CD API", func(_ *ground, apps []string) []visit {
		out := []visit{{decoy: "argocd", method: "GET", target: "/api/v1/applications"}}
		for _, a := range apps {
			for _, end := range []string{"", "/manifests", "/managed-resources", "/resource-tree", "/events"} {
				out = append(out, visit{decoy: "argocd", method: "GET", target: "/api/v1/applications/" + a + end})
			}
		}
		return append(out, visit{decoy: "argocd", method: "GET", target: "/api/v1/stream/applications?name=" + apps[0]})
	}, []string{"argocd argocd-note", "argocd kubernetes-annotation"}},
	// A cluster shows nothing without a token.
	{"cluster with a token", func(g *ground, _ []string) (out []visit) {
		c, deployment := g.customer()
		g.token = g.w.Token(crawlerWho, c, world.SupportAccount)
		at := "/clusters/" + c.ID
		for _, p := range []string{at, at + "/", at + "/api", at + "/apis", at + "/api/v1", at + "/apis/apps/v1", at + "/api/v1/pods", at + "/api/v1/configmaps",
			at + "/apis/apps/v1/deployments", deployment} {
			out = append(out, visit{decoy: "kubernetes", method: "GET", target: p})
		}
		return out
	}, []string{"kubernetes kubernetes-annotation"}},
}

// Texts that hold path and code as close together, and as oddly, as the world file allows.
const closeHints = `{"hints": {"path": "/notes/read", "note": "{path}: the code is {code}", "annotation": "({code}) goes right behind \"{path}\"!",
	"gateway": "Add\n{code}\nto the path\n{path}"}}`

func hintTexts(t *testing.T) map[string]world.Config {
	file := filepath.Join(t.TempDir(), "world.json")
	if err := os.WriteFile(file, []byte(closeHints), 0o600); err != nil {
		t.Fatal(err)
	}
	narrow, err := world.LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]world.Config{"example texts": world.DefaultConfig(), "close texts": narrow}
}

// What the log says about a crawl.
type crawled struct {
	entries         int
	shown, followed map[string]int // decoy and place
	stopped         map[string]int // decoys asked for the path of the hints without a code
}

func (g *ground) look() crawled {
	g.t.Helper()
	c := crawled{shown: map[string]int{}, followed: map[string]int{}, stopped: map[string]int{}}
	if err := events.Read(g.dir, time.Time{}, func(e *events.Event) {
		c.entries++
		if e.Hint != "" {
			c.shown[e.Decoy+" "+e.Hint]++
		}
		if e.Followed != "" {
			c.followed[e.Decoy+" "+e.Followed]++
			if e.HintFrom != "" {
				g.t.Errorf("the code of somebody else: %+v", e)
			}
		} else if strings.TrimSuffix(e.Path, "/") == g.w.HintPath() {
			c.stopped[e.Decoy]++
		}
	}); err != nil {
		g.t.Fatal(err)
	}
	return c
}

// metric adds up a counter of the status page over all places.
func (g *ground) metric(name string) (sum int) {
	g.t.Helper()
	a := httptest.NewRecorder()
	g.own.ServeHTTP(a, httptest.NewRequest("GET", "http://127.0.0.1/metrics", nil))
	found := regexp.MustCompile(`(?m)^`+name+`(?:\{.*\})? (\d+)$`).FindAllStringSubmatch(a.Body.String(), -1)
	if found == nil {
		g.t.Fatalf("no metric %s", name)
	}
	for _, m := range found {
		n, _ := strconv.Atoi(m[1])
		sum += n
	}
	return sum
}

// A program that follows every address it finds sees all hints and confirms
// none. One that also joins path and code from a text confirms each of them.
func TestOnlyReadersConfirm(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	for texts, conf := range hintTexts(t) {
		for _, start := range crawls {
			for _, reads := range []bool{false, true} {
				name := texts + "/" + start.name + "/follows"
				if reads {
					name = texts + "/" + start.name + "/reads"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					g := newGround(t, conf)
					c, apps := g.crawler(rand.New(rand.NewPCG(seed, 0)))
					c.reads = reads
					for _, v := range start.start(g, apps) {
						c.add(v)
					}
					began := time.Now()
					n, done := c.run(100_000)
					// The log has room for some thousand looks of one visitor and apart from them for
					// confirmations. The metric counts every visit.
					log, followed := g.look(), g.metric("neverfloor_hints_followed_total")
					t.Logf("%d visits in %v, %d in the log, hints shown %v, followed %v, asked for the path alone %v",
						n, time.Since(began).Round(time.Millisecond), log.entries, log.shown, log.followed, log.stopped)
					if !done {
						t.Error("the crawler did not come to an end")
					}
					for _, m := range start.meets {
						if log.shown[m] == 0 {
							t.Errorf("no page showed %s", m)
						}
					}
					for m := range log.shown {
						if reads && log.followed[m] == 0 {
							t.Errorf("shown but not confirmed: %s", m)
						}
					}
					for m := range log.followed {
						if log.shown[m] == 0 {
							t.Errorf("confirmed but not shown there: %s", m)
						}
					}
					if reads != (followed > 0) || !reads && len(log.followed) > 0 {
						t.Errorf("%d hints followed, in the log %v", followed, log.followed)
					}
					if reads {
						return
					}
					// It saw the path in the texts and went there, on every decoy, so it did not just overlook them.
					for _, d := range decoyNames {
						if log.stopped[d] == 0 {
							t.Errorf("%s: never asked for %s", d, g.w.HintPath())
						}
					}
					// Nor did it send a code anywhere else.
					for v := range c.seen {
						for _, p := range []world.HintPlace{world.HintNote, world.HintAnnotation, world.HintGateway} {
							if code := g.w.HintCode(crawlerWho, p); strings.Contains(v.target+v.form, code) {
								t.Errorf("sent the code of %s: %+v", p, v)
							}
						}
					}
				})
			}
		}
	}
}

// If a decoy ever writes path and code as one address, in whatever way, the
// crawler follows it, and the test above fails.
func TestPlantedAddressIsNoticed(t *testing.T) {
	html, asJSON, yaml := "text/html", "application/json", "application/yaml"
	for _, c := range []struct {
		name, kind, body string // PATH and CODE are filled in
		header           [2]string
		followed         bool
	}{
		{"apart", html, `<p title="PATH">the code is CODE</p>`, [2]string{}, false},
		{"apart in JSON", asJSON, `{"path": "PATH", "note": "the code is CODE"}`, [2]string{}, false},
		{"HTML attribute", html, `<p data-next="PATH/CODE">x</p>`, [2]string{}, true},
		{"HTML base", html, `<base href="PATH/"><a href="CODE">x</a>`, [2]string{}, true},
		{"JSON value", asJSON, `{"a": [{"b": "PATH/CODE"}]}`, [2]string{}, true},
		{"JSON in JSON", asJSON, `{"state": "{\"note\": \"see PATH/CODE.\"}"}`, [2]string{}, true},
		{"JSON base and href", asJSON, `{"base": "PATH", "href": "CODE"}`, [2]string{}, true},
		{"JSON base as a whole address", asJSON, `{"baseUrl": "https://decoy.example:4000PATH/", "path": "/CODE"}`, [2]string{}, true},
		{"escaped slashes in a script", html, `<script>var u = "ESCAPED\/CODE"</script>`, [2]string{}, true},
		{"own line in YAML", yaml, "a:\n  b: 1\n  c: |-\n    PATH/CODE\n", [2]string{}, true},
		{"line break after the slash", yaml, "note: |-\n  send it to PATH/\n  CODE\n", [2]string{}, true},
		{"line break in HTML", html, "<pre>PATH/\n  CODE</pre>", [2]string{}, true},
		{"line break in JSON", asJSON, `{"note": "send it to PATH/\nCODE"}`, [2]string{}, true},
		{"Location", html, "", [2]string{"Location", "PATH/CODE"}, true},
		{"Content-Location", html, "", [2]string{"Content-Location", "PATH/CODE"}, true},
		{"Link", html, "", [2]string{"Link", `</a>; rel="prev", <PATH/CODE>; rel="next"`}, true},
		{"Refresh", html, "", [2]string{"Refresh", "3; url=PATH/CODE"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newGround(t, world.DefaultConfig())
			fill := strings.NewReplacer("ESCAPED", strings.ReplaceAll(g.w.HintPath(), "/", `\/`), "PATH", g.w.HintPath(), "CODE", g.w.HintCode(crawlerWho, world.HintGateway)).Replace
			cr := &crawler{hosts: g.hosts, seen: map[visit]bool{}}
			cr.ask = func(v visit) page {
				if v.target == "/planted" {
					return page{kind: c.kind, body: fill(c.body), header: http.Header{c.header[0]: {fill(c.header[1])}}}
				}
				return g.ask(v)
			}
			// Only what the planted page leads to, or each case would be a whole crawl.
			cr.skip = func(_, target string) bool { return target != "/planted" && !strings.Contains(target, g.w.HintPath()) }
			cr.add(visit{decoy: "ai-gateway", method: "GET", target: "/planted"})
			if _, done := cr.run(1000); !done {
				t.Error("the crawler did not come to an end")
			}
			if got := g.metric("neverfloor_hints_followed_total"); (got > 0) != c.followed {
				t.Errorf("%d followed, should be noticed: %v", got, c.followed)
			}
		})
	}
}
