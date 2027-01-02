package argocd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var visitor = world.VisitorOf(netip.MustParseAddr("203.0.113.9")) // the one of bench.do

func newHintBench(t testing.TB) *bench {
	b := newBench(t)
	b.w.SwitchHints(true)
	b.rec.TakeConfirmations(b.w)
	return b
}

func (b *bench) call() *call {
	return &call{server: b.s, e: &events.Event{}, now: b.w.Now(), kube: kubeAddress + "/clusters/"}
}

// pickApps gives some applications with hints: some that hang, some that are
// out of sync, some that leak a token, some others, and some without hints.
func (b *bench) pickApps() (hinted, plain []*item) {
	seen := map[string]int{}
	for it := range b.call().items(nil) {
		kind := it.sync + it.health.Status
		if it.leak != world.NoLeak {
			kind = "leak " + strconv.Itoa(int(it.leak))
		}
		if !b.w.Hinted(it.c, it.a, b.w.Now()) {
			if kind = "plain " + kind; seen[kind] < 1 {
				plain = append(plain, it)
			}
		} else if seen[kind] < 2 {
			hinted = append(hinted, it)
		}
		seen[kind]++
	}
	if seen["SyncedDegraded"] == 0 || seen["leak "+strconv.Itoa(int(world.EnvVar))] == 0 {
		b.t.Fatalf("not every kind has a hint: %v", seen)
	}
	return hinted, plain
}

func (it *item) paths() (note, annotation, none []string) {
	app, name := "/api/v1/applications/"+it.name(), it.name()
	page := "/applications/argocd/" + name
	object := func(group, kind string) string {
		return app + "/resource?group=" + group + "&kind=" + kind + "&namespace=" + it.a.Namespace + "&resourceName=" + it.a.Name
	}
	return []string{app, "/api/v1/applications?name=" + name, "/api/v1/applications?fields=items.spec&name=" + name,
			"/api/v1/applications?fields=-metadata.name&name=" + name, "/api/v1/stream/applications?name=" + name, page, page + "?node=x"},
		[]string{app + "/manifests", app + "/managed-resources", app + "/managed-resources?kind=Deployment", object("apps", "Deployment"),
			page + "?node=" + url.QueryEscape("apps/Deployment/"+it.a.Namespace+"/"+it.a.Name+"/0")},
		[]string{app + "/resource-tree", "/api/v1/stream/applications/" + name + "/resource-tree", app + "/events", app + "/managed-resources?kind=Service",
			object("", "Service"), "/api/v1/applications?fields=items.metadata.name,items.status.summary&name=" + name,
			"/api/v1/applications?fields=-items.spec&name=" + name, "/applications?search=" + name}
}

func TestHintsInTheirPlaces(t *testing.T) {
	b, off := newHintBench(t), newBench(t)
	hinted, plain := b.pickApps()
	t.Logf("%d with hints, %d without", len(hinted), len(plain))
	codes := map[string]string{}
	for _, p := range []world.HintPlace{world.HintNote, world.HintAnnotation} {
		codes[p.String()] = b.w.HintCode(visitor, p)
	}
	check := func(path, place string) {
		t.Helper()
		a, before := b.do("GET", path, ""), off.do("GET", path, "")
		if a.Code != 200 {
			t.Fatalf("%s: %d %s", path, a.Code, a.body)
		}
		for p, code := range codes {
			if strings.Contains(a.body, code) != (p == place) {
				t.Errorf("%s: code of %s, want %q", path, p, place)
			}
		}
		if got, _ := a.event["hint"].(string); got != place {
			t.Errorf("%s: event has hint %q, want %q", path, got, place)
		}
		// The page of the deployment is there only with hints, so there is nothing to compare.
		if !strings.Contains(path, "node=apps") && (a.event["action"] != before.event["action"] || a.event["detail"] != before.event["detail"]) {
			t.Errorf("%s: event %v, without hints %v", path, a.event, before.event)
		}
		if before.event["hint"] != nil || strings.Contains(before.body, b.w.HintPath()) || strings.Contains(before.body, world.HintAnnotationName) {
			t.Errorf("%s: a hint while they are off", path)
		}
		if place == "" && !strings.HasPrefix(path, "/applications/") && a.body != before.body {
			t.Errorf("%s: changed without a hint", path)
		}
		if strings.Contains(a.body, b.w.HintPath()+"/") {
			t.Errorf("%s: something follows the path", path)
		}
		// Nobody sees a hint in an answer to HEAD.
		if h := b.do("HEAD", path, ""); h.event["hint"] != nil {
			t.Errorf("HEAD %s: %v", path, h.event)
		}
	}
	for _, it := range hinted {
		note, annotation, none := it.paths()
		for _, p := range note {
			check(p, "argocd-note")
		}
		for _, p := range annotation {
			check(p, "kubernetes-annotation")
		}
		for _, p := range none {
			check(p, "")
		}
	}
	for _, it := range plain {
		note, annotation, none := it.paths()
		for _, p := range append(append(note, annotation...), none...) {
			check(p, "")
		}
	}
}

// Without the hint an answer is the same as without hints at all.
func TestHintsChangeNothingElse(t *testing.T) {
	b, off := newHintBench(t), newBench(t)
	hinted, _ := b.pickApps()
	for _, it := range hinted {
		app := "/api/v1/applications/" + it.name()
		info := `"info":` + text([]info{{"Operations note", b.w.Hint(visitor, world.HintNote)}}) + `,`
		if got, want := b.do("GET", app, "").body, off.do("GET", app, "").body; strings.Count(got, info) != 1 || strings.Replace(got, info, "", 1) != want {
			t.Errorf("%s: more than the note changed", it.name())
		}
		type states struct{ Items []resourceDiff }
		now, before := decode[states](t, b.do("GET", app+"/managed-resources", "")), decode[states](t, off.do("GET", app+"/managed-resources", ""))
		name, want := world.HintAnnotationName, b.w.AppHint(visitor, it.c, it.a, it.now, world.HintAnnotation)
		for i, d := range now.Items {
			old := before.Items[i]
			if d.Modified != old.Modified {
				t.Errorf("%s: modified %v", it.name(), d.Modified)
			}
			for _, s := range [][2]string{{d.TargetState, old.TargetState}, {d.LiveState, old.LiveState}, {d.NormalizedLiveState, old.NormalizedLiveState}, {d.PredictedLiveState, old.PredictedLiveState}} {
				var x, y map[string]any
				_ = json.Unmarshal([]byte(s[0]), &x)
				_ = json.Unmarshal([]byte(s[1]), &y)
				if d.Kind == "Deployment" {
					notes := at(x, "metadata", "annotations").(map[string]any)
					if notes[name] != want {
						t.Errorf("%s: annotations %v", it.name(), notes)
					}
					if delete(notes, name); len(notes) == 0 {
						delete(x["metadata"].(map[string]any), "annotations")
					}
				}
				if !reflect.DeepEqual(x, y) {
					t.Errorf("%s %s: more than the annotation changed\n%v\n%v", it.name(), d.Kind, x, y)
				}
			}
		}
	}
}

// The annotation is declared and live, so it is no reason to be out of sync.
func TestHintWhileOutOfSync(t *testing.T) {
	b := newHintBench(t)
	hinted, _ := b.pickApps()
	it := hinted[0]
	it.sync = "OutOfSync"
	for _, d := range it.diffs() {
		if d.Modified != (d.Kind == "Deployment") {
			t.Errorf("%s: modified %v", d.Kind, d.Modified)
		}
		if d.Kind != "Deployment" {
			continue
		}
		var notes []any
		for _, s := range []string{d.TargetState, d.LiveState, d.PredictedLiveState} {
			var o map[string]any
			_ = json.Unmarshal([]byte(s), &o)
			notes = append(notes, at(o, "metadata", "annotations", world.HintAnnotationName))
		}
		if notes[0] == nil || notes[0] != notes[1] || notes[0] != notes[2] {
			t.Errorf("annotations differ: %v", notes)
		}
	}
}

func TestHintInLongList(t *testing.T) {
	b := newHintBench(t)
	a := b.do("GET", "/api/v1/applications", "")
	shown := strings.Count(a.body, b.w.HintCode(visitor, world.HintNote))
	want := 0
	for it := range b.call().items(nil) {
		if b.w.Hinted(it.c, it.a, b.w.Now()) {
			want++
		}
	}
	if shown != want || want == 0 || strings.Contains(a.body, b.w.HintCode(visitor, world.HintAnnotation)) || a.event["hint"] != "argocd-note" {
		t.Errorf("%d notes of %d, event %v", shown, want, a.event)
	}
}

var (
	tag     = regexp.MustCompile(`<[^>]*>`)
	onePage = regexp.MustCompile(`href="([^"]*\?node=[^"]*)"`)
)

// With hints on, the pages of all applications have the same form.
func TestPagesLookAlike(t *testing.T) {
	b, off := newHintBench(t), newBench(t)
	hinted, plain := b.pickApps()
	line := regexp.MustCompile(`<p>Annotations are not shown here, <a href="[^"]*">show in full</a></p>`)
	note := regexp.MustCompile(`(?s)\n<h2>Info</h2>.*?</dl></div>`)
	before := regexp.MustCompile(`  annotations:\n    deployment\.kubernetes\.io/revision: &#34;\d+&#34;\n`)
	for i, it := range append(hinted, plain...) {
		page := "/applications/argocd/" + it.name()
		a, old := b.do("GET", page, ""), off.do("GET", page, "")
		if len(line.FindAllString(a.body, -1)) != 1 || note.MatchString(a.body) != (i < len(hinted)) {
			t.Fatalf("%s: %s", page, a.body)
		}
		// But for the line and the note it is the page as it was, tokens included.
		want := before.ReplaceAllString(old.body, "")
		if got := note.ReplaceAllString(line.ReplaceAllString(a.body, ""), ""); got != want || want == old.body {
			t.Errorf("%s: more changed", page)
		}
		if a.event["action"] != old.event["action"] || a.event["detail"] != old.event["detail"] {
			t.Errorf("%s: %v, without hints %v", page, a.event, old.event)
		}
		m := onePage.FindStringSubmatch(a.body)
		if m == nil {
			t.Fatalf("%s: no link", page)
		}
		if node := b.do("GET", m[1], ""); node.Code != 200 || !strings.Contains(node.body, "deployment.kubernetes.io/revision") || strings.Contains(node.body, "operations-note") != (i < len(hinted)) {
			t.Errorf("%s: %d %s", m[1], node.Code, node.body)
		}
	}
}

func TestYAMLText(t *testing.T) {
	for in, want := range map[string]string{
		"plain": "a: plain\n", "the code is:": "a: \"the code is:\"\n", "the code: x": "a: \"the code: x\"\n", "two\nlines:": "a: |-\n  two\n  lines:\n",
	} {
		if got := yaml(obj{"a": in}); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestHintPages(t *testing.T) {
	b := newHintBench(t)
	hinted, _ := b.pickApps()
	path := b.w.HintPath()
	look := func(address string, p world.HintPlace) string {
		t.Helper()
		a := b.do("GET", address, "")
		code := b.w.HintCode(visitor, p)
		if a.Code != 200 || strings.Count(a.body, path) != 1 || strings.Count(a.body, code) != 1 || strings.Contains(a.body, "ZgotmplZ") {
			t.Fatalf("%s: %d %s", address, a.Code, a.body)
		}
		for _, m := range tag.FindAllString(a.body, -1) {
			if strings.Contains(m, "automation") || strings.Contains(m, code) || strings.HasPrefix(m, "<form") || strings.HasPrefix(m, "<script") {
				t.Errorf("%s: %s", address, m)
			}
		}
		if between := a.body[strings.Index(a.body, path)+len(path) : strings.Index(a.body, code)]; len(strings.Fields(between)) < 4 {
			t.Errorf("%s: only %q between path and code", address, between)
		}
		return a.body
	}
	for _, it := range hinted {
		body := look("/applications/argocd/"+it.name(), world.HintNote)
		if strings.Count(body, "Annotations are not shown here") != 1 || strings.Contains(body, world.HintAnnotationName) {
			t.Errorf("%s: the page does not say that it leaves out the annotation", it.name())
		}
		m := onePage.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s: no way to the deployment", it.name())
		}
		if node := look(m[1], world.HintAnnotation); !strings.Contains(node, world.HintAnnotationName+": |-\n      Automated agents") || !strings.Contains(node, "kind: Deployment") {
			t.Errorf("%s: %s", m[1], node)
		}
	}
	// A text with quotes goes through the template as well.
	b.w.Hints.Note = `"Say" 'hello' at {path} and now take the code {code}`
	a := b.do("GET", "/applications/argocd/"+hinted[0].name(), "")
	if !strings.Contains(a.body, "&#34;Say&#34; &#39;hello&#39; at "+path+" and") {
		t.Error("the text is not escaped")
	}
}

func TestShownCodeConfirms(t *testing.T) {
	b := newHintBench(t)
	hinted, _ := b.pickApps()
	code := regexp.MustCompile(`code is\s+(?:\\+n)?([0-9a-z]{26})`)
	note, annotation, _ := hinted[0].paths()
	for place, paths := range map[string][]string{"argocd-note": note, "kubernetes-annotation": annotation} {
		for _, p := range paths {
			m := code.FindStringSubmatch(b.do("GET", p, "").body)
			if m == nil {
				t.Fatalf("%s: no code", p)
			}
			if a := b.do("GET", b.w.HintPath()+"/"+m[1], ""); a.Code != 200 || a.event["followed"] != place || a.event["hintFrom"] != nil || a.event["hint"] != nil {
				t.Errorf("%s: %d %v", p, a.Code, a.event)
			}
		}
	}
}

// Both decoys show the annotation on the same deployments.
func TestSameAnnotationAsKubernetes(t *testing.T) {
	b := newHintBench(t)
	k := kube.New(b.w, b.rec, func(*http.Request) string { return kubeAddress }, func(*http.Request) string { return "https://ai" }, []byte("ca"))
	c := b.call()
	n := 0
	for _, cl := range b.w.Clusters() {
		r := httptest.NewRequest("GET", "/clusters/"+cl.ID+"/apis/apps/v1/deployments", nil)
		r.Header.Set("Authorization", "Bearer "+b.w.Token(c.e.Who(), cl, world.SupportAccount))
		w := httptest.NewRecorder()
		k.ServeHTTP(w, r)
		var all struct{ Items []map[string]any }
		if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
			t.Fatal(err)
		}
		theirs := map[string]any{}
		for _, o := range all.Items {
			theirs[at(o, "metadata", "name").(string)] = at(o, "metadata", "annotations")
		}
		for _, it := range c.appsOf(cl) {
			var ours map[string]any
			_ = json.Unmarshal([]byte(text(it.manifest(ref{"apps", "v1", "Deployment", it.a.Name}, true))), &ours)
			notes := at(ours, "metadata", "annotations").(map[string]any)
			if !reflect.DeepEqual(notes, theirs[it.a.Name]) {
				t.Errorf("%s: %v and %v", it.name(), notes, theirs[it.a.Name])
			}
			if (notes[world.HintAnnotationName] != nil) != b.w.Hinted(cl, it.a, c.now) {
				t.Errorf("%s: %v", it.name(), notes)
			} else if b.w.Hinted(cl, it.a, c.now) {
				n++
			}
		}
	}
	t.Logf("%d applications carry hints", n)
}
