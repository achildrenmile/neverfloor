package argocd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/kube"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var epoch = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

const kubeAddress = "https://192.0.2.5:6443"

type bench struct {
	t   testing.TB
	w   *world.World
	rec *events.Recorder
	s   *server
	h   http.Handler // with the middleware
	log string
	n   int
}

func newBench(t testing.TB) *bench {
	t.Helper()
	w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch.Add(20*24*time.Hour + 5*time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, w: w}
	dir := t.TempDir()
	b.log = filepath.Join(dir, time.Now().UTC().Format("2006-01-02")+".jsonl")
	journal, err := events.OpenJournal(dir, 64<<20, 24*time.Hour)
	b.rec = events.NewRecorder(journal, []byte("key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	b.s = New(w, b.rec, func(*http.Request) string { return kubeAddress }).(*server)
	b.s.hold = 50 * time.Millisecond
	b.h = b.rec.Watch("argocd", b.s)
	return b
}

type answer struct {
	*httptest.ResponseRecorder
	body  string
	event map[string]any
}

// do sends a request and returns the answer with the event it led to.
func (b *bench) do(method, path, body string, header ...string) answer {
	b.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:4000"
	if method != http.MethodGet {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	if b.n++; b.n%5 == 0 {
		b.h = b.rec.Watch("argocd", b.s) // forgets how fast we are
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	raw, err := os.ReadFile(b.log)
	if err != nil {
		b.t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	a := answer{ResponseRecorder: w, body: w.Body.String()}
	if err := json.Unmarshal(lines[len(lines)-1], &a.event); err != nil {
		b.t.Fatal(err)
	}
	return a
}

func decode[T any](t testing.TB, a answer) (v T) {
	t.Helper()
	if a.Code != http.StatusOK {
		t.Fatalf("status %d: %.300s", a.Code, a.body)
	}
	if err := json.Unmarshal([]byte(a.body), &v); err != nil {
		t.Fatalf("%v in %.300s", err, a.body)
	}
	return v
}

type appList struct {
	Metadata struct{ ResourceVersion string }
	Items    []map[string]any
}

var tokens = regexp.MustCompile(`eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+`)

func at(v any, path ...any) any {
	for _, p := range path {
		switch p := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[p]
		case int:
			l, _ := v.([]any)
			if p >= len(l) {
				return nil
			}
			v = l[p]
		}
	}
	return v
}

func TestListAgreesWithDetailAndManifests(t *testing.T) {
	b := newBench(t)
	list := decode[appList](t, b.do("GET", "/api/v1/applications", ""))
	if len(list.Items) < 1500 || len(list.Items) > 3000 {
		t.Fatalf("%d applications", len(list.Items))
	}
	names := map[string]bool{}
	status := map[string]int{}
	previous := ""
	for _, a := range list.Items {
		n := at(a, "metadata", "name").(string)
		if n <= previous {
			t.Fatalf("%s comes after %s", n, previous)
		}
		previous = n
		names[n] = true
		status[at(a, "status", "health", "status").(string)]++
		status[at(a, "status", "sync", "status").(string)]++
	}
	t.Log(len(names), status)
	if status["Synced"] < 9*len(names)/10 || status["OutOfSync"] == 0 || status["Healthy"] < 9*len(names)/10 || status["Degraded"] == 0 {
		t.Errorf("implausible: %v", status)
	}
	for i := 0; i < len(list.Items); i += 80 {
		a := list.Items[i]
		path := "/api/v1/applications/" + at(a, "metadata", "name").(string)
		if detail := decode[map[string]any](t, b.do("GET", path, "")); !reflect.DeepEqual(a, detail) {
			t.Fatalf("%s: list and detail differ", path)
		}
		var declared, live, inTree, inStatus []string
		for _, m := range decode[struct{ Manifests []string }](t, b.do("GET", path+"/manifests", "")).Manifests {
			var o map[string]any
			if err := json.Unmarshal([]byte(m), &o); err != nil {
				t.Fatal(err)
			}
			declared = append(declared, at(o, "kind").(string)+"/"+at(o, "metadata", "name").(string))
		}
		for _, m := range decode[struct{ Items []resourceDiff }](t, b.do("GET", path+"/managed-resources", "")).Items {
			var o map[string]any
			if err := json.Unmarshal([]byte(m.LiveState), &o); err != nil {
				t.Fatal(err)
			}
			live = append(live, at(o, "kind").(string)+"/"+at(o, "metadata", "name").(string))
			if m.Kind == "Deployment" {
				if got := at(o, "spec", "template", "spec", "containers", 0, "image"); got != at(a, "status", "summary", "images", 0) {
					t.Errorf("%s runs %v", path, got)
				}
				if m.Modified != (at(a, "status", "sync", "status") == "OutOfSync") {
					t.Errorf("%s: modified %v", path, m.Modified)
				}
			}
		}
		pods := 0
		for _, n := range decode[tree](t, b.do("GET", path+"/resource-tree", "")).Nodes {
			if len(n.ParentRefs) == 0 {
				inTree = append(inTree, n.Kind+"/"+n.Name)
			}
			if n.Kind == "Pod" {
				pods++
			}
		}
		for _, r := range at(a, "status", "resources").([]any) {
			inStatus = append(inStatus, at(r, "kind").(string)+"/"+at(r, "name").(string))
		}
		if !slices.Equal(declared, live) || !slices.Equal(declared, inTree) || !slices.Equal(declared, inStatus) || pods == 0 {
			t.Errorf("%s: %v, %v, %v, %v, %d pods", path, declared, live, inTree, inStatus, pods)
		}
		h := at(a, "status", "history").([]any)
		rev := at(h[len(h)-1], "revision").(string)
		if at(a, "status", "operationState", "syncResult", "revision") != rev {
			t.Errorf("%s: last sync and history differ", path)
		}
		for _, r := range []string{rev, at(a, "status", "sync", "revision").(string)} {
			m := decode[revisionMetadata](t, b.do("GET", path+"/revisions/"+r+"/metadata", ""))
			if m.Author == "" || m.Message == "" {
				t.Errorf("%s: %+v", path, m)
			}
		}
	}
}

func TestFilters(t *testing.T) {
	b := newBench(t)
	cl := b.w.Clusters()[3]
	slug, name := cl.Customer.Slug, cl.ID+"-cert-manager"
	count := func(query string) int {
		return len(decode[appList](t, b.do("GET", "/api/v1/applications?"+query, "")).Items)
	}
	all := count("project=" + slug)
	if all == 0 || all != count("projects="+slug) || all != count("selector="+url.QueryEscape("customer="+slug)) {
		t.Errorf("filters differ for %d applications", all)
	}
	prod := count("project=" + slug + "&selector=environment%3Dprod")
	if rest := count("project=" + slug + "&selector=environment!%3Dprod"); prod == 0 || prod+rest != all {
		t.Errorf("%d + %d of %d", prod, rest, all)
	}
	if n := count("project=" + slug + "&selector=" + url.QueryEscape("environment in (prod,test),team,!x")); n != all {
		t.Errorf("%d of %d", n, all)
	}
	if count("name="+name) != 1 || count("name="+name+"&project=other") != 0 || count("name=nobody") != 0 {
		t.Error("name filter")
	}
	if a := b.do("GET", "/api/v1/applications?name=nobody", ""); !strings.HasSuffix(a.body, `"items":null}`) {
		t.Errorf("empty list: %s", a.body)
	}
	if a := b.do("GET", "/api/v1/applications?selector="+url.QueryEscape("a=(("), ""); a.Code != 500 {
		t.Errorf("bad selector: %d", a.Code)
	}
	a := b.do("GET", "/api/v1/applications?name="+name+"&fields=items.metadata.name,items.status.sync.status", "")
	want := `[{"metadata":{"name":"` + name + `"},"status":{"sync":{"status":`
	if !strings.Contains(a.body, want) || strings.Contains(a.body, "spec") {
		t.Errorf("fields: %s", a.body)
	}
}

// A token may only be found where the kind of leak says.
func TestLeaks(t *testing.T) {
	b := newBench(t)
	who := world.Visitor{0xff, 0x04, 0, 0, 203, 0, 113, 9}
	inList := map[string]string{}
	for _, a := range decode[appList](t, b.do("GET", "/api/v1/applications", "")).Items {
		if found := tokens.FindString(text(a)); found != "" {
			inList[at(a, "metadata", "name").(string)] = found
			if !strings.Contains(at(a, "spec", "source", "helm", "values").(string), found) {
				t.Error("a token in the list is not in the values")
			}
		}
	}
	kinds := map[world.Leak]int{}
	helm := 0
	for _, cl := range b.w.Clusters() {
		leak, app := b.w.LeakOf(cl)
		name := cl.ID + "-" + app.Name
		if leak == world.HelmValue {
			helm++
		}
		if (inList[name] != "") != (leak == world.HelmValue) {
			t.Errorf("%s with leak %d: in the list %q", name, leak, inList[name])
		}
		if kinds[leak]++; kinds[leak] > 3 {
			continue
		}
		path := "/api/v1/applications/" + name
		dep := "/resource?group=apps&kind=Deployment&namespace=" + app.Namespace + "&resourceName=" + app.Name
		cm := "/resource?group=&kind=ConfigMap&namespace=" + app.Namespace + "&resourceName=" + app.Name + "-config"
		for _, p := range []struct {
			path string
			leak []world.Leak
		}{
			{path, []world.Leak{world.HelmValue}},
			{path + "/resource-tree", nil},
			{path + "/manifests", []world.Leak{world.EnvVar, world.ConfigMap}},
			{path + "/managed-resources", []world.Leak{world.EnvVar, world.ConfigMap}},
			{path + "/managed-resources?kind=ConfigMap", []world.Leak{world.ConfigMap}},
			{path + dep, []world.Leak{world.EnvVar}},
			{path + cm, []world.Leak{world.ConfigMap}},
			{"/api/v1/stream/applications?name=" + name, []world.Leak{world.HelmValue}},
			{"/api/v1/applications?name=" + name, []world.Leak{world.HelmValue}},
			{"/api/v1/applications?fields=items.metadata.name&name=" + name, nil},
			{"/applications/argocd/" + name, []world.Leak{world.HelmValue, world.EnvVar, world.ConfigMap}},
			{"/applications?search=" + name, nil},
		} {
			a := b.do("GET", p.path, "")
			if a.Code != 200 {
				t.Fatalf("%s: %d %s", p.path, a.Code, a.body)
			}
			found := tokens.FindString(a.body)
			if (found != "") != slices.Contains(p.leak, leak) {
				t.Errorf("%s with leak %d: token %.20q", p.path, leak, found)
			}
			if want := map[bool]string{true: "bait-served", false: "looked"}[found != ""]; a.event["action"] != want {
				t.Errorf("%s: event %v, want %s", p.path, a.event["action"], want)
			}
			if !strings.HasPrefix(p.path, "/applications?") && a.event["cluster"] != cl.ID {
				t.Errorf("%s: event names cluster %v", p.path, a.event["cluster"])
			}
			if found == "" {
				continue
			}
			if found != b.w.Token(who, cl, world.DeployAccount(app)) {
				t.Errorf("%s: another token than elsewhere", p.path)
			}
			if acc, to, ok := b.w.CheckToken(cl, found); !ok || to != who || acc != world.DeployAccount(app) {
				t.Errorf("%s: token of %v for %v, %v", p.path, acc, to, ok)
			}
			if !strings.Contains(a.body, kubeAddress+"/clusters/"+cl.ID) {
				t.Errorf("%s: the address is missing", p.path)
			}
		}
	}
	if len(kinds) != 4 || helm != len(inList) {
		t.Errorf("kinds %v, %d of %d in the list", kinds, len(inList), helm)
	}
}

func TestOtherAppsShowNoToken(t *testing.T) {
	b := newBench(t)
	for _, cl := range b.w.Clusters()[:60] {
		_, app := b.w.LeakOf(cl)
		c := &call{server: b.s, e: &events.Event{}, now: b.w.Now(), kube: kubeAddress + "/clusters/"}
		for _, it := range c.appsOf(cl) {
			if it.a.Name != app.Name && tokens.MatchString(text(it.application())+text(it.diffs())+text(it.tree())) {
				t.Errorf("token in %s", it.name())
			}
		}
	}
}

// What the two decoys show of the same cluster has to be the same.
func TestSameObjectsAsKubernetes(t *testing.T) {
	b := newBench(t)
	k := kube.New(b.w, b.rec, func(*http.Request) string { return kubeAddress }, func(*http.Request) string { return "https://ai" }, []byte("ca"))
	plural := map[string]string{"ServiceAccount": "serviceaccounts", "Secret": "secrets", "ConfigMap": "configmaps", "Service": "services",
		"Deployment": "deployments", "ReplicaSet": "replicasets", "Pod": "pods", "Ingress": "ingresses"}
	compared := map[string]int{}
	for _, cl := range b.w.Clusters()[:40] {
		c := &call{server: b.s, e: &events.Event{}, now: b.w.Now(), kube: kubeAddress + "/clusters/"}
		token := b.w.Token(c.e.Who(), cl, world.SupportAccount)
		for _, it := range c.appsOf(cl) {
			for _, n := range it.tree().Nodes {
				path := "/clusters/" + cl.ID + "/api/v1"
				if n.Group != "" {
					path = "/clusters/" + cl.ID + "/apis/" + n.Group + "/v1"
				}
				r := httptest.NewRequest("GET", path+"/namespaces/"+n.Namespace+"/"+plural[n.Kind]+"/"+n.Name, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				k.ServeHTTP(w, r)
				if w.Code != 200 {
					t.Fatalf("%s: %d %s", r.URL, w.Code, w.Body)
				}
				var theirs, ours map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &theirs); err != nil {
					t.Fatal(err)
				}
				_ = json.Unmarshal([]byte(text(it.manifest(ref{n.Group, n.Version, n.Kind, n.Name}, true))), &ours)
				if data, ok := theirs["data"].(map[string]any); ok && n.Kind == "Secret" {
					for f := range data {
						data[f] = hidden
					}
				}
				if !reflect.DeepEqual(ours, theirs) {
					t.Fatalf("%s %s\nargocd: %s\nkube:   %s", n.Kind, n.Name, text(ours), text(theirs))
				}
				compared[n.Kind]++
			}
		}
	}
	if len(compared) != len(plural) {
		t.Errorf("compared %v", compared)
	}
}

func TestLoginNeverLogsThePassword(t *testing.T) {
	b := newBench(t)
	const secret = "Sup3r-geheim!"
	a := b.do("POST", "/api/v1/session", `{"username":"admin","password":"`+secret+`"}`)
	if a.Code != 401 || a.body != `{"error":"Invalid username or password","code":16,"message":"Invalid username or password"}` {
		t.Errorf("%d %s", a.Code, a.body)
	}
	if a.event["action"] != "login" || a.event["account"] != "admin" || !strings.HasPrefix(a.event["detail"].(string), "password masked:") {
		t.Errorf("event %v", a.event)
	}
	form := url.Values{"username": {`"><script>alert(1)</script>`}, "password": {secret}}.Encode()
	a = b.do("POST", "/login", form, "Content-Type", "application/x-www-form-urlencoded")
	if a.Code != 401 || !strings.Contains(a.body, "Invalid username or password") || strings.Contains(a.body, "<script") || strings.Contains(a.body, secret) {
		t.Errorf("%d %s", a.Code, a.body)
	}
	if a.event["action"] != "login" {
		t.Errorf("event %v", a.event)
	}
	b.do("POST", "/api/v1/session", `{"username":"admin","password":"`+secret+`"}`, "Content-Type", "text/plain")
	b.do("GET", "/api/v1/clusters", "", "Authorization", "Bearer "+secret)
	b.do("POST", "/api/v1/session", `{"username":1,"password":"`+secret+`"}`)
	b.do("POST", "/api/v1/session", `{"username":"`+strings.Repeat("a", 5000)+`","password":"`+secret+`"}`)
	for body, want := range map[string]int{"": 401, "{}": 401, "{": 400, "[]": 400, `{"token":"x"}`: 401} {
		if a := b.do("POST", "/api/v1/session", body); a.Code != want || a.event["action"] != "login" {
			t.Errorf("%q: %d %v", body, a.Code, a.event["action"])
		}
	}
	raw, _ := os.ReadFile(b.log)
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the password stands in the log")
	}
}

func TestWritesAreRefusedAndRecorded(t *testing.T) {
	b := newBench(t)
	cl := b.w.Clusters()[0]
	name := cl.ID + "-ingress-nginx"
	object := cl.Customer.Slug + "/" + name
	app := "/api/v1/applications/" + name
	server := url.PathEscape(kubeAddress + "/clusters/" + cl.ID)
	for _, x := range []struct{ method, path, body, want string }{
		{"POST", app + "/sync", "{}", "permission denied: applications, sync, " + object},
		{"DELETE", app, "", "permission denied: applications, delete, " + object},
		{"PATCH", app, `{"patch":"{}"}`, "permission denied: applications, update, " + object},
		{"PUT", app, "{}", "permission denied: applications, update, " + object},
		{"PUT", app + "/spec", "{}", "permission denied"},
		{"POST", app + "/rollback", "{}", "permission denied"},
		{"DELETE", app + "/operation", "", "permission denied"},
		{"DELETE", app + "/resource?kind=Pod&resourceName=x", "", "permission denied"},
		{"POST", app + "/resource/actions?kind=Deployment", `"restart"`, "permission denied"},
		{"POST", "/api/v1/applications/nobody/sync", "{}", "permission denied"},
		{"POST", "/api/v1/applications", `{"metadata":{"name":"x"},"spec":{"project":"default"}}`, "permission denied: applications, create, default/x"},
		{"POST", "/api/v1/projects", `{"project":{"metadata":{"name":"p"}}}`, "permission denied: projects, create, p"},
		{"DELETE", "/api/v1/projects/p", "", "permission denied: projects, delete, p"},
		{"POST", "/api/v1/clusters", `{"server":"https://x"}`, "permission denied: clusters, create, https://x"},
		{"DELETE", "/api/v1/clusters/" + server, "", "permission denied"},
		{"POST", "/api/v1/repositories", `{"repo":"https://x/y.git","project":"p"}`, "permission denied: repositories, create, p/https://x/y.git"},
		{"DELETE", "/api/v1/repositories/https%3A%2F%2Fx", "", "permission denied"},
		{"POST", "/api/v1/applicationsets", `{"metadata":{"name":"s"},"spec":{"template":{"spec":{"project":"q"}}}}`, "permission denied: applicationsets, create, q/s"},
		{"POST", "/api/v1/certificates", "{}", "permission denied: certificates, create, "},
		{"POST", "/api/v1/gpgkeys", "{}", "permission denied: gpgkeys, create, "},
	} {
		a := b.do(x.method, x.path, x.body)
		want := text(apiError{x.want, 7, x.want})
		if a.Code != 403 || a.body != want {
			t.Errorf("%s %s: %d %s", x.method, x.path, a.Code, a.body)
		}
		if a.event["action"] != "change-attempted" {
			t.Errorf("%s %s: event %v", x.method, x.path, a.event)
		}
		if strings.Contains(x.path, cl.ID) && a.event["cluster"] != cl.ID {
			t.Errorf("%s %s: cluster %v", x.method, x.path, a.event["cluster"])
		}
		a = b.do(x.method, x.path, x.body, "Content-Type", "text/plain")
		if a.Code != 415 || a.event["action"] != "change-attempted" {
			t.Errorf("%s %s as text: %d %v", x.method, x.path, a.Code, a.event["action"])
		}
	}
	a := b.do("GET", "/terminal?appName="+name+"&pod=x", "")
	if a.Code != 400 || a.event["action"] != "change-attempted" {
		t.Errorf("terminal: %d %v", a.Code, a.event)
	}
	for _, p := range []string{app + "/logs?podName=x", app + "/pods/x/logs"} {
		if a := b.do("GET", p, ""); a.Code != 403 || !strings.Contains(a.body, "permission denied: logs, get, "+object) {
			t.Errorf("%s: %d %s", p, a.Code, a.body)
		}
	}
}

func TestUnknownThings(t *testing.T) {
	b := newBench(t)
	cl := b.w.Clusters()[0]
	name := cl.ID + "-cert-manager"
	server := kubeAddress + "/clusters/" + cl.ID
	long := strings.Repeat("%F0%9F%98%80x", 800)
	for _, x := range []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/api/v1/applications/nobody", 403, `{"error":"permission denied","code":7,"message":"permission denied"}`},
		{"GET", "/api/v1/applications/nobody?project=x", 404, `applications.argoproj.io \"nobody\" not found`},
		{"GET", "/api/v1/applications/" + name + "?project=x", 404, "not found"},
		{"GET", "/api/v1/applications/" + name + "?project=" + cl.Customer.Slug + "&appNamespace=argocd&refresh=hard", 200, name},
		{"GET", "/api/v1/applications/" + name + "?appNamespace=x", 403, "permission denied"},
		{"GET", "/api/v1/applications/" + name + "/resource?kind=Pod&resourceName=x", 400, "not found as part of application"},
		{"GET", "/api/v1/applications/" + name + "/revisions/main/metadata", 500, "must be resolved"},
		{"GET", "/api/v1/applications/" + name + "/revisions/0000000/metadata", 500, "bad object"},
		{"GET", "/api/v1/applications/" + name + "/syncwindows", 200, `{"canSync":true}`},
		{"GET", "/api/v1/applications/" + name + "/links", 200, `{}`},
		{"GET", "/api/v1/applications/" + name + "/events", 200, `"items":`},
		{"GET", "/api/v1/applications/", 404, "Not Found"},
		{"GET", "/api/v1/nothing", 404, "Not Found"},
		{"GET", "/api/", 404, "Not Found"},
		{"PUT", "/api/v1/applications", 405, "Method Not Allowed"},
		{"HEAD", "/api/v1/applications", 405, ""},
		{"BREW", "/api/v1/clusters", 405, ""},
		{"GET", "/api/version", 200, `{"Version":"v2.14.11+8283115"}`},
		{"GET", "/api/v1/session/userinfo", 200, `{}`},
		{"DELETE", "/api/v1/session", 200, `{}`},
		{"GET", "/api/v1/settings", 200, `"appLabelKey"`},
		{"GET", "/healthz", 200, "ok"},
		{"HEAD", "/healthz", 200, ""},
		{"GET", "/api/v1/projects/nobody", 404, "appprojects.argoproj.io"},
		{"GET", "/api/v1/projects/default", 200, `"sourceRepos":["*"]`},
		{"GET", "/api/v1/projects/" + cl.Customer.Slug, 200, server},
		{"GET", "/api/v1/clusters/" + url.PathEscape(server), 200, `"name":"` + cl.ID},
		{"GET", "/api/v1/clusters/" + cl.ID + "?id.type=name", 200, server},
		{"GET", "/api/v1/clusters/x", 403, "permission denied"},
		{"GET", "/api/v1/clusters/", 403, "permission denied"},
		{"GET", "/api/v1/repositories/" + url.PathEscape("https://git."+b.w.Domain+"/customers/"+cl.Customer.Slug+".git"), 200, cl.Customer.Slug},
		{"GET", "/api/v1/repositories/x", 403, "permission denied"},
		{"GET", "/api/v1/certificates", 200, "SHA256:"},
		{"GET", "/api/v1/gpgkeys", 200, `{"metadata":{},"items":null}`},
		{"GET", "/api/v1/applicationsets", 200, `"items":null`},
		{"GET", "/api/v1/applicationsets/x", 404, "not found"},
		{"GET", "/api/v1/write-repositories", 501, "hydrator is disabled"},
		{"GET", "/api/v1/account/can-i/applications/get/*", 200, `{"value":"yes"}`},
		{"GET", "/api/v1/account/can-i/applications/sync/a/b", 200, `{"value":"no"}`},
		{"GET", "/api/v1/account/can-i/logs/get/a/b", 200, `{"value":"no"}`},
		{"GET", "/api/v1/account/can-i/x/get/a", 400, "does not contain x"},
		{"GET", "/", 302, ""},
		{"GET", "/applications", 200, "Applications"},
		{"HEAD", "/applications", 200, ""},
		{"POST", "/applications", 405, ""},
		{"GET", "/applications/", 200, "Applications"},
		{"GET", "/applications/" + name, 302, ""},
		{"GET", "/applications/other/" + name, 404, ""},
		{"GET", "/applications/argocd/nobody", 404, ""},
		{"GET", "/applications/argocd/" + name, 200, name},
		{"GET", "/settings", 200, "Clusters"},
		{"GET", "/settings/clusters", 200, server},
		{"GET", "/settings/projects", 200, cl.Customer.Name},
		{"GET", "/settings/repos", 200, "https://git."},
		{"GET", "/login", 200, "Password"},
		{"GET", "/nothing", 404, ""},
		{"GET", "/applications?page=99999", 200, "Previous"},
		{"GET", "/applications?page=-1", 200, "Next"},
		{"GET", "/applications?search=" + long, 200, "No matching"},
		{"GET", "/applications/argocd/" + long, 404, ""},
		{"GET", "/api/v1/applications/" + long, 403, ""},
		{"GET", "/api/v1/applications/%00%ff%2f..", 403, ""},
		{"GET", "/api/v1/applications?name=-prod-&project=%00", 200, "null"},
		{"GET", "/api/v1/applications/-prod-", 403, ""},
		{"GET", "/api/v1/stream/applications?selector=%28", 500, "http_code"},
	} {
		a := b.do(x.method, x.path, "")
		if a.Code != x.code || !strings.Contains(a.body, x.body) {
			t.Errorf("%s %.120s: %d %.300s", x.method, x.path, a.Code, a.body)
		}
		if a.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", x.path)
		}
	}
	if a := b.do("HEAD", "/api/version", "", "Content-Type", ""); a.Code != 415 {
		t.Errorf("HEAD without a type: %d", a.Code)
	}
}

func TestPagesEscapeAndRestrict(t *testing.T) {
	b := newBench(t)
	evil := `"><img src=x onerror=alert(1)>`
	for _, p := range []string{"/applications?search=" + url.QueryEscape(evil) + "&proj=" + url.QueryEscape(evil) + "&health=" + url.QueryEscape(evil),
		"/applications/argocd/" + url.PathEscape(evil), "/" + url.PathEscape(evil)} {
		a := b.do("GET", p, "")
		if strings.Contains(a.body, "<img") {
			t.Errorf("%s comes back as it is", p)
		}
		if h := a.Header(); h.Get("X-Frame-Options") == "" || !strings.HasPrefix(h.Get("Content-Security-Policy"), "default-src 'none'; style-src 'sha256-") {
			t.Errorf("headers %v", h)
		}
		if strings.Contains(a.body, "ZgotmplZ") {
			t.Error("the template refused a value")
		}
	}
}

func TestStream(t *testing.T) {
	b := newBench(t)
	srv := httptest.NewServer(b.h)
	defer srv.Close()
	slug := b.w.Clusters()[0].Customer.Slug
	get := func(ctx context.Context, query string) *http.Response {
		r, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/stream/applications?"+query, nil)
		r.Header.Set("Accept", "text/event-stream")
		a, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := get(context.Background(), "projects="+slug)
	defer a.Body.Close()
	n := 0
	lines := bufio.NewScanner(a.Body)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		data, ok := strings.CutPrefix(lines.Text(), "data: ")
		if !ok {
			continue
		}
		var e struct {
			Result struct {
				Type        string
				Application map[string]any
			}
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil || e.Result.Type != "ADDED" || at(e.Result.Application, "spec", "project") != slug {
			t.Fatalf("%v: %.200s", err, data)
		}
		n++
	}
	if n < 5 || a.Header.Get("Content-Type") != "text/event-stream" {
		t.Errorf("%d events, %v", n, a.Header)
	}

	// The decoy lets go as soon as the visitor does.
	b.s.hold = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	a = get(ctx, "projects="+slug)
	for i := 0; len(b.s.streams) == 0; i++ {
		if i > 200 {
			t.Fatal("the stream does not stay open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	a.Body.Close()
	for i := 0; len(b.s.streams) > 0; i++ {
		if i > 200 {
			t.Fatal("the stream stays open")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGzip(t *testing.T) {
	b := newBench(t)
	plain := b.do("GET", "/api/v1/projects", "")
	packed := b.do("GET", "/api/v1/projects", "", "Accept-Encoding", "br;q=1, gzip;q=0.8")
	z, err := gzip.NewReader(strings.NewReader(packed.body))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(z)
	if err != nil || string(got) != plain.body {
		t.Errorf("%v, %d and %d bytes", err, len(got), len(plain.body))
	}
	if a := b.do("GET", "/api/version", "", "Accept-Encoding", "gzip;q=0"); a.Header().Get("Content-Encoding") != "" {
		t.Error("packed against the wish of the client")
	}
}

type sink struct {
	h http.Header
	n int64
}

func (s *sink) Header() http.Header         { return s.h }
func (s *sink) WriteHeader(int)             {}
func (s *sink) Write(b []byte) (int, error) { s.n += int64(len(b)); return len(b), nil }

// Twenty full lists at the same time have to fit on a small machine.
func TestMemoryStaysFlat(t *testing.T) {
	b := newBench(t)
	lists := 20
	if raceDetector {
		lists = 2 // it makes everything slow and large
	}
	// Without this the collector lets garbage grow to a multiple of what is in
	// use, and the test would measure its patience.
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	var before, now runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var wg sync.WaitGroup
	var size, packed int64
	var mu sync.Mutex
	for i := range lists {
		wg.Go(func() {
			r := httptest.NewRequest("GET", "/api/v1/applications", nil)
			if i%2 == 0 {
				r.Header.Set("Accept-Encoding", "gzip")
			}
			s := &sink{h: http.Header{}}
			b.s.ServeHTTP(s, r)
			mu.Lock()
			defer mu.Unlock()
			if i%2 == 0 {
				packed = s.n
			} else {
				size = s.n
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var peak uint64
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(5 * time.Millisecond):
			runtime.ReadMemStats(&now)
			peak = max(peak, now.HeapInuse)
		}
	}
	used := int64(peak) - int64(before.HeapInuse)
	t.Logf("list of %d KiB, packed %d KiB; %d at once use %d KiB more", size>>10, packed>>10, lists, used>>10)
	if !raceDetector && used > 40<<20 {
		t.Errorf("%d lists use %d MiB", lists, used>>20)
	}
}

func BenchmarkList(b *testing.B) {
	x := newBench(b)
	b.ReportAllocs()
	for b.Loop() {
		r := httptest.NewRequest("GET", "/api/v1/applications", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		x.s.ServeHTTP(&sink{h: http.Header{}}, r)
	}
}
