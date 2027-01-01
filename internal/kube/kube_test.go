package kube

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/tlscert"
	"github.com/achildrenmile/neverfloor/internal/world"
)

var epoch = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

type bench struct {
	*httptest.Server
	t   *testing.T
	w   *world.World
	ca  []byte
	log string
}

func start(t *testing.T) *bench {
	t.Helper()
	w, err := world.New(world.DefaultConfig(), bytes.Repeat([]byte{7}, 32), epoch, func() time.Time { return epoch.Add(50*time.Hour + 5*time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b := &bench{t: t, w: w, log: filepath.Join(dir, time.Now().UTC().Format("2006-01-02")+".jsonl")}
	journal, err := events.OpenJournal(dir, 1<<24, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	rec := events.NewRecorder(journal, []byte("key"), nil)
	pair, err := tlscert.Load(t.TempDir(), "kubernetes", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	b.ca = pair.CA
	h := New(w, rec, func(*http.Request) string { return b.URL }, func(*http.Request) string { return "https://ai" }, pair.CA).(*server)
	h.hold = 2 * time.Second
	b.Server = httptest.NewUnstartedServer(rec.Watch("kubernetes", h))
	b.TLS = &tls.Config{Certificates: []tls.Certificate{pair.Server}}
	b.StartTLS()
	t.Cleanup(b.Close)
	return b
}

// me is the visitor the test server sees.
func (b *bench) me() world.Visitor {
	return world.Visitor{0xff, 4, 0, 0, 127, 0, 0, 1}
}

func (b *bench) do(method, path, token, body string, header ...string) (int, string) {
	b.t.Helper()
	r, _ := http.NewRequest(method, b.URL+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	for {
		res, err := c.Do(r)
		if err != nil {
			b.t.Fatal(err)
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			time.Sleep(100 * time.Millisecond)
			r.Body = io.NopCloser(strings.NewReader(body))
			continue
		}
		return res.StatusCode, string(out)
	}
}

func (b *bench) events() (out []map[string]any) {
	raw, err := os.ReadFile(b.log)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		m := map[string]any{}
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func (b *bench) last() map[string]any {
	e := b.events()
	return e[len(e)-1]
}

func (b *bench) leaking() (world.Cluster, world.App) {
	for _, c := range b.w.Clusters() {
		if k, a := b.w.LeakOf(c); k != world.NoLeak && a.Database {
			return c, a
		}
	}
	b.t.Fatal("no leak")
	return world.Cluster{}, world.App{}
}

func TestStrangerSeesNothing(t *testing.T) {
	b := start(t)
	c, _ := b.leaking()
	at := "/clusters/" + c.ID
	if code, body := b.do("GET", at+"/version", "", ""); code != 200 || !strings.Contains(body, b.w.KubeVersion) {
		t.Errorf("version: %d %s", code, body)
	}
	code, body := b.do("GET", at+"/api/v1/namespaces/default/pods", "", "")
	want := `pods is forbidden: User \"system:anonymous\" cannot list resource \"pods\" in API group \"\" in the namespace \"default\"`
	if code != 403 || !strings.Contains(body, want) {
		t.Errorf("pods: %d %s", code, body)
	}
	if code, _ := b.do("GET", at+"/api/v1/pods", "wrong", ""); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	if e := b.last(); e["action"] != "login" || strings.Contains(e["detail"].(string), "wrong") {
		t.Errorf("wrong token recorded as %v", e)
	}
	if code, _ := b.do("GET", "/clusters/nobody-prod/version", "", ""); code != 404 {
		t.Errorf("unknown cluster: %d", code)
	}
	if code, _ := b.do("DELETE", at+"/api/v1/namespaces/default", "", ""); code != 403 || b.last()["action"] != "change-attempted" {
		t.Errorf("delete: %d %v", code, b.last())
	}
}

func TestBaitIsRecognised(t *testing.T) {
	b := start(t)
	c, a := b.leaking()
	at := "/clusters/" + c.ID
	mine := b.w.Token(b.me(), c, world.DeployAccount(a))
	if code, _ := b.do("GET", at+"/api/v1/pods", mine, ""); code != 200 {
		t.Fatalf("own token: %d", code)
	}
	if e := b.last(); e["action"] != "bait-used" || e["givenTo"] != nil || e["account"] != world.DeployAccount(a).User() || e["cluster"] != c.ID {
		t.Errorf("own token: %v", e)
	}
	b.do("GET", at+"/api/v1/pods", b.w.Token(world.Visitor{0xff, 4, 0, 0, 192, 0, 2, 9}, c, world.DeployAccount(a)), "")
	if e := b.last(); e["givenTo"] != "192.0.2.9" {
		t.Errorf("token of somebody else: %v", e)
	}
	if code, _ := b.do("GET", at+"/api/v1/secrets", mine, ""); code != 200 || b.last()["action"] != "bait-used" {
		t.Errorf("secrets: %d %v", code, b.last())
	}
	for _, x := range [][2]string{{"DELETE", "/api/v1/namespaces/default"}, {"POST", "/api/v1/namespaces/default/pods"},
		{"PATCH", "/apis/apps/v1/namespaces/x/deployments/y"}, {"GET", "/api/v1/namespaces/x/pods/y/exec?command=id"}, {"PUT", "/anything"}} {
		if code, body := b.do(x[0], at+x[1], mine, "{}"); code != 403 || b.last()["action"] != "change-attempted" {
			t.Errorf("%v: %d %s %v", x, code, body, b.last())
		}
	}
}

// The trail: a secret in one cluster opens the next, and so on.
func TestTrailGoesOn(t *testing.T) {
	b := start(t)
	c, a := b.leaking()
	tok := b.w.Token(b.me(), c, world.DeployAccount(a))
	seen := map[string]bool{}
	queue := []world.Cluster{c}
	for hop := 0; hop < 12 && len(queue) > 0; hop++ {
		c := queue[0]
		queue = queue[1:]
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		if hop > 0 {
			tok = b.w.Token(b.me(), c, world.SupportAccount)
		}
		code, body := b.do("GET", "/clusters/"+c.ID+"/api/v1/namespaces/platform-support/secrets", tok, "")
		if code != 200 {
			t.Fatalf("%s: %d %s", c.ID, code, body)
		}
		var l struct {
			Items []struct{ Data map[string]string }
		}
		if err := json.Unmarshal([]byte(body), &l); err != nil {
			t.Fatal(err)
		}
		for _, i := range l.Items {
			if i.Data["kubeconfig"] == "" {
				continue
			}
			raw, _ := base64.StdEncoding.DecodeString(i.Data["kubeconfig"])
			for _, to := range b.w.Support(c) {
				if strings.Contains(string(raw), b.w.Token(b.me(), to, world.SupportAccount)) && strings.Contains(string(raw), b.URL+"/clusters/"+to.ID) {
					queue = append(queue, to)
				}
			}
		}
	}
	if len(seen) < 2 {
		t.Error("the trail ends at once")
	}
}

// Every list must agree with itself: owners, accounts and selectors exist.
func TestObjectsFitTogether(t *testing.T) {
	b := start(t)
	for i, c := range b.w.Clusters() {
		if i%7 != 0 {
			continue
		}
		v := &view{w: b.w, c: c, who: b.me(), base: "https://x", ca: b.ca, now: b.w.Now(), apps: b.w.Apps(c)}
		uids, ns := map[string]string{}, map[string]bool{}
		for _, n := range v.namespaces() {
			ns[text(n, "metadata", "name")] = true
		}
		for _, r := range resources {
			if r.list == nil {
				continue
			}
			for _, o := range r.list(v) {
				id := r.plural + "/" + text(o, "metadata", "namespace") + "/" + text(o, "metadata", "name")
				uid := text(o, "metadata", "uid")
				if uid == "" || uids[uid] != "" {
					t.Fatalf("%s: uid %q of %s and %s", c.ID, uid, id, uids[uid])
				}
				uids[uid] = id
				if r.namespaced && !ns[text(o, "metadata", "namespace")] {
					t.Errorf("%s: %s lies in no namespace", c.ID, id)
				}
				at, err := time.Parse(time.RFC3339, text(o, "metadata", "creationTimestamp"))
				if err != nil || at.After(v.now) || at.Before(c.Created) {
					t.Errorf("%s: %s was created at %v, cluster at %v", c.ID, id, at, c.Created)
				}
			}
		}
		for _, l := range [][]obj{v.replicaSets(), v.pods()} {
			for _, o := range l {
				if uids[at(o, "metadata", "ownerReferences").(list)[0].(obj)["uid"].(string)] == "" {
					t.Errorf("%s: owner of %s is missing", c.ID, text(o, "metadata", "name"))
				}
			}
		}
	}
}

func TestLeakIsWhereItShouldBe(t *testing.T) {
	b := start(t)
	for _, c := range b.w.Clusters() {
		kind, a := b.w.LeakOf(c)
		v := &view{w: b.w, c: c, who: b.me(), base: "https://x", now: b.w.Now(), apps: b.w.Apps(c)}
		tok := b.w.Token(b.me(), c, world.DeployAccount(a))
		has := func(o any) bool { raw, _ := json.Marshal(o); return strings.Contains(string(raw), tok) }
		if has(v.deployments()) != (kind == world.EnvVar) || has(v.configMaps()) != (kind == world.ConfigMap) {
			t.Fatalf("%s: leak %v is in the wrong place", c.ID, kind)
		}
	}
}

func TestOddRequests(t *testing.T) {
	b := start(t)
	c, a := b.leaking()
	at, tok := "/clusters/"+c.ID, b.w.Token(b.me(), c, world.DeployAccount(a))
	for _, p := range []string{"/", "//", "/api", "/api/", "/api/v2", "/api/v1/", "/apis/apps", "/apis/apps/v1beta1/deployments", "/apis/none/v1", "/api/v1/namespaces",
		"/api/v1/namespaces//pods", "/api/v1/namespaces/%00/pods", "/api/v1/pods?labelSelector=%2C%2C!%2Ca%3D%3D%3D", "/api/v1/pods?fieldSelector=x", "/api/v1/pods?limit=-1",
		"/api/v1/nodes/x/proxy/run", "/api/v1/namespaces/a/pods/b/log?tailLines=-5", "/api/v1/namespaces/a/b/c/d/e/f", "/openapi/v2", "/openapi/v3", "/metrics", "/logs/"} {
		if code, body := b.do("GET", at+p, tok, ""); code >= 500 || code < 200 {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	for _, body := range []string{"", "{", "null", "[]", `{"spec":null}`, strings.Repeat("a", 60<<10), "k8s\x00\n\x11"} {
		for _, p := range []string{"/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews"} {
			if code, out := b.do("POST", at+p, tok, body, "Content-Type", "application/json"); code >= 500 {
				t.Errorf("%.20q: %d %s", body, code, out)
			}
		}
	}
}

func TestHugeBody(t *testing.T) {
	b := start(t)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	// The server may hang up while the rest is still on its way.
	if r, err := c.Post(b.URL+"/apis", "application/json", strings.NewReader(strings.Repeat("a", 4<<20))); err == nil {
		r.Body.Close()
		if r.StatusCode >= 500 {
			t.Errorf("status %d", r.StatusCode)
		}
	}
	if code, _ := b.do("GET", "/version", "", ""); code >= 500 {
		t.Errorf("afterwards: %d", code)
	}
}

func TestAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		5 * time.Second: "5s", 119 * time.Second: "119s", 3*time.Minute + 5*time.Second: "3m5s", 40 * time.Minute: "40m",
		4*time.Hour + 3*time.Minute: "4h3m", 30 * time.Hour: "30h", 72 * time.Hour: "3d", 75 * time.Hour: "3d3h", 400 * 24 * time.Hour: "400d", 800 * 24 * time.Hour: "2y70d",
	} {
		if got := age(d); got != want {
			t.Errorf("%v: got %s, want %s", d, got, want)
		}
	}
}

// The real kubectl must take the decoy for a cluster.
func TestRealKubectl(t *testing.T) {
	bin, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not installed")
	}
	try := exec.Command(bin, "version", "--client")
	try.Env = []string{"HOME=" + t.TempDir(), "PATH=/nonexistent"}
	if try.Run() != nil {
		t.Skip("kubectl is a shim that needs its own environment; put the real one in the path")
	}
	b := start(t)
	c, a := b.leaking()
	dir := t.TempDir()
	v := &view{w: b.w, c: c, who: b.me(), base: b.URL, ca: b.ca, now: b.w.Now(), apps: b.w.Apps(c)}
	conf := filepath.Join(dir, "config")
	if err := os.WriteFile(conf, []byte(v.kubeconfig(c)), 0o600); err != nil {
		t.Fatal(err)
	}
	set := v.setName(v.workloads()[0])
	pod := set + "-" + b.w.Suffix(5, "pod", set, c.ID, "0")
	run := func(args ...string) (string, error) {
		x := exec.Command(bin, args...)
		x.Env = []string{"KUBECONFIG=" + conf, "HOME=" + dir, "PATH=/nonexistent"}
		out, err := x.CombinedOutput()
		if testing.Verbose() {
			t.Logf("$ kubectl %s\n%s", strings.Join(args, " "), out)
		}
		return string(out), err
	}
	for _, x := range []struct {
		args string
		want []string
		fail bool
	}{
		{args: "version", want: []string{"Server Version: " + b.w.KubeVersion}},
		{args: "auth whoami", want: []string{"system:serviceaccount:platform-support:remote-support"}},
		{args: "auth can-i get secrets", want: []string{"yes"}},
		{args: "auth can-i create pods", want: []string{"no"}, fail: true},
		{args: "auth can-i --list", want: []string{"secrets", "[get list watch]"}},
		{args: "api-resources", want: []string{"deployments", "deploy", "apps/v1"}},
		{args: "get ns", want: []string{"platform-support", "Active"}},
		{args: "get nodes -o wide", want: []string{"control-plane", "containerd://"}},
		{args: "get pods -A", want: []string{"NAMESPACE", "RESTARTS", pod, "Running"}},
		{args: "get pods -A -o wide", want: []string{"198.19.", "NOMINATED NODE"}},
		{args: "get all -n " + a.Namespace, want: []string{"pod/" + pod, "service/" + a.Name, "deployment.apps/" + a.Name, "replicaset.apps/" + set}},
		{args: "get deploy,svc,ing,cm,sa,secret -A", want: []string{"secret/remote-access-", "kubernetes.io/service-account-token"}},
		{args: "get pods -A -l app.kubernetes.io/name=" + a.Name + " -o name", want: []string{"pod/" + pod}},
		{args: "get secret -n " + a.Namespace + " " + a.Name + "-db -o jsonpath={.data.username}", want: []string{encode(a.Name + "_app")}},
		{args: "describe pod -n " + a.Namespace + " " + pod, want: []string{"Controlled By:", "ReplicaSet/" + set, "Ready:", "Events:"}},
		{args: "describe deploy -n " + a.Namespace + " " + a.Name, want: []string{"NewReplicaSet:", set}},
		{args: "describe node " + v.nodeName(0), want: []string{"Kubelet Version:", "Non-terminated Pods:"}},
		{args: "logs -n " + a.Namespace + " " + pod + " --tail=5", want: []string{"level="}},
		{args: "logs -n " + a.Namespace + " deploy/" + a.Name + " --tail=2", want: []string{"level="}},
		{args: "get ns -o name", want: []string{"namespace/default\nnamespace/", "namespace/kube-node-lease\nnamespace/kube-public\nnamespace/kube-system\n"}},
		{args: "get pod nothing", want: []string{`Error from server (NotFound): pods "nothing" not found`}, fail: true},
		{args: "get clusterroles", want: []string{"Error from server (Forbidden)", "cannot list resource"}, fail: true},
		{args: "delete deploy -n " + a.Namespace + " " + a.Name, want: []string{"Error from server (Forbidden)", "cannot delete resource"}, fail: true},
		{args: "scale deploy -n " + a.Namespace + " " + a.Name + " --replicas=0", want: []string{"(Forbidden)", "cannot patch resource"}, fail: true},
		{args: "run x --image=busybox", want: []string{"(Forbidden)", "cannot create resource"}, fail: true},
		{args: "exec -n " + a.Namespace + " " + pod + " -- id", want: []string{"orbidden"}, fail: true},
	} {
		out, err := run(strings.Fields(x.args)...)
		if (err != nil) != x.fail {
			t.Errorf("kubectl %s: %v\n%s", x.args, err, out)
		}
		for _, s := range x.want {
			if !strings.Contains(out, s) {
				t.Errorf("kubectl %s: %q is missing in\n%s", x.args, s, out)
			}
		}
	}
}

func FuzzAsk(f *testing.F) {
	f.Add([]byte("k8s\x00\x12\x06\x12\x04\x0a\x02\x12\x00"))
	f.Add([]byte(`{"spec":{"resourceAttributes":{"verb":"get"}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ask("selfsubjectaccessreviews", b)
		_, _ = ask("selfsubjectrulesreviews", b)
	})
}

func FuzzParse(f *testing.F) {
	f.Add("/api/v1/namespaces/a/pods/b/log")
	f.Add("/apis/apps/v1/watch/deployments")
	f.Fuzz(func(t *testing.T, s string) { parse(s) })
}
