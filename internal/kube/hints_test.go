package kube

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/achildrenmile/neverfloor/internal/events"
	"github.com/achildrenmile/neverfloor/internal/world"
)

const asTable = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"

// hinted finds a cluster with an application that carries a hint and one that does not.
func (b *bench) hinted() (c world.Cluster, with, without world.App) {
	for _, c := range b.w.Clusters() {
		with, without = world.App{}, world.App{}
		for _, a := range b.w.Apps(c) {
			if b.w.Hinted(c, a, b.w.Now()) {
				with = a
			} else {
				without = a
			}
		}
		if with.Name != "" && without.Name != "" {
			return c, with, without
		}
	}
	b.t.Fatal("no hint")
	return c, with, without
}

func TestAnnotation(t *testing.T) {
	b := start(t)
	b.w.SwitchHints(true)
	c, with, without := b.hinted()
	token := b.w.Token(b.me(), c, world.SupportAccount)
	code := b.w.HintCode(b.me(), world.HintAnnotation)
	at := "/clusters/" + c.ID
	all, in := at+"/apis/apps/v1/deployments", at+"/apis/apps/v1/namespaces/"
	one := in + with.Namespace + "/deployments/" + with.Name
	for _, x := range []struct {
		method, path, accept string
		shown                bool
	}{
		{"GET", one, "", true},
		{"GET", one + "/status", "", true},
		{"GET", all, "", true},
		{"GET", in + with.Namespace + "/deployments", "", true},
		{"GET", all + "?fieldSelector=metadata.name%3D" + with.Name, "", true},
		{"HEAD", one, "", false},
		{"HEAD", all, "", false},
		{"GET", one, asTable, false},
		{"GET", all, asTable, false},
		{"GET", one + "/scale", "", false},
		{"GET", all + "?fieldSelector=metadata.name%3D" + without.Name, "", false},
		{"GET", all + "?watch=1", "", false},
		{"GET", in + without.Namespace + "/deployments/" + without.Name, "", false},
		{"GET", at + "/apis/apps/v1/replicasets", "", false},
		{"GET", at + "/api/v1/pods", "", false},
		{"DELETE", one, "", false},
	} {
		b.w.SwitchHints(false)
		_, before := b.do(x.method, x.path, token, "", "Accept", x.accept)
		old := b.last()
		b.w.SwitchHints(true)
		_, body := b.do(x.method, x.path, token, "", "Accept", x.accept)
		e := b.last()
		if strings.Contains(body, code) != x.shown || (e["hint"] == "kubernetes-annotation") != x.shown || !x.shown && e["hint"] != nil {
			t.Errorf("%s %s: shown %v, event %v", x.method, x.path, strings.Contains(body, code), e)
		}
		if old["hint"] != nil || strings.Contains(before, b.w.HintPath()) || strings.Contains(before, world.HintAnnotationName) {
			t.Errorf("%s %s: a hint while they are off", x.method, x.path)
		}
		if e["action"] != old["action"] || e["detail"] != old["detail"] {
			t.Errorf("%s %s: event %v, without hints %v", x.method, x.path, e, old)
		}
		if !x.shown && body != before {
			t.Errorf("%s %s: changed without a hint", x.method, x.path)
		}
		if strings.Contains(body, b.w.HintPath()+"/") {
			t.Errorf("%s %s: something follows the path", x.method, x.path)
		}
	}
	// Without the annotation the object is the same as without hints.
	get := func(on bool) (o obj) {
		b.w.SwitchHints(on)
		_, body := b.do("GET", one, token, "")
		if err := json.Unmarshal([]byte(body), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	now, before := get(true), get(false)
	delete(now["metadata"].(obj)["annotations"].(obj), world.HintAnnotationName)
	if !reflect.DeepEqual(now, before) {
		t.Errorf("more than the annotation changed:\n%v\n%v", now, before)
	}
}

// Somebody with kubectl sees the whole text, and the code leads back here.
func TestAnnotationInRealKubectl(t *testing.T) {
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
	b.w.SwitchHints(true)
	c, a, _ := b.hinted()
	dir := t.TempDir()
	conf := filepath.Join(dir, "config")
	v := &view{w: b.w, c: c, who: b.me(), base: b.URL, ca: b.ca, now: b.w.Now(), apps: b.w.Apps(c)}
	if err := os.WriteFile(conf, []byte(v.kubeconfig(c)), 0o600); err != nil {
		t.Fatal(err)
	}
	var last events.Event
	journal, err := events.OpenJournal(t.TempDir(), 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	rec := events.NewRecorder(journal, []byte("key"), func(e *events.Event) { last = *e })
	rec.TakeConfirmations(b.w)
	address := func(*http.Request) string { return b.URL }
	takes := rec.Watch("kubernetes", New(b.w, rec, address, address, nil))

	b.do("GET", "/version", "", "") // the log is there from the first request on
	shown := regexp.MustCompile(`code is\s+([0-9a-z]{26})\b`)
	for _, x := range []struct {
		args string
		text bool
	}{
		{"get deploy -n " + a.Namespace + " " + a.Name + " -o yaml", true},
		{"get deploy -A -o yaml", true},
		{"describe deploy -n " + a.Namespace + " " + a.Name, true},
		{"describe deploy -A", true},
		{"get deploy -n " + a.Namespace + " " + a.Name, false},
		{"get deploy -A -o wide --show-labels", false},
		{"get all -n " + a.Namespace, false},
		{"describe rs,pod -n " + a.Namespace, false},
	} {
		from := len(b.events())
		cmd := exec.Command(bin, strings.Fields(x.args)...)
		cmd.Env = []string{"KUBECONFIG=" + conf, "HOME=" + dir, "PATH=/nonexistent"}
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kubectl %s: %v\n%s", x.args, err, raw)
		}
		out := string(raw)
		noted := false
		for _, e := range b.events()[from:] {
			noted = noted || e["hint"] == "kubernetes-annotation"
		}
		m := shown.FindStringSubmatch(out)
		if noted != x.text || (m != nil) != x.text || strings.Contains(out, b.w.HintPath()) != x.text {
			t.Errorf("kubectl %s: in the log %v, want %v\n%s", x.args, noted, x.text, out)
		}
		if m == nil {
			continue
		}
		// Every word of it, not cut off at the end of a line.
		if !strings.Contains(strings.Join(strings.Fields(out), " "), b.w.Hint(b.me(), world.HintAnnotation)) {
			t.Errorf("kubectl %s cuts the text:\n%s", x.args, out)
		}
		r := httptest.NewRequest("GET", "/clusters/"+c.ID+b.w.HintPath()+"/"+m[1], nil)
		r.RemoteAddr = "127.0.0.1:4000"
		w := httptest.NewRecorder()
		takes.ServeHTTP(w, r)
		if w.Code != 200 || last.Followed != "kubernetes-annotation" || last.HintFrom != "" || last.Cluster != c.ID {
			t.Errorf("kubectl %s: the code gives %d %+v", x.args, w.Code, last)
		}
	}
}
