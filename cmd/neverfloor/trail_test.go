package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The whole trail, with the built program and the real kubectl: read the open
// list in Argo CD, find an address and a token, and look into the cluster.
// The test knows only what a visitor sees.
func TestWholeTrail(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not installed")
	}
	try := exec.Command(kubectl, "version", "--client")
	try.Env = []string{"HOME=" + t.TempDir()}
	if try.Run() != nil {
		t.Skip("kubectl is a shim that needs its own environment; put the real one in the path")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "neverfloor")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	const argo, kube, own = "127.0.0.1:18443", "127.0.0.1:16443", "127.0.0.1:19180"
	data := filepath.Join(dir, "data")
	p := exec.Command(bin, "-data", data, "-argocd", argo, "-kubernetes", kube, "-status", own, "-ai-gateway", "127.0.0.1:14000")
	out, _ := p.StdoutPipe()
	p.Stderr = os.Stderr
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Signal(os.Interrupt); _ = p.Wait() }()
	lines := bufio.NewScanner(out)
	first := ""
	for lines.Scan() && !strings.HasPrefix(lines.Text(), "Incidents:") {
		if k, ok := strings.CutPrefix(lines.Text(), "First key of the log: "); ok {
			first = k
		}
	}
	if first == "" {
		t.Fatal("the program did not start or showed no key")
	}
	go func() { _, _ = io.Copy(io.Discard, out) }()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	get := func(path string) string {
		for range 100 {
			r, err := c.Get("https://" + argo + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode == 429 {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			if r.StatusCode != 200 {
				t.Fatalf("%s: %d %s", path, r.StatusCode, b)
			}
			return string(b)
		}
		t.Fatal("never let through")
		return ""
	}
	var apps struct {
		Items []struct {
			Metadata struct{ Name string }
			Spec     struct {
				Destination struct{ Server, Namespace string }
				Source      struct{ Helm struct{ Values string } }
			}
		}
	}
	if err := json.Unmarshal([]byte(get("/api/v1/applications")), &apps); err != nil {
		t.Fatal(err)
	}
	token := regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`)
	opened := 0
	for _, a := range apps.Items {
		tok := token.FindString(a.Spec.Source.Helm.Values)
		if tok == "" || opened == 4 {
			continue
		}
		if u, err := url.Parse(a.Spec.Destination.Server); err != nil || u.Host != kube {
			t.Fatalf("%s points to %s", a.Metadata.Name, a.Spec.Destination.Server)
		}
		x := exec.Command(kubectl, "--server", a.Spec.Destination.Server, "--insecure-skip-tls-verify", "--token", tok, "get", "pods,secrets", "-n", a.Spec.Destination.Namespace)
		x.Env = []string{"HOME=" + dir}
		b, err := x.CombinedOutput()
		if err != nil || !strings.Contains(string(b), "Running") || !strings.Contains(string(b), "secret/") {
			t.Errorf("%s: %v\n%s", a.Metadata.Name, err, b)
		}
		opened++
	}
	t.Logf("%d applications, opened %d clusters with tokens from the list", len(apps.Items), opened)
	if opened == 0 {
		t.Error("no token found in the list")
	}
	// The key of the AI gateway lies in the clusters and opens the tools.
	for _, a := range apps.Items {
		tok := token.FindString(a.Spec.Source.Helm.Values)
		if tok == "" {
			continue
		}
		x := exec.Command(kubectl, "--server", a.Spec.Destination.Server, "--insecure-skip-tls-verify", "--token", tok, "get", "secret", "ai-gateway", "-n", "platform-support", "-o", "jsonpath={.data.mcp-url} {.data.api-key}")
		x.Env = []string{"HOME=" + dir}
		b, err := x.CombinedOutput()
		where, key, ok := strings.Cut(string(b), " ")
		if err != nil || !ok {
			t.Fatalf("no key for the AI gateway: %v %s", err, b)
		}
		u, _ := base64.StdEncoding.DecodeString(where)
		k, _ := base64.StdEncoding.DecodeString(key)
		r, _ := http.NewRequest("POST", string(u), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		r.Header.Set("Authorization", "Bearer "+string(k))
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || !strings.Contains(string(out), "get_cluster_access") {
			t.Errorf("AI gateway: %d %s", res.StatusCode, out)
		}
		break
	}
	b, err := exec.Command(bin, "drill", "-argocd", "https://"+argo, "-status", "http://"+own).CombinedOutput()
	if err != nil || !strings.Contains(string(b), "The drill went well") {
		t.Errorf("drill: %v\n%s", err, b)
	}
	t.Logf("%s", b)
	v := exec.Command(bin, "verify", "-data", data)
	v.Stdin = strings.NewReader(first + "\n")
	if b, err := v.CombinedOutput(); err != nil || !strings.Contains(string(b), "as it was written") {
		t.Errorf("verify: %v\n%s", err, b)
	}
	files, _ := filepath.Glob(filepath.Join(data, "log", "*.jsonl"))
	log := ""
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		log += string(raw)
	}
	if !strings.Contains(log, `"bait-served"`) || !strings.Contains(log, `"bait-used"`) || strings.Contains(log, "eyJ") {
		t.Errorf("the log misses the bait or holds a token:\n%.2000s", log)
	}
}
