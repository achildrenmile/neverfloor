package main

import (
	"bufio"
	"crypto/tls"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/achildrenmile/neverfloor/internal/world"
)

// The built program takes a confirmation at all three decoys when -hints is on.
func TestConfirmationInTheProgram(t *testing.T) {
	dir := t.TempDir()
	bin, data := filepath.Join(dir, "neverfloor"), filepath.Join(dir, "data")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	addrs := []string{"127.0.0.1:18444", "127.0.0.1:16444", "127.0.0.1:14001"}
	p := exec.Command(bin, "-hints", "-data", data, "-argocd", addrs[0], "-kubernetes", addrs[1], "-ai-gateway", addrs[2], "-status", "127.0.0.1:19181")
	out, err := p.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Signal(os.Interrupt); _ = p.Wait() }()
	lines, up := bufio.NewScanner(out), false
	for !up && lines.Scan() {
		up = strings.HasPrefix(lines.Text(), "Incidents:")
	}
	if !up {
		t.Fatal("the program did not start")
	}
	w, err := world.Open(data, world.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	code := w.HintCode(world.VisitorOf(netip.MustParseAddr("127.0.0.1")), world.HintNote)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, a := range addrs {
		r, err := c.Get("https://" + a + w.HintPath() + "/" + code)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Errorf("%s: %d", a, r.StatusCode)
		}
	}
	files, _ := filepath.Glob(filepath.Join(data, "log", "*.jsonl"))
	log := ""
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		log += string(raw)
	}
	if strings.Count(log, `"followed":"argocd-note"`) != 3 || strings.Contains(log, code) || strings.Contains(log, "hintFrom") {
		t.Errorf("the log:\n%s", log)
	}
}
