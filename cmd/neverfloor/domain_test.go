package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The warning about the domain comes only with hints on. As in TestHintsSwitch
// the program ends before it opens anything.
func TestDomainWarning(t *testing.T) {
	for _, c := range []struct {
		domain, flag string
		warn         bool
	}{
		{"hosting.example", "-hints", false}, {"hosting.internal", "-hints", false},
		{"hosting.example.com", "-hints", true}, {"hosting.example.com", "-hints=false", false},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "world.json")
		if err := os.WriteFile(file, []byte(`{"domain": "`+c.domain+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := os.Create(filepath.Join(dir, "out"))
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = out
		err = run([]string{"-data", filepath.Join(dir, "data"), "-world", file, "-status", "127.0.0.1:wrong", c.flag})
		os.Stdout = old
		out.Close()
		if err == nil || !strings.Contains(err.Error(), "wrong") {
			t.Fatalf("%+v: %v", c, err)
		}
		b, _ := os.ReadFile(out.Name())
		if got := strings.Contains(string(b), "WARNING: pages with hints also show hosts of "+c.domain); got != c.warn {
			t.Errorf("%+v: warned %v", c, got)
		}
	}
}
