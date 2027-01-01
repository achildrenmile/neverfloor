package main

import (
	"strings"
	"testing"
)

// Visitors from outside need a name for this machine and a log whose key was kept.
func TestPublicNeedsHostAndInit(t *testing.T) {
	dir := t.TempDir()
	if err := run([]string{"-data", dir, "-argocd", "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "-host") {
		t.Error(err)
	}
	if err := run([]string{"-data", dir, "-argocd", ":0", "-host", "203.0.113.5"}); err == nil || !strings.Contains(err.Error(), "init") {
		t.Error(err)
	}
}
