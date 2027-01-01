package tlscert

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "public.pem")
	for _, p := range []string{"", path} {
		if _, err := Public(p, time.Now()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("no file %q: %v", p, err)
		}
	}
	pair, err := Load(dir, "ai-gateway", []string{"example.test"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Server.Certificate[0]})
	write := func(b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(cert)
	if _, err := Public(path, time.Now()); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without its key: %v", err)
	}
	write(append(cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...))
	if _, err := Public(path, time.Now()); err != nil {
		t.Errorf("good one: %v", err)
	}
	if _, err := Public(path, time.Now().Add(2*leafLife)); err == nil {
		t.Error("an expired one is used")
	}
}
