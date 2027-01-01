package tlscert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestChain(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"kubernetes", "ai-gateway"} {
		p, err := Load(dir, name, []string{"127.0.0.1", "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		again, err := Load(dir, name, []string{"127.0.0.1"})
		if err != nil || !bytes.Equal(p.CA, again.CA) {
			t.Errorf("%s: another CA after a restart, %v", name, err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(p.CA)
		var server tls.Certificate = p.Server
		leaf, err := x509.ParseCertificate(server.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "localhost"}); err != nil {
			t.Error(err)
		}
		if bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
			t.Errorf("%s: looks self-signed", name)
		}
	}
}
