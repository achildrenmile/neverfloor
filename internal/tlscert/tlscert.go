// Package tlscert makes the self-signed certificates of the decoys, like a
// fresh cluster does, and keeps them for the next start.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Pair is the certificate of a server and the authority that signed it.
type Pair struct {
	Server tls.Certificate
	CA     []byte // PEM
}

const (
	caLife   = 10 * 365 * 24 * time.Hour
	caAge    = 1700 * 24 * time.Hour // older than the oldest cluster
	leafLife = 365 * 24 * time.Hour
)

// Load reads the authority called name from dir, or makes it, and signs a
// certificate for the given hosts. A new one is signed at every start.
func Load(dir, name string, hosts []string) (Pair, error) {
	path := filepath.Join(dir, name+"-ca.pem")
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if raw, err = newCA(name); err == nil {
			err = os.WriteFile(path, raw, 0o600)
		}
	}
	if err != nil {
		return Pair{}, err
	}
	ca, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return Pair{}, err
	}
	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		return Pair{}, err
	}
	// Another name than the CA, or OpenSSL takes the certificate for self-signed.
	server := name + "-server"
	if name == "kubernetes" {
		server = "kube-apiserver"
	}
	t := &x509.Certificate{
		Subject:  pkix.Name{CommonName: server},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else if h != "" {
			t.DNSNames = append(t.DNSNames, h)
		}
	}
	parent, by := caCert, ca.PrivateKey
	if name == "argocd" { // the real one signs for itself and knows only its own names
		t.Subject = pkix.Name{Organization: []string{"Argo CD"}}
		t.DNSNames, t.IPAddresses = []string{"localhost", "argocd-server", "argocd-server.argocd", "argocd-server.argocd.svc", "argocd-server.argocd.svc.cluster.local"}, nil
		parent, by = nil, nil
	}
	der, key, err := sign(t, parent, by, time.Now().Add(-time.Hour), leafLife)
	if err != nil {
		return Pair{}, err
	}
	return Pair{
		Server: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		CA:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
	}, nil
}

// Public reads a certificate and its key from one PEM file. Without a file the
// error is fs.ErrNotExist; an expired certificate is an error too.
func Public(path string, now time.Time) (tls.Certificate, error) {
	if path == "" {
		return tls.Certificate{}, fs.ErrNotExist
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	c, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if now.After(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("expired on " + leaf.NotAfter.Format(time.DateOnly))
	}
	return c, nil
}

func newCA(name string) ([]byte, error) {
	der, key, err := sign(&x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}, nil, nil, time.Now().Add(-caAge-time.Duration(mrand.IntN(86400))*time.Second), caLife)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}

func sign(t, parent *x509.Certificate, by any, from time.Time, life time.Duration) ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if t.SerialNumber, err = rand.Int(rand.Reader, big.NewInt(1<<62)); err != nil {
		return nil, nil, err
	}
	t.NotBefore = from
	t.NotAfter = t.NotBefore.Add(life)
	if parent == nil {
		parent, by = t, key
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), by)
	return der, key, err
}
