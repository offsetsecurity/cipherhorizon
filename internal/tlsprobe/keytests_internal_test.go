package tlsprobe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/pki"
)

// keyTestCert is a self-signed Ed25519 certificate for 127.0.0.1. Ed25519 has no weak-key test, so
// testing it costs nothing and a tested key still carries (empty) KeyTests.
func keyTestCert(t *testing.T) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "key-tests.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func keyTestProber() *prober {
	return newProber(Options{}, Target{Host: "127.0.0.1", Port: 443}, "127.0.0.1:443")
}

func untestedNote(p *prober) string {
	for _, n := range p.notes {
		if strings.Contains(n, "weak-key tests not run") {
			return n
		}
	}
	return ""
}

// A chain of ordinary length has every key tested, and nothing is noted.
func TestDescribeChainTestsEveryKeyOfAnOrdinaryChain(t *testing.T) {
	c := keyTestCert(t)
	p := keyTestProber()
	res := p.describeChain(context.Background(), "tls-default", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c, c, c}})
	for i, ci := range res.Chain {
		if ci.KeyTests == nil {
			t.Errorf("certificate %d: key not tested", i)
		}
	}
	if n := untestedNote(p); n != "" {
		t.Errorf("unexpected note: %s", n)
	}
}

// A server cannot make the scan test any number of keys: past the first pki.MaxServedCerts the
// certificates are described but their keys are not tested, and the note says how many.
func TestDescribeChainTestsOnlyTheFirstServedCerts(t *testing.T) {
	c := keyTestCert(t)
	chain := make([]*x509.Certificate, pki.MaxServedCerts+3)
	for i := range chain {
		chain[i] = c
	}
	p := keyTestProber()
	res := p.describeChain(context.Background(), "raw-tlsv1.2", &tls.ConnectionState{PeerCertificates: chain})
	if len(res.Chain) != len(chain) {
		t.Fatalf("described %d of %d certificates", len(res.Chain), len(chain))
	}
	for i, ci := range res.Chain {
		if tested := ci.KeyTests != nil; tested != (i < pki.MaxServedCerts) {
			t.Errorf("certificate %d: tested %v", i, tested)
		}
	}
	if n := untestedNote(p); !strings.Contains(n, "3 of the 19") {
		t.Errorf("note: %q", n)
	}
}

// A server cannot make one key cost without bound: an RSA modulus above maxTestedRSABits is not
// tested; one at the limit is.
func TestDescribeChainSkipsAnOversizedRSAKey(t *testing.T) {
	withKey := func(bits int) *x509.Certificate {
		c := *keyTestCert(t)
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		c.PublicKey, c.PublicKeyAlgorithm = &rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 65537}, x509.RSA
		return &c
	}
	at, over := withKey(maxTestedRSABits), withKey(maxTestedRSABits+1)
	p := keyTestProber()
	res := p.describeChain(context.Background(), "raw-tlsv1.2", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{over, at}})
	if res.Chain[0].KeyTests != nil {
		t.Errorf("a %d-bit RSA key was tested", maxTestedRSABits+1)
	}
	if res.Chain[1].KeyTests == nil {
		t.Errorf("a %d-bit RSA key was not tested", maxTestedRSABits)
	}
	if n := untestedNote(p); !strings.Contains(n, "1 of the 2") {
		t.Errorf("note: %q", n)
	}
}

// Once the scan's time is up no key is tested, so the certificate stage ends promptly.
func TestDescribeChainStopsTestingWhenTheScanIsCancelled(t *testing.T) {
	c := keyTestCert(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := keyTestProber()
	res := p.describeChain(ctx, "tls-default", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c, c}})
	for i, ci := range res.Chain {
		if ci.KeyTests != nil {
			t.Errorf("certificate %d: tested after the scan was cancelled", i)
		}
	}
	if n := untestedNote(p); !strings.Contains(n, "2 of the 2") {
		t.Errorf("note: %q", n)
	}
}
