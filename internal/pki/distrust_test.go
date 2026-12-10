package pki_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/pki"
	"github.com/offsetsecurity/cipherhorizon/internal/pki/pkitest"
)

// emudhraG3C is the SPKI SHA-256 of "EM OV TLS CA - G3C", whose P-384 private key is 4.
const emudhraG3C = "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8"

var compromised = pki.Listed{Name: "Weak CA", Kind: pki.KindKeyCompromise, Incident: "test-incident",
	Title: "test CA keys recoverable", Since: "2026-10-17", Sources: []string{"https://example.test/"}}

// weakChain is root -> intermediate with private key 4 on P-384 -> leaf: the
// shape of the eMudhra compromise, with our own root.
func weakChain(t *testing.T) (root, inter *pkitest.CA) {
	t.Helper()
	root = pkitest.NewRoot(t, "Root", pkitest.CAOpts{})
	inter = root.IntermediateWithKey(t, "Weak CA", pkitest.CAOpts{}, pkitest.SmallScalarKey(t, elliptic.P384(), 4))
	return root, inter
}

// TestSmallScalarKeyIsTheRealKey pins the fixture to the incident: a P-384 key
// with private scalar 4 has exactly the public key of the real eMudhra CA.
func TestSmallScalarKeyIsTheRealKey(t *testing.T) {
	_, inter := weakChain(t)
	if got := pki.SPKIFingerprint(inter.Cert); got != emudhraG3C {
		t.Fatalf("d=4 on P-384 gives SPKI %s, want %s", got, emudhraG3C)
	}
}

// TestDistrustedKeyIsReportedNotDropped is the P0 build guard: on any Go
// version (Go 1.27.3+ silently drops the path, older ones accept it) the
// result says the store does not trust the chain, says why, and keeps the
// whole signature-valid path with the listed certificate's position.
func TestDistrustedKeyIsReportedNotDropped(t *testing.T) {
	root, inter := weakChain(t)
	leaf := inter.Leaf(t, pkitest.LeafOpts{})
	dl := pki.NewDistrust()
	dl.Add(emudhraG3C, nil, compromised)

	for _, constrained := range []bool{true, false} {
		st := store(t, "S", constrained, rootOf(root))
		r := pki.Validate(analyze(t, leaf, inter.Cert), st, epoch, nil, dl)
		if r.Trusted {
			t.Errorf("constrained=%v: a path through a listed key was trusted: %+v", constrained, r)
		}
		if !strings.Contains(r.Distrust, `"Weak CA" whose private key is public (test CA keys recoverable, 2026-10-17)`) {
			t.Errorf("constrained=%v: reason %q", constrained, r.Distrust)
		}
		if len(r.Path) != 3 || r.Path[1] != pki.Fingerprint(inter.Cert) || r.Path[2] != pki.Fingerprint(root.Cert) {
			t.Errorf("constrained=%v: path lost: %v", constrained, r.Path)
		}
		if len(r.Listed) != 1 || r.Listed[0].Position != 1 || r.Listed[0].Incident != "test-incident" {
			t.Errorf("constrained=%v: listed %+v", constrained, r.Listed)
		}
		if r.Error != "" {
			t.Errorf("constrained=%v: the raw verifier error leaked: %q", constrained, r.Error)
		}
	}

	// The same chain with no list: whatever crypto/x509 decides, nothing is invented.
	r := pki.Validate(analyze(t, leaf, inter.Cert), store(t, "S", true, rootOf(root)), epoch, nil, nil)
	if r.Distrust != "" || len(r.Listed) != 0 {
		t.Errorf("no list, yet listed: %+v", r)
	}
}

// TestDistrustByCertificateFingerprint covers entries known only by certificate hash.
func TestDistrustByCertificateFingerprint(t *testing.T) {
	root := pkitest.NewRoot(t, "Root", pkitest.CAOpts{})
	inter := root.Intermediate(t, "Blocked CA", pkitest.CAOpts{})
	leaf := inter.Leaf(t, pkitest.LeafOpts{})
	dl := pki.NewDistrust()
	l := compromised
	l.Kind, l.Name = pki.KindCADistrust, "Blocked CA"
	dl.Add("", []string{pki.Fingerprint(inter.Cert)}, l)
	r := pki.Validate(analyze(t, leaf, inter.Cert), store(t, "S", true, rootOf(root)), epoch, nil, dl)
	if r.Trusted || !strings.Contains(r.Distrust, "which root programs have blocked") || len(r.Path) != 3 {
		t.Errorf("certificate-hash entry: %+v", r)
	}
	if _, ok := dl.LookupHashes(pki.Fingerprint(inter.Cert), ""); !ok {
		t.Error("LookupHashes by certificate")
	}
	var nilList *pki.Distrust
	if _, ok := nilList.Lookup(inter.Cert); ok || nilList.Len() != 0 {
		t.Error("a nil list matched")
	}
}

// TestPathsFollowsCrossSigns: the same key under two issuers gives one path per
// root, and the list (matched by key) catches both.
func TestPathsFollowsCrossSigns(t *testing.T) {
	rootA := pkitest.NewRoot(t, "Root A", pkitest.CAOpts{})
	rootB := pkitest.NewRoot(t, "Root B", pkitest.CAOpts{})
	inter := rootA.IntermediateWithKey(t, "Weak CA", pkitest.CAOpts{}, pkitest.SmallScalarKey(t, elliptic.P384(), 4))
	cross := rootB.CrossSign(t, inter, pkitest.CAOpts{})
	leaf := inter.Leaf(t, pkitest.LeafOpts{})
	s := analyze(t, leaf, inter.Cert, cross)

	paths := pki.Paths(s, store(t, "Both", true, rootOf(rootA), rootOf(rootB)))
	if len(paths) != 2 {
		t.Fatalf("%d paths, want 2", len(paths))
	}
	dl := pki.NewDistrust()
	dl.Add(emudhraG3C, nil, compromised)
	for _, p := range paths {
		if on := dl.ListedOnPath(p); len(on) != 1 || on[0].Position != 1 {
			t.Errorf("path %v: listed %+v", p, on)
		}
	}
	// Only root B: the path goes through the cross-sign.
	r := pki.Validate(s, store(t, "B", true, rootOf(rootB)), epoch, nil, dl)
	if r.Trusted || len(r.Path) != 3 || r.Path[1] != pki.Fingerprint(cross) {
		t.Errorf("via the cross-sign: %+v", r)
	}
	// A root nothing chains to gives no path.
	if p := pki.Paths(s, store(t, "Else", true, rootOf(pkitest.NewRoot(t, "Else", pkitest.CAOpts{})))); len(p) != 0 {
		t.Errorf("paths to an unrelated root: %d", len(p))
	}
}

// TestPathsBoundedOnCrossSignedClique: a server sends a leaf and fifteen CA certificates with one
// name and one key, each a different serial, so every one issues every other. Path building must
// stay bounded (each signature checked once, a cap on the certificates visited) instead of walking
// every ordering of them, and a real path through them is still found.
func TestPathsBoundedOnCrossSignedClique(t *testing.T) {
	x := pkitest.NewRoot(t, "X", pkitest.CAOpts{})
	leaf := x.Leaf(t, pkitest.LeafOpts{})
	clique := func(n int) []*x509.Certificate {
		out := []*x509.Certificate{leaf}
		for range n {
			out = append(out, x.CrossSign(t, x, pkitest.CAOpts{}))
		}
		return out
	}
	within := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: path building over the clique did not finish", what)
		}
	}
	dl := pki.NewDistrust()
	dl.Add(emudhraG3C, nil, compromised) // any entry, so Validate falls back to Paths

	// No root above the clique: nothing to find, and Validate returns.
	s := analyze(t, clique(pki.MaxServedCerts-1)...)
	st := store(t, "S", true, rootOf(pkitest.NewRoot(t, "Root", pkitest.CAOpts{})))
	var r pki.StoreResult
	within("no root", func() { r = pki.Validate(s, st, epoch, nil, dl) })
	if r.Trusted || len(r.Path) != 0 || len(r.Listed) != 0 || r.Distrust != "" {
		t.Errorf("no root: %+v", r)
	}

	// A root cross-signed the clique's key: the path through that cross-sign is found.
	root := pkitest.NewRoot(t, "Root", pkitest.CAOpts{})
	viaRoot := root.CrossSign(t, x, pkitest.CAOpts{})
	s = analyze(t, append(clique(pki.MaxServedCerts-2), viaRoot)...)
	st = store(t, "S", true, rootOf(root))
	var paths [][]*x509.Certificate
	within("via a root", func() { paths = pki.Paths(s, st) })
	if len(paths) == 0 {
		t.Fatal("via a root: no path found")
	}
	for _, p := range paths {
		if n := len(p); n < 3 || n > 8 || !p[n-1].Equal(root.Cert) || !p[n-2].Equal(viaRoot) {
			t.Errorf("via a root: path of %d certificates does not end cross-sign, root", n)
		}
	}
}

// TestDistrustByIssuerAndSerial covers root-program revocations (OneCRL) that name a CA
// certificate only by its issuer and serial number: the path is kept and the entry reported,
// and a sibling with another serial under the same issuer is not caught.
func TestDistrustByIssuerAndSerial(t *testing.T) {
	root := pkitest.NewRoot(t, "Root", pkitest.CAOpts{})
	inter := root.Intermediate(t, "Revoked CA", pkitest.CAOpts{})
	sibling := root.Intermediate(t, "Sibling CA", pkitest.CAOpts{})
	leaf := inter.Leaf(t, pkitest.LeafOpts{})
	dl := pki.NewDistrust()
	l := compromised
	l.Kind, l.Name = pki.KindCADistrust, "Revoked CA"
	issuer, serial, _ := strings.Cut(pki.IssuerSerialKey(inter.Cert), ":")
	dl.AddIssuerSerial(issuer, serial, l)

	r := pki.Validate(analyze(t, leaf, inter.Cert), store(t, "S", true, rootOf(root)), epoch, nil, dl)
	if r.Trusted || !strings.Contains(r.Distrust, `"Revoked CA" which root programs have blocked`) || len(r.Path) != 3 {
		t.Errorf("issuer+serial entry: %+v", r)
	}
	if _, ok := dl.Lookup(sibling.Cert); ok {
		t.Error("a sibling under the same issuer with another serial matched")
	}
	if _, ok := dl.LookupHashes(pki.Fingerprint(inter.Cert), pki.SPKIFingerprint(inter.Cert)); ok {
		t.Error("LookupHashes matched an issuer+serial entry: facts-only certificates cannot be matched that way")
	}
	if dl.Len() != 1 || dl.Has(pki.SPKIFingerprint(inter.Cert)) {
		t.Errorf("Len %d / Has", dl.Len())
	}
}
