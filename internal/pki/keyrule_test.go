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

// Chrome's rule on ECDSA P-256 CA keys, as a store rule: in force from a date, on any CA key of the
// path (intermediate or root), never on the leaf's own key.
var p256Rule = pki.KeyRule{ID: "test.p256", Algorithm: "ECDSA", Curve: "P-256", From: epoch.AddDate(0, 3, 0), Source: "https://example.test/rule"}

func ruled(t *testing.T, constrained bool, roots ...*pkitest.CA) *pki.Store {
	t.Helper()
	var rs []pki.Root
	for _, r := range roots {
		rs = append(rs, rootOf(r))
	}
	s := store(t, "Chrome", constrained, rs...)
	s.SetKeyRules([]pki.KeyRule{p256Rule})
	return s
}

var p384 = pkitest.CAOpts{Curve: elliptic.P384()}

// A long-lived leaf, so the evaluation time can move past the rule's date.
var longLeaf = pkitest.LeafOpts{NotBefore: epoch.AddDate(0, -1, 0), NotAfter: epoch.AddDate(1, 0, 0)}

func TestKeyRuleOnAP256Intermediate(t *testing.T) {
	root := pkitest.NewRoot(t, "Root P-384", p384)
	inter := root.Intermediate(t, "Issuing P-256", pkitest.CAOpts{})
	s := analyze(t, inter.Leaf(t, longLeaf), inter.Cert)
	st := ruled(t, true, root)

	before := pki.Validate(s, st, epoch, nil, nil)
	if !before.Trusted || before.KeyRule == nil || before.KeyRule.InForce || before.KeyRule.Name != "Issuing P-256" || before.KeyRule.Root {
		t.Fatalf("before the date: %+v %+v", before, before.KeyRule)
	}
	after := pki.Validate(s, st, p256Rule.From, nil, nil)
	if after.Trusted || after.KeyRule == nil || !after.KeyRule.InForce || !strings.Contains(after.Distrust, "ECDSA P-256 CA key from") ||
		!strings.Contains(after.Distrust, `intermediate "Issuing P-256"`) || len(after.Path) != 3 {
		t.Fatalf("on the date: %+v %+v", after, after.KeyRule)
	}
	// A store whose constraints are not applied (an operator's own CA bundle) is never ruled.
	if r := pki.Validate(s, ruled(t, false, root), p256Rule.From, nil, nil); !r.Trusted || r.KeyRule != nil {
		t.Fatalf("unconstrained store: %+v", r)
	}
}

func TestKeyRuleOnAP256Root(t *testing.T) {
	root := pkitest.NewRoot(t, "Root P-256", pkitest.CAOpts{})
	inter := root.Intermediate(t, "Issuing P-384", p384)
	r := pki.Validate(analyze(t, inter.Leaf(t, longLeaf), inter.Cert), ruled(t, true, root), p256Rule.From.Add(time.Hour), nil, nil)
	if r.Trusted || r.KeyRule == nil || !r.KeyRule.Root || r.KeyRule.Name != "Root P-256" || !strings.Contains(r.Distrust, `root "Root P-256"`) {
		t.Fatalf("%+v %+v", r, r.KeyRule)
	}
}

// The leaf's own key is not covered: a P-256 leaf under a P-384 chain is fine.
func TestKeyRuleIgnoresTheLeafKey(t *testing.T) {
	root := pkitest.NewRoot(t, "Root P-384", p384)
	inter := root.Intermediate(t, "Issuing P-384", p384)
	r := pki.Validate(analyze(t, inter.Leaf(t, longLeaf), inter.Cert), ruled(t, true, root), p256Rule.From, nil, nil)
	if !r.Trusted || r.KeyRule != nil {
		t.Fatalf("%+v", r)
	}
}

// When another path avoids the covered key, it is the one taken, as a client building paths would:
// the issuing CA is cross-signed by a P-256 root and by a P-384 root, and the server sends both.
func TestKeyRulePrefersAPathItDoesNotCover(t *testing.T) {
	old := pkitest.NewRoot(t, "Old Root P-256", pkitest.CAOpts{})
	nw := pkitest.NewRoot(t, "New Root P-384", p384)
	inter := old.Intermediate(t, "Issuing P-384", p384)
	cross := nw.CrossSign(t, inter, p384)
	s := analyze(t, inter.Leaf(t, longLeaf), inter.Cert, cross)
	r := pki.Validate(s, ruled(t, true, old, nw), p256Rule.From, nil, nil)
	if !r.Trusted || r.KeyRule != nil || r.Path[len(r.Path)-1] != pki.Fingerprint(nw.Cert) {
		t.Fatalf("%+v", r)
	}
}

func TestKeyCurve(t *testing.T) {
	for _, c := range []struct {
		curve elliptic.Curve
		want  string
	}{{elliptic.P256(), "P-256"}, {elliptic.P384(), "P-384"}, {elliptic.P521(), "P-521"}} {
		if got := pki.KeyCurve(pkitest.NewRoot(t, "r", pkitest.CAOpts{Curve: c.curve}).Cert); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	rsaLeaf := pkitest.NewRoot(t, "r", pkitest.CAOpts{}).Leaf(t, pkitest.LeafOpts{RSAExponent: 65537})
	if got := pki.KeyCurve(rsaLeaf); got != "" {
		t.Errorf("RSA key: %q", got)
	}
}

// A root-only rule (Windows') judges the anchor alone; a chain-wide rule names the first CA key from
// the leaf up.
func TestKeyRuleHitsRootOnly(t *testing.T) {
	rootOnly := pki.KeyRule{ID: "test.roots", Program: "Windows", Algorithm: "ECDSA", Curve: "P-256", RootOnly: true, From: epoch}
	chainWide := p256Rule
	chainWide.Program = "Chrome"

	p384Root := pkitest.NewRoot(t, "Root P-384", p384)
	inter := p384Root.Intermediate(t, "Issuing P-256", pkitest.CAOpts{})
	path := []*x509.Certificate{inter.Leaf(t, longLeaf), inter.Cert, p384Root.Cert}
	hits := pki.KeyRuleHits(path, []pki.KeyRule{rootOnly, chainWide}, epoch)
	if len(hits) != 1 || hits[0].Program != "Chrome" || hits[0].Name != "Issuing P-256" || hits[0].Root {
		t.Fatalf("P-256 intermediate under a P-384 root: %+v", hits)
	}

	p256Root := pkitest.NewRoot(t, "Root P-256", pkitest.CAOpts{})
	inter2 := p256Root.Intermediate(t, "Issuing P-384", p384)
	path = []*x509.Certificate{inter2.Leaf(t, longLeaf), inter2.Cert, p256Root.Cert}
	hits = pki.KeyRuleHits(path, []pki.KeyRule{rootOnly, chainWide}, epoch)
	if len(hits) != 2 || !hits[0].RootOnly || !hits[0].Root || !hits[0].InForce || hits[1].Name != "Root P-256" || hits[1].InForce {
		t.Fatalf("P-256 root: %+v", hits)
	}
	if r := hits[0].Reason("Windows"); !strings.Contains(r, `Windows does not trust ECDSA P-256 roots from`) || !strings.Contains(r, `"Root P-256"`) {
		t.Errorf("reason %q", r)
	}
	// A leaf alone (no CA on the path) is never judged.
	if hits := pki.KeyRuleHits(path[:1], []pki.KeyRule{rootOnly, chainWide}, epoch); len(hits) != 0 {
		t.Errorf("leaf only: %+v", hits)
	}
}
