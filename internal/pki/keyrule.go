package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"time"
)

// KeyRule is a root program's rule on the CA keys of a path: from From, a path
// with a CA certificate whose key is Algorithm on Curve is not trusted,
// whatever the leaf's own key is. It covers every CA certificate on the path
// (intermediates and the root), or only the root when RootOnly is set.
// Chrome's, Microsoft Edge's and Apple's rules on ECDSA P-256 CA keys (from
// 2027-03-15) and Windows' removal of ECDSA P-256 roots (from 2027-02-23) are
// such rules.
type KeyRule struct {
	ID        string    // the policy milestone it comes from, e.g. chrome.p256-ca-keys-distrusted
	Program   string    // who applies it, as a sentence names it: "Chrome", "Microsoft Edge", "Apple", "Windows"
	Algorithm string    // "ECDSA"
	Curve     string    // "P-256"
	RootOnly  bool      // only the path's anchor is judged
	From      time.Time // the first instant the rule is in force
	Source    string    // where it is published
}

// KeyRuleHit says that a path has a CA key a rule covers.
type KeyRuleHit struct {
	Rule     string    `json:"rule"`
	Program  string    `json:"program,omitempty"`
	Curve    string    `json:"curve"`
	RootOnly bool      `json:"rootOnly,omitempty"`
	From     time.Time `json:"from"`
	InForce  bool      `json:"inForce"` // the evaluation time is on or after From
	// Cert is the SHA-256 of the first CA certificate on the path with such a key, from the leaf up;
	// Name its subject's common name (or full subject); Root says it is the path's anchor.
	Cert   string `json:"cert"`
	Name   string `json:"name"`
	Root   bool   `json:"root,omitempty"`
	Source string `json:"source,omitempty"`
}

// SetKeyRules gives the store the root program's CA-key rules. Call it while building the store,
// before it is shared.
func (s *Store) SetKeyRules(rules []KeyRule) { s.keyRules = append([]KeyRule(nil), rules...) }

// KeyRules returns the store's CA-key rules.
func (s *Store) KeyRules() []KeyRule { return append([]KeyRule(nil), s.keyRules...) }

// keyRuleHit reports the first of the store's rules that covers path, judged at now.
func (s *Store) keyRuleHit(path []*x509.Certificate, now time.Time) (KeyRuleHit, bool) {
	if hits := KeyRuleHits(path, s.keyRules, now); len(hits) > 0 {
		return hits[0], true
	}
	return KeyRuleHit{}, false
}

// KeyRuleHits applies rules to a path (leaf first, anchor last) at now: for each rule that covers a
// CA certificate on it, one hit naming the first such certificate from the leaf up. The leaf's own
// key is never judged.
func KeyRuleHits(path []*x509.Certificate, rules []KeyRule, now time.Time) []KeyRuleHit {
	var out []KeyRuleHit
	for _, r := range rules {
		if r.Algorithm != "ECDSA" {
			continue
		}
		first := 1
		if r.RootOnly {
			first = len(path) - 1
		}
		for i := max(first, 1); i < len(path); i++ {
			if KeyCurve(path[i]) != r.Curve {
				continue
			}
			name := path[i].Subject.CommonName
			if name == "" {
				name = path[i].Subject.String()
			}
			out = append(out, KeyRuleHit{Rule: r.ID, Program: r.Program, Curve: r.Curve, RootOnly: r.RootOnly, From: r.From,
				InForce: !now.Before(r.From), Cert: Fingerprint(path[i]), Name: name, Root: i == len(path)-1, Source: r.Source})
			break
		}
	}
	return out
}

// Reason says, for a store result, why the rule stops the path.
func (h KeyRuleHit) Reason(store string) string {
	if h.RootOnly {
		return fmt.Sprintf("%s does not trust ECDSA %s roots from %s by its announced rule, and the root %q is one", store, h.Curve, h.From.UTC().Format("2006-01-02"), h.Name)
	}
	what := "intermediate"
	if h.Root {
		what = "root"
	}
	return fmt.Sprintf("%s does not trust chains with an ECDSA %s CA key from %s by its announced rule, and the %s %q has one",
		store, h.Curve, h.From.UTC().Format("2006-01-02"), what, h.Name)
}

// KeyCurve names an ECDSA certificate key's curve ("P-256", "P-384", "P-521", "P-224"), or "" for any
// other key.
func KeyCurve(c *x509.Certificate) string {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || k.Curve == nil {
		return ""
	}
	switch k.Curve {
	case elliptic.P224():
		return "P-224"
	case elliptic.P256():
		return "P-256"
	case elliptic.P384():
		return "P-384"
	case elliptic.P521():
		return "P-521"
	}
	return k.Curve.Params().Name
}
