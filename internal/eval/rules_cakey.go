package eval

import (
	"crypto/x509"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/pki"
	"github.com/offsetsecurity/cipherhorizon/internal/policy"
	"github.com/offsetsecurity/cipherhorizon/internal/refdata"
)

// CERT.CA-KEY-POLICY: the root programs' dated rules on the CA keys of a chain (refdata.KeyRules, from
// the policy catalog). Windows plans to remove ECDSA P-256 roots from 2027-02-23; Chrome, Microsoft Edge
// and Apple plan to stop trusting any ECDSA P-256 CA key on a chain from 2027-03-15. The rules are judged on the
// path a bundled store found for the chain (keyPath); Chrome's is also applied by path validation to
// the bundled Chrome store, so its trust verdict changes on the date. The finding warns before a date
// and states the distrust after it; the trust verdict beside it is never replaced. The announcements are
// plans (Chrome "intends", Edge and Windows "plan"; Apple's is a policy with a date), so a date to come is
// worded as planned, and a date passed as the announced rule, not as an observed fact.

const (
	caKeyPolicyTitle  = "Browsers and operating systems have set a date to stop trusting a CA key on the chain"
	caKeyPolicyRemedy = "Get a certificate from a CA chain in which no CA key, intermediate or root, is ECDSA P-256. " +
		"Chrome and Edge recommend a CA that is ideally CNSA 1.0 compliant: ECDSA P-384, or RSA 3072 or 4096. " +
		"Your server's own key is not covered, though Chrome and Edge also advise moving it off P-256, and Apple encourages CAs to stop issuing certificates with P-256 keys. " +
		"Many ACME clients let you choose the key type or a preferred chain; otherwise ask your CA or host."
)

// citeDocument cites a policy-catalog document.
func citeDocument(id string) Citation {
	d, ok := policy.Default().Document(id)
	if !ok {
		panic("eval: policy catalog has no document " + id)
	}
	return Citation{Title: d.Title + " (" + d.Publisher + ", " + d.Published + ")", URL: d.URL}
}

// caKeyCitations are the four announcements the rules come from.
var caKeyCitations = []Citation{
	citeDocument("chrome-p256-ca-keys"), citeDocument("microsoft-edge-p256-ca-keys"),
	citeDocument("microsoft-trp-p256-roots"), citeDocument("apple-root-program-2-1"),
}

// keyPath is the path the root programs' rules are judged on: the one the bundled Chrome store found
// (validated, or stopped only by a constraint or a CA-key rule), else another bundled store's, with that
// store (nil if the input does not carry it). Nil when no bundled store has such a path: a private or
// untrusted chain, which the root programs do not reach, an expired one (the expiry finding covers it) or
// one through a listed key (CERT.DISTRUSTED-KEY).
func (c *ctx) keyPath(ch *chain) ([]*x509.Certificate, *pki.Store) {
	var res *pki.StoreResult
	for i := range ch.view.Trust {
		r := &ch.view.Trust[i]
		if len(r.Path) == 0 || len(r.Listed) > 0 || !r.Trusted && r.Distrust == "" {
			continue
		}
		if res == nil || r.Store == "Chrome" {
			res = r
		}
	}
	if res == nil || ch.served == nil {
		return nil, nil
	}
	var st *pki.Store
	for _, s := range c.in.Stores {
		if s.Name == res.Store {
			st = s
		}
	}
	bySHA := map[string]*x509.Certificate{}
	for _, x := range ch.served.Certs {
		if x != nil {
			bySHA[pki.Fingerprint(x)] = x
		}
	}
	path := make([]*x509.Certificate, 0, len(res.Path))
	for _, sha := range res.Path {
		x := bySHA[sha]
		if x == nil && st != nil {
			x = st.Cert(sha)
		}
		if x == nil {
			return nil, nil
		}
		path = append(path, x)
	}
	return path, st
}

// keyRuleHits are the rules that cover the chain: those that cover path and every other path to
// the store a client could build from the served certificates. A client whose program's rule covers
// one path takes another if there is one: Windows' rule covers roots only, so a P-256 root the
// server also sends cross-signed by an RSA root still connects on Windows, while the P-256
// intermediate below it keeps Chrome's rule on every path.
func (c *ctx) keyRuleHits(ch *chain, path []*x509.Certificate, st *pki.Store) []pki.KeyRuleHit {
	hits := pki.KeyRuleHits(path, c.in.KeyRules, c.now)
	if st == nil || len(hits) == 0 {
		return hits
	}
	paths := pki.Paths(ch.served, st)
	var out []pki.KeyRuleHit
	for _, h := range hits {
		if !c.otherPath(h, paths, st) {
			out = append(out, h)
		}
	}
	return out
}

// otherPath says whether one of paths escapes the rule behind hit: no CA key on it is one the rule
// covers, no listed key is on it, and its CA certificates are valid when the rule applies (now, or
// the rule's date if that is later).
func (c *ctx) otherPath(hit pki.KeyRuleHit, paths [][]*x509.Certificate, st *pki.Store) bool {
	var rule pki.KeyRule
	for _, r := range c.in.KeyRules {
		if r.ID == hit.Rule {
			rule = r
		}
	}
	at := c.now
	if rule.From.After(at) {
		at = rule.From
	}
	for _, p := range paths {
		if len(pki.KeyRuleHits(p, []pki.KeyRule{rule}, at)) > 0 || len(c.in.Distrust.ListedOnPathIn(p, st.Name)) > 0 {
			continue
		}
		valid := true
		for _, x := range p[1:] {
			if at.Before(x.NotBefore) || at.After(x.NotAfter) {
				valid = false
			}
		}
		if valid {
			return true
		}
	}
	return false
}

// caKeyResult is the CA-key check's result when it found nothing. Not found when a served chain had a
// public path the rules were judged on. Not applicable when every served chain is complete without one
// (a private CA's, or self-signed): the root programs do not reach it. Otherwise not checked: with only
// the leaf sent, or an expired chain, "no CA key a rule covers" is not something the scan found, and a
// fix must not be verified on it.
func (c *ctx) caKeyResult() string {
	judged, private, other := false, 0, 0
	for _, ch := range c.chains {
		switch {
		case ch.served == nil || ch.cr.NoSNI:
		case ch.keyJudged:
			judged = true
		case ch.keyPrivate:
			private++
		default:
			other++
		}
	}
	switch {
	case judged:
		return "not-found"
	case private > 0 && other == 0:
		return "not-applicable"
	}
	return "not-checked"
}

// caKeyPolicyHit is the chain rule: every program rule that covers the chain's public path.
func caKeyPolicyHit(c *ctx, ch *chain) (string, Severity, bool) {
	if len(ch.keyHits) == 0 {
		return "", "", false
	}
	d := ch.label() + ": " + strings.Join(describeKeyHits(c.now, ch.keyHits, "this chain"), ". ")
	if other := c.uncoveredChain(); other != "" {
		d += fmt.Sprintf(". The server also serves a chain these rules do not cover (%s), but a client that offers ECDSA is usually given this one: removing this chain, or reissuing it from a chain with no P-256 CA key, fixes it", other)
	}
	if anyInForce(ch.keyHits) {
		return d, High, true
	}
	return d, "", true
}

func anyInForce(hits []pki.KeyRuleHit) bool {
	for _, h := range hits {
		if h.InForce {
			return true
		}
	}
	return false
}

// describeKeyHits says, one sentence per date and certificate, who plans to stop trusting what and
// when, earliest first; a date passed is stated as the announced rule. what names the thing trusted ("this chain", "any chain through it").
func describeKeyHits(now time.Time, hits []pki.KeyRuleHit, what string) []string {
	type group struct {
		h        pki.KeyRuleHit
		programs []string
	}
	var groups []*group
	for _, h := range hits {
		var g *group
		for _, x := range groups {
			if x.h.From.Equal(h.From) && x.h.RootOnly == h.RootOnly && x.h.Cert == h.Cert {
				g = x
			}
		}
		if g == nil {
			g = &group{h: h}
			groups = append(groups, g)
		}
		g.programs = append(g.programs, h.Program)
	}
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].h.From.Before(groups[j].h.From) })
	var out []string
	for _, g := range groups {
		h, who := g.h, storeList(g.programs)
		plural := len(g.programs) > 1
		verb := map[bool]string{false: "plans", true: "plan"}[plural]
		has := map[bool]string{false: "has", true: "have"}[plural]
		object, why := what, ""
		if h.RootOnly {
			object = fmt.Sprintf("ECDSA %s roots", h.Curve)
			if what == "this chain" {
				why = fmt.Sprintf(", and this chain ends at the root %q", h.Name)
			}
		} else {
			pos := "intermediate"
			if h.Root {
				pos = "root"
			}
			if what == "this chain" {
				why = fmt.Sprintf(": the %s %q has an ECDSA %s key", pos, h.Name, h.Curve)
			}
		}
		if h.InForce {
			rule := map[bool]string{false: "by its announced rule", true: "by their announced rules"}[plural]
			out = append(out, fmt.Sprintf("%s %s not trusted %s since %s, %s%s", who, has, object, fmtDate(h.From), rule, why))
		} else {
			out = append(out, fmt.Sprintf("%s %s to stop trusting %s on %s (%s)%s", who, verb, object, fmtDate(h.From), daysUntil(now, h.From), why))
		}
	}
	return out
}

// uncoveredChain labels a served chain (sent to clients that name the server) that a bundled store
// trusts and no program rule covers, or returns "".
func (c *ctx) uncoveredChain() string {
	for _, ch := range c.chains {
		if ch.served == nil || ch.cr.NoSNI || len(ch.trustedBy) == 0 || len(ch.keyHits) > 0 {
			continue
		}
		return ch.label()
	}
	return ""
}

// daysUntil says how far off a date is, in whole days rounded up.
func daysUntil(now, t time.Time) string {
	d := int(math.Ceil(t.Sub(now).Hours() / 24))
	switch {
	case d <= 1:
		return "tomorrow"
	case d < 60:
		return fmt.Sprintf("in %d days", d)
	}
	return fmt.Sprintf("in %d days, about %d months", d, int(math.Round(float64(d)/30.44)))
}

// caKeyRuleForCertificate is the same rule for one certificate found on a host or in a file (an
// imported CBOM does not say whether a certificate is a CA): a CA certificate whose own key the programs' rules cover. Windows' rule covers roots only.
// A root the bundled Chrome store carries is judged as the programs judge it; any other CA certificate
// may be private, which the announcements do not cover, so it is a lower-severity reminder.
func caKeyRuleForCertificate(f CertificateFacts, label string, now time.Time) (string, Severity, bool) {
	if !f.IsCA || f.KeyAlgorithm != "ECDSA" {
		return "", "", false
	}
	curve := f.Curve
	if curve == "" && f.KeyBits == 256 {
		curve = "P-256" // certinfo names the curve; older records carry only the size
	}
	var hits []pki.KeyRuleHit
	for _, r := range refdata.KeyRules() {
		if r.Curve != curve || r.RootOnly && !f.SelfSigned {
			continue
		}
		hits = append(hits, pki.KeyRuleHit{Rule: r.ID, Program: r.Program, Curve: r.Curve, RootOnly: r.RootOnly, From: r.From,
			InForce: !now.Before(r.From), Name: label, Root: f.SelfSigned, Source: r.Source})
	}
	if len(hits) == 0 {
		return "", "", false
	}
	inChrome := false
	for _, s := range refdata.Stores() {
		if s.Name == "Chrome" {
			_, inChrome = s.Root(strings.ToLower(f.SHA256))
		}
	}
	when := strings.Join(describeKeyHits(now, hits, "any chain through it"), ". ")
	if inChrome {
		sev := Medium
		if anyInForce(hits) {
			sev = High
		}
		return fmt.Sprintf("%s is a root in the Chrome Root Store with an ECDSA %s key. %s, whatever key the server's own certificate has", label, curve, when), sev, true
	}
	sev := Low
	if anyInForce(hits) {
		sev = Medium
	}
	return fmt.Sprintf("%s is a CA certificate with an ECDSA %s key. If it is publicly trusted, or chains to a publicly trusted root: %s. "+
		"The announcements do not cover private CAs; if this one is private, plan its replacement with the rest of your post-quantum work", label, curve, when), sev, true
}
