package eval_test

import (
	"crypto/elliptic"
	"strings"
	"testing"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/eval"
	"github.com/offsetsecurity/cipherhorizon/internal/pki"
	"github.com/offsetsecurity/cipherhorizon/internal/pki/pkitest"
	"github.com/offsetsecurity/cipherhorizon/internal/refdata"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe"
)

var (
	windowsDate = time.Date(2027, 2, 23, 0, 0, 0, 0, time.UTC)
	marchDate   = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
)

// The bundled rules, as the policy catalog gives them: Windows removes P-256 roots from 2027-02-23;
// Chrome, Microsoft Edge and Apple plan to stop trusting any P-256 CA key on a chain from 2027-03-15.
func TestTheBundledKeyRules(t *testing.T) {
	want := map[string]struct {
		from     time.Time
		rootOnly bool
	}{
		"Windows": {windowsDate, true}, "Chrome": {marchDate, false}, "Microsoft Edge": {marchDate, false}, "Apple": {marchDate, false},
	}
	rs := refdata.KeyRules()
	if len(rs) != len(want) {
		t.Fatalf("rules %+v", rs)
	}
	for _, r := range rs {
		w, ok := want[r.Program]
		if !ok || !r.From.Equal(w.from) || r.RootOnly != w.rootOnly || r.Curve != "P-256" || !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("rule %+v", r)
		}
	}
	if c := refdata.ChromeKeyRules(); len(c) != 1 || c[0].Program != "Chrome" {
		t.Errorf("Chrome store rules %+v", c)
	}
}

func chromeRule(t *testing.T) pki.KeyRule {
	t.Helper()
	return refdata.ChromeKeyRules()[0]
}

var longCert = pkitest.LeafOpts{NotBefore: pkitest.Epoch.AddDate(0, -1, 0), NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)}

// caKeyFixture is a site whose issuing CA has a key on interCurve under a root on rootCurve (Google
// Trust Services' WE1 under GTS Root R4 is P-256 under P-384), with a Mozilla store (no rule) and a
// Chrome store (Chrome's rule).
func caKeyFixture(t *testing.T, rootCurve, interCurve elliptic.Curve) (*tlsprobe.Report, []*pki.Store) {
	t.Helper()
	root := pkitest.NewRoot(t, "Test Root", pkitest.CAOpts{Curve: rootCurve})
	inter := root.Intermediate(t, "WE-test", pkitest.CAOpts{Curve: interCurve})
	moz, _ := pki.NewStore("Mozilla", "2026-06-01", true, []pki.Root{{DER: root.Cert.Raw}})
	chr, _ := pki.NewStore("Chrome", "2026-06-01", true, []pki.Root{{DER: root.Cert.Raw}})
	chr.SetKeyRules([]pki.KeyRule{chromeRule(t)})
	return v2(chainResult("tls-default", inter.Leaf(t, longCert), inter.Cert)), []*pki.Store{moz, chr}
}

// caKeyEvals are the rule's firing cases for the every-rule-fires check: before and after the date.
func caKeyEvals(t *testing.T) []eval.Evaluation {
	rep, st := caKeyFixture(t, elliptic.P384(), elliptic.P256())
	return []eval.Evaluation{evalAt(rep, marchDate.AddDate(0, 0, -95), st), evalAt(rep, marchDate.Add(time.Hour), st)}
}

func findingOf(ev eval.Evaluation, id string) *eval.Finding {
	for i := range ev.Findings {
		if ev.Findings[i].ID == id {
			return &ev.Findings[i]
		}
	}
	return nil
}

// The clients that apply a program's rule, and those that do not.
var (
	ruledClients   = []string{"chrome-131", "edge-131", "safari-26"}
	windowsClients = []string{"schannel-win11", "schannel-win10"}
)

func TestCAKeyPolicyBeforeTheDate(t *testing.T) {
	ev := caKeyEvals(t)[0]
	f := findingOf(ev, "CERT.CA-KEY-POLICY")
	if f == nil || f.Severity != eval.Medium || f.Availability ||
		!strings.Contains(f.Detail, `Chrome, Microsoft Edge and Apple plan to stop trusting this chain on 2027-03-15 (in 95 days, about 3 months): the intermediate "WE-test" has an ECDSA P-256 key`) ||
		strings.Contains(f.Detail, "Windows") {
		t.Fatalf("finding %+v", f)
	}
	// The fix is what Chrome and Edge recommend (CNSA 1.0), not any RSA chain, and every program's advice on the server key is credited.
	if !strings.Contains(f.Remediation, "ECDSA P-384, or RSA 3072 or 4096") || !strings.Contains(f.Remediation, "Chrome and Edge also advise moving it off P-256") ||
		strings.Contains(f.Remediation, "P-384 or RSA chain") {
		t.Fatalf("finding %+v", f)
	}
	if len(f.Citations) != 4 {
		t.Errorf("citations %+v", f.Citations)
	}
	// Still trusted by both stores today: no trust finding yet.
	if findingOf(ev, "CERT.PARTIAL-TRUST") != nil || findingOf(ev, "CERT.UNTRUSTED") != nil {
		t.Errorf("a trust finding fired before the date: %v", ev.Findings)
	}
	for _, id := range ruledClients {
		if sim := simOf(t, ev, id); !sim.Connects || !strings.Contains(sim.Note, "is set to stop connecting on 2027-03-15") || sim.TrustEnds != "2027-03-15" || !sim.TrustEndsAll {
			t.Errorf("%s: %+v", id, sim)
		}
	}
	// Windows judges only the root, which is P-384 here; Firefox's program has set no date.
	for _, id := range append(windowsClients, "firefox-132", "android-14") {
		if sim := simOf(t, ev, id); strings.Contains(sim.Note+sim.Why, "P-256") {
			t.Errorf("%s carries a rule: %+v", id, sim)
		}
	}
}

func TestCAKeyPolicyOnAndAfterTheDate(t *testing.T) {
	ev := caKeyEvals(t)[1]
	f := findingOf(ev, "CERT.CA-KEY-POLICY")
	if f == nil || f.Severity != eval.High || !f.Availability ||
		!strings.Contains(f.Detail, "Chrome, Microsoft Edge and Apple have not trusted this chain since 2027-03-15, by their announced rules") {
		t.Fatalf("finding %+v", f)
	}
	// The trust verdict beside it: Mozilla trusts, the bundled Chrome store does not, and says why.
	p := findingOf(ev, "CERT.PARTIAL-TRUST")
	if p == nil || !strings.Contains(p.Detail, "Chrome does not trust chains with an ECDSA P-256 CA key from 2027-03-15 by its announced rule") {
		t.Fatalf("partial trust %+v", p)
	}
	for _, id := range ruledClients {
		if sim := simOf(t, ev, id); sim.Connects || !strings.Contains(sim.Why, "has not trusted chains with an ECDSA P-256 CA key since 2027-03-15, by its announced rule") {
			t.Errorf("%s: %+v", id, sim)
		}
	}
	for _, id := range append(windowsClients, "firefox-132") {
		if sim := simOf(t, ev, id); strings.Contains(sim.Why, "P-256") {
			t.Errorf("%s refused on a rule: %+v", id, sim)
		}
	}
}

// A P-256 root: Windows removes it first (2027-02-23), and the chain-wide rules name the root too.
func TestCAKeyPolicyOnAP256Root(t *testing.T) {
	rep, st := caKeyFixture(t, elliptic.P256(), elliptic.P384())
	before := evalAt(rep, windowsDate.AddDate(0, 0, -30), st)
	f := findingOf(before, "CERT.CA-KEY-POLICY")
	if f == nil || f.Severity != eval.Medium ||
		!strings.Contains(f.Detail, `Windows plans to stop trusting ECDSA P-256 roots on 2027-02-23 (in 30 days), and this chain ends at the root "Test Root". Chrome, Microsoft Edge and Apple plan to stop trusting this chain on 2027-03-15`) ||
		!strings.Contains(f.Detail, `the root "Test Root" has an ECDSA P-256 key`) {
		t.Fatalf("finding %+v", f)
	}
	between := evalAt(rep, windowsDate.Add(time.Hour), st)
	if f := findingOf(between, "CERT.CA-KEY-POLICY"); f == nil || f.Severity != eval.High || !strings.Contains(f.Detail, "Windows has not trusted ECDSA P-256 roots since 2027-02-23, by its announced rule") {
		t.Fatalf("finding after the Windows date %+v", f)
	}
	for _, id := range windowsClients {
		if sim := simOf(t, between, id); sim.Connects || !strings.Contains(sim.Why, `Windows has not trusted ECDSA P-256 roots since 2027-02-23, by its announced rule, and the chain ends at the ECDSA P-256 root "Test Root"`) {
			t.Errorf("%s: %+v", id, sim)
		}
	}
	if sim := simOf(t, between, "chrome-131"); !sim.Connects || !strings.Contains(sim.Note, "is set to stop connecting on 2027-03-15") {
		t.Errorf("Chrome between the dates: %+v", sim)
	}
}

// A chain whose CA keys are all P-384 is untouched, whatever the leaf's own key (P-256 here).
func TestCAKeyPolicyQuietOnAP384Chain(t *testing.T) {
	rep, st := caKeyFixture(t, elliptic.P384(), elliptic.P384())
	ev := evalAt(rep, marchDate.Add(time.Hour), st)
	if f := findingOf(ev, "CERT.CA-KEY-POLICY"); f != nil {
		t.Fatalf("fired on a P-384 chain: %+v", f)
	}
	for _, id := range append(ruledClients, windowsClients...) {
		if sim := simOf(t, ev, id); !sim.Connects || strings.Contains(sim.Note, "P-256") {
			t.Errorf("%s: %+v", id, sim)
		}
	}
}

// A chain no bundled store trusts (a private CA) is outside the root programs' rules.
func TestCAKeyPolicyIgnoresAPrivateChain(t *testing.T) {
	rep, _ := caKeyFixture(t, elliptic.P256(), elliptic.P256())
	other, _ := pki.NewStore("Chrome", "2026-06-01", true, []pki.Root{{DER: pkitest.NewRoot(t, "Else", pkitest.CAOpts{}).Cert.Raw}})
	if f := findingOf(evalAt(rep, marchDate.Add(time.Hour), []*pki.Store{other}), "CERT.CA-KEY-POLICY"); f != nil {
		t.Fatalf("fired on a private chain: %+v", f)
	}
}

// A server with a second, unaffected chain (Google and Cloudflare serve an RSA chain beside the
// ECDSA one): the finding still fires on the ECDSA chain, and says the other one exists.
func TestCAKeyPolicyNamesAnUnaffectedChain(t *testing.T) {
	root := pkitest.NewRoot(t, "Root P-384", pkitest.CAOpts{Curve: elliptic.P384()})
	we := root.Intermediate(t, "WE-test", pkitest.CAOpts{})
	wr := root.Intermediate(t, "WR-test", pkitest.CAOpts{Curve: elliptic.P384()})
	chr, _ := pki.NewStore("Chrome", "2026-06-01", true, []pki.Root{{DER: root.Cert.Raw}})
	chr.SetKeyRules([]pki.KeyRule{chromeRule(t)})
	rep := v2(chainResult("tls-default, tls1.2-ecdsa", we.Leaf(t, longCert), we.Cert), chainResult("tls1.2-rsa", wr.Leaf(t, longCert), wr.Cert))
	ev := evalAt(rep, marchDate.AddDate(0, 0, -10), []*pki.Store{chr})
	f := findingOf(ev, "CERT.CA-KEY-POLICY")
	if f == nil || !strings.Contains(f.Detail, "[tls-default, tls1.2-ecdsa]") || !strings.Contains(f.Detail, "also serves a chain these rules do not cover (CN=leaf.test [tls1.2-rsa])") {
		t.Fatalf("finding %+v", f)
	}
	after := evalAt(rep, marchDate, []*pki.Store{chr})
	if sim := simOf(t, after, "chrome-131"); !sim.Connects || !strings.Contains(sim.Note, "fails when the server gives it the chain") || sim.TrustEnds != "2027-03-15" || sim.TrustEndsAll {
		t.Errorf("Chrome simulation %+v", sim)
	}
}

// Input.KeyRules overrides the bundled rules; an empty slice turns them off.
func TestCAKeyPolicyRulesCanBeTurnedOff(t *testing.T) {
	rep, st := caKeyFixture(t, elliptic.P384(), elliptic.P256())
	ev := eval.EvaluateWith(rep, eval.Input{Now: marchDate.AddDate(0, 0, -1), Stores: st, KeyRules: []pki.KeyRule{}})
	if f := findingOf(ev, "CERT.CA-KEY-POLICY"); f != nil {
		t.Fatalf("fired with no rules: %+v", f)
	}
}

// A P-256 root the server also sends cross-signed by another root: Windows' rule covers roots only, so a
// Windows client builds the path through the cross-sign and still connects (Amazon Root CA 3, P-256,
// cross-signed by Starfield's RSA root, has this shape). Chrome's rule covers the P-256 key on both
// paths, the root's own and the cross-sign that carries it.
func TestCAKeyPolicyWindowsTakesTheCrossSignedPath(t *testing.T) {
	p256Root := pkitest.NewRoot(t, "P256 Root", pkitest.CAOpts{Curve: elliptic.P256()})
	otherRoot := pkitest.NewRoot(t, "Other Root", pkitest.CAOpts{Curve: elliptic.P384()})
	cross := otherRoot.CrossSign(t, p256Root, pkitest.CAOpts{Curve: elliptic.P256()})
	inter := p256Root.Intermediate(t, "Issuing CA", pkitest.CAOpts{Curve: elliptic.P384()})
	var st []*pki.Store
	for _, name := range []string{"Mozilla", "Chrome"} {
		s, _ := pki.NewStore(name, "2026-06-01", true, []pki.Root{{DER: p256Root.Cert.Raw}, {DER: otherRoot.Cert.Raw}})
		if name == "Chrome" {
			s.SetKeyRules([]pki.KeyRule{chromeRule(t)})
		}
		st = append(st, s)
	}
	rep := v2(chainResult("tls-default", inter.Leaf(t, longCert), inter.Cert, cross))
	between := evalAt(rep, windowsDate.Add(time.Hour), st)
	f := findingOf(between, "CERT.CA-KEY-POLICY")
	if f == nil || f.Severity != eval.Medium || strings.Contains(f.Detail, "Windows") ||
		!strings.Contains(f.Detail, "Chrome, Microsoft Edge and Apple plan to stop trusting this chain on 2027-03-15") {
		t.Fatalf("finding %+v", f)
	}
	for _, id := range windowsClients {
		if sim := simOf(t, between, id); !sim.Connects || strings.Contains(sim.Note+sim.Why, "P-256") || sim.TrustEnds != "" {
			t.Errorf("%s: %+v", id, sim)
		}
	}
	if sim := simOf(t, between, "chrome-131"); !sim.Connects || sim.TrustEnds != "2027-03-15" {
		t.Errorf("Chrome: %+v", sim)
	}

	// Without the cross-sign the root's own path is the only one, and Windows' rule covers it.
	rep = v2(chainResult("tls-default", inter.Leaf(t, longCert), inter.Cert))
	if f := findingOf(evalAt(rep, windowsDate.Add(time.Hour), st), "CERT.CA-KEY-POLICY"); f == nil || f.Severity != eval.High ||
		!strings.Contains(f.Detail, "Windows has not trusted ECDSA P-256 roots since 2027-02-23, by its announced rule") {
		t.Fatalf("finding without the cross-sign %+v", f)
	}
}

// A rescan that cannot judge the chain (the server now sends only its leaf, so no bundled store finds a
// path) does not prove the P-256 CA gone: the check reads not checked and a fix stays open. A chain the
// rule judged and found clean is absence.
func TestCAKeyPolicyNeedsAJudgedChainToBeAbsent(t *testing.T) {
	root := pkitest.NewRoot(t, "Test Root", pkitest.CAOpts{Curve: elliptic.P384()})
	inter := root.Intermediate(t, "WE-test", pkitest.CAOpts{Curve: elliptic.P256()})
	leaf := inter.Leaf(t, longCert)
	moz, _ := pki.NewStore("Mozilla", "2026-06-01", true, []pki.Root{{DER: root.Cert.Raw}})
	chr, _ := pki.NewStore("Chrome", "2026-06-01", true, []pki.Root{{DER: root.Cert.Raw}})
	chr.SetKeyRules([]pki.KeyRule{chromeRule(t)})
	st := []*pki.Store{moz, chr}
	at := marchDate.AddDate(0, 0, -30)

	if ev := evalAt(v2(chainResult("tls-default", leaf, inter.Cert)), at, st); findingOf(ev, "CERT.CA-KEY-POLICY") == nil {
		t.Fatal("the first scan does not fire")
	}
	ev := evalAt(v2(chainResult("tls-default", leaf)), at, st)
	if got := checkResult(ev, "CERT.CA-KEY-POLICY"); got != "not-checked" || eval.CheckedAbsent(ev, "CERT.CA-KEY-POLICY") {
		t.Errorf("leaf only: check %q, absent %v", got, eval.CheckedAbsent(ev, "CERT.CA-KEY-POLICY"))
	}

	rep, st384 := caKeyFixture(t, elliptic.P384(), elliptic.P384())
	ev = evalAt(rep, at, st384)
	if got := checkResult(ev, "CERT.CA-KEY-POLICY"); got != "not-found" || !eval.CheckedAbsent(ev, "CERT.CA-KEY-POLICY") {
		t.Errorf("clean chain: check %q, absent %v", got, eval.CheckedAbsent(ev, "CERT.CA-KEY-POLICY"))
	}
}

// A self-signed or private chain is outside the root programs: the check does not apply.
func TestCAKeyPolicyDoesNotApplyToAPrivateChain(t *testing.T) {
	_, st := caKeyFixture(t, elliptic.P384(), elliptic.P384())
	private := pkitest.NewRoot(t, "Private Root", pkitest.CAOpts{})
	inter := private.Intermediate(t, "Private CA", pkitest.CAOpts{})
	for name, rep := range map[string]*tlsprobe.Report{
		"private CA":  v2(chainResult("tls-default", inter.Leaf(t, longCert), inter.Cert)),
		"self-signed": v2(chainResult("tls-default", private.Cert)),
	} {
		ev := evalAt(rep, marchDate.Add(time.Hour), st)
		if got := checkResult(ev, "CERT.CA-KEY-POLICY"); got != "not-applicable" || findingOf(ev, "CERT.CA-KEY-POLICY") != nil {
			t.Errorf("%s: check %q, findings %v", name, got, ev.Findings)
		}
	}
}
