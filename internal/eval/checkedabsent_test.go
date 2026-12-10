package eval_test

import (
	"testing"

	"github.com/offsetsecurity/cipherhorizon/internal/eval"
	"github.com/offsetsecurity/cipherhorizon/internal/pki/pkitest"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe"
)

// A readiness finding has a check row only when found, so its absence is judged by the sections it
// is worked out from: a server that wants a client certificate never answers the HTTP request, and
// that must not keep a key-exchange fix from being verified, while a key exchange that proved nothing
// must.
func TestCheckedAbsentJudgesReadinessByItsOwnSections(t *testing.T) {
	notReached := eval.Section{ID: eval.SecHTTP, Status: eval.StatusNotChecked, ReasonCode: tlsprobe.ReasonNotReached}
	good := func(id string) eval.Section { return eval.Section{ID: id, Status: eval.StatusGood} }
	inconclusive := func(id string) eval.Section { return eval.Section{ID: id, Status: eval.StatusInconclusive} }
	for _, c := range []struct {
		name     string
		id       string
		sections []eval.Section
		want     bool
	}{
		{"unrelated section not reached", "PQC.HYBRID-NOT-NEGOTIATED",
			[]eval.Section{good(eval.SecProtocols), good(eval.SecKeyExchange), notReached}, true},
		{"own section inconclusive", "PQC.HYBRID-NOT-NEGOTIATED",
			[]eval.Section{good(eval.SecProtocols), inconclusive(eval.SecKeyExchange), good(eval.SecHTTP)}, false},
		{"symmetric judged by the suites", "PQC.SYMMETRIC-INADEQUATE",
			[]eval.Section{good(eval.SecSuites), inconclusive(eval.SecCertificates), notReached}, true},
		{"symmetric with suites inconclusive", "PQC.SYMMETRIC-INADEQUATE",
			[]eval.Section{inconclusive(eval.SecSuites), good(eval.SecHTTP)}, false},
		{"classical auth with no certificate seen", "PQC.CLASSICAL-AUTH",
			[]eval.Section{good(eval.SecKeyExchange), inconclusive(eval.SecCertificates)}, false},
		{"a finding of unknown origin is judged by every section", "X.UNKNOWN",
			[]eval.Section{good(eval.SecKeyExchange), notReached}, false},
	} {
		ev := eval.Evaluation{Sections: c.sections}
		if got := eval.CheckedAbsent(ev, c.id); got != c.want {
			t.Errorf("%s: CheckedAbsent(%s) = %v, want %v", c.name, c.id, got, c.want)
		}
	}
}

// An HTTP finding is gone only when an HTTP response was read without it. A request that got no
// answer proves nothing, and neither does a service that did not answer with HTTP this time: it
// says nothing about the header it sent before.
func TestCheckedAbsentNeedsAnHTTPResponseForAnHTTPFinding(t *testing.T) {
	hsts := []string{"HTTP.NO-HSTS", "HTTP.HSTS-DISABLED", "HTTP.HSTS-SHORT", "HTTP.HSTS-INVALID", "HTTP.HSTS-NO-SUBDOMAINS"}
	for _, c := range []struct {
		name  string
		stage *tlsprobe.Stage // nil: the HTTP check ran and read a full HSTS header
		want  bool
	}{
		{"read a full header", nil, true},
		{"no answer", &tlsprobe.Stage{Name: tlsprobe.StageHTTP, Outcome: tlsprobe.OutcomeInconclusive,
			Reason: "no answer to the HTTP request: i/o timeout"}, false},
		{"not HTTP this time", &tlsprobe.Stage{Name: tlsprobe.StageHTTP, Outcome: tlsprobe.OutcomeSkipped, ReasonCode: tlsprobe.ReasonNotApplicable,
			Reason: "the service did not answer with an HTTP response"}, false},
	} {
		f := newPKI(t)
		rep := v2(chainResult("tls-default", f.inter.Leaf(t, pkitest.LeafOpts{SCTs: sctOK}), f.inter.Cert))
		if c.stage != nil {
			for i := range rep.Stages {
				if rep.Stages[i].Name == tlsprobe.StageHTTP {
					rep.Stages[i] = *c.stage
				}
			}
			rep.HSTSHeader, rep.HSTS = nil, nil
		}
		ev := evalAt(rep, epoch, f.stores)
		for _, id := range hsts {
			if got := eval.CheckedAbsent(ev, id); got != c.want {
				t.Errorf("%s: CheckedAbsent(%s) = %v, want %v", c.name, id, got, c.want)
			}
		}
	}
}

func TestCheckedAbsentFoundIsNeverAbsent(t *testing.T) {
	good := func(id string) eval.Section { return eval.Section{ID: id, Status: eval.StatusGood} }

	// Found is never absent, whatever the sections say.
	ev := eval.Evaluation{Findings: []eval.Finding{{ID: "PQC.HNDL-EXPOSED"}}, Sections: []eval.Section{good(eval.SecKeyExchange)}}
	if eval.CheckedAbsent(ev, "PQC.HNDL-EXPOSED") {
		t.Error("a finding still found counts as absent")
	}
}
