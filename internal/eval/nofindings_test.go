package eval_test

import (
	"encoding/json"
	"testing"

	"github.com/offsetsecurity/cipherhorizon/internal/eval"
	"github.com/offsetsecurity/cipherhorizon/internal/sshprobe"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe"
)

// Issue #86: an endpoint with nothing to report says "findings": [], never null. A nil Go slice is
// null in JSON, and the report page, like any API client, goes through the list as an array. The
// hosts it happened to are the best ones: everything passes and the keys are post-quantum.
func TestNoFindingsIsAnEmptyListNotNull(t *testing.T) {
	tlsRep := modern()
	tlsRep.Certificates = []tlsprobe.CertResult{cert("ML-DSA-65", 0)}

	sshRep := modernSSH()
	sshRep.HostKeys = append(sshRep.HostKeys, sshprobe.HostKey{Type: "ssh-mldsa44-ed25519", Algorithm: "ML-DSA-44+Ed25519", PQ: true,
		Fingerprint: "SHA256:c", Verified: true})

	for name, ev := range map[string]eval.Evaluation{"TLS": eval.Evaluate(tlsRep, now), "SSH": sshEval(sshRep)} {
		if len(ev.Findings) != 0 {
			t.Errorf("%s: the test needs a report with no findings, got %v", name, ids(ev))
			continue
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(raw, &top); err != nil {
			t.Fatal(err)
		}
		if got := string(top["findings"]); got != "[]" {
			t.Errorf(`%s: "findings" is %s, want []`, name, got)
		}
		// Every list the evaluation always sends is one, for the same reason.
		for k, v := range top {
			if string(v) == "null" {
				t.Errorf("%s: %q is null", name, k)
			}
		}
	}
}
