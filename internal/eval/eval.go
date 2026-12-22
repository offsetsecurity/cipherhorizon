// Package eval turns an observed TLS scan report into judgements: findings with
// severities, a post-quantum readiness level, and a TLS hygiene score.
//
// Everything here is a pure function of the report (and the time, for
// certificate expiry). Every finding carries citations and an evidence tier, and
// a test fails any rule without a citation: the product states nothing it cannot
// source. The readiness scale and the hygiene score are this product's own; the
// facts they rest on are cited, the scales themselves are not presented as standards.
package eval

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/refdata"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe"
)

// Version identifies the rule set that produced an Evaluation. Stored evaluations
// keep the version they were made with, so history shows what was concluded then.
const Version = "eval/19"

// eval/19: CERT.CA-KEY-POLICY, the root programs' dated rules on a chain's CA keys (ECDSA P-256: Windows
// roots from 2027-02-23; Chrome, Microsoft Edge and Apple from 2027-03-15), judged on the public path;
// Chrome's is also applied by path validation to the Chrome store. The client simulation applies each
// client's program, and CA certificates found on hosts and in files are judged too.
// eval/18: a check under a stage that ran but proved nothing (no certificate seen, no host key read) reads
// not-checked, as do the SSH checks made on fetched host keys when an advertised host key was not read;
// the SSH baseline is not judged met while an advertised RSA host key was not read.

// eval/17: weak-key rules (KEY.*, SSH.HOSTKEY-*) from the scan's key tests; session resumption and
// early data (FEAT.EARLY-DATA, FEAT.TICKET-LIFETIME) and three RFC 9325 clauses judged from them.
// eval/16: L4 needs a presented post-quantum certificate; a held ML-DSA key reads "post-quantum available" at L3.
// eval/15 (PRD-018): every TLS evaluation carries the client simulation (Evaluation.Clients).
// eval/14 (PRD-017): every evaluation carries its verdicts against the published standards
// (Evaluation.Standards), judged from the same facts as the findings.

// eval/7 (PRD-008): a post-quantum signature scheme proved accepted by the signature stage counts
// toward L4, and SSH endpoints are judged into the same shape (Protocol "ssh").

// eval/6: a check that found nothing says what it confirmed (Check.Pass).
// eval/5 (PRD-006): the evaluation lists every check it ran, found or not, so a report can
// show what was evaluated and not only what failed.
// eval/4 (PRD-005 follow-up): a vulnerabilities section with an exposed attack is never
// "good", and each attack line states its result rather than only its condition.

// Severity ranks a finding.
type Severity string

// The severities, most serious first.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Rank orders severities: lower is more serious.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 0
	case High:
		return 1
	case Medium:
		return 2
	case Low:
		return 3
	}
	return 4
}

// Evidence says how a statement is known.
type Evidence string

// The evidence tiers.
const (
	// Observed: a server reply demonstrated it.
	Observed Evidence = "observed"
	// Inferred: a consequence of what was observed (e.g. POODLE from SSLv3 plus CBC
	// suites), not separately tested.
	Inferred Evidence = "inferred"
	// Registry: stated by an authoritative registry (e.g. IANA marks a suite Discouraged).
	Registry Evidence = "registry"
	// NotMeasured: something the product does not test, listed so its absence is not
	// mistaken for a clean result.
	NotMeasured Evidence = "not-measured"
)

// Citation points to the source of a statement.
type Citation struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Finding is one judgement about an endpoint.
type Finding struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Severity    Severity   `json:"severity"`
	Category    string     `json:"category"` // protocol | cipher | key-exchange | certificate | feature | vulnerability | pqc
	Detail      string     `json:"detail"`   // what was seen on this endpoint
	Evidence    Evidence   `json:"evidence"`
	Citations   []Citation `json:"citations"`
	Remediation string     `json:"remediation"`

	// Section is the endpoint-page section the finding belongs to.
	Section string `json:"section"`
	// Labels name the published attacks this weakness enables (FREAK, Logjam,
	// ...). They are labels on the finding, never separate findings.
	Labels []string `json:"labels,omitempty"`
	// Availability marks findings that make clients fail to connect.
	Availability bool `json:"availability,omitempty"`
}

// Evaluation is the full judgement of one scan.
type Evaluation struct {
	Version string `json:"version"`
	// Protocol is "ssh" for an SSH endpoint and empty for TLS, so stored TLS evaluations are unchanged.
	Protocol  string           `json:"protocol,omitempty"`
	Findings  []Finding        `json:"findings"`
	Readiness Readiness        `json:"readiness"`
	Hygiene   Hygiene          `json:"hygiene"`
	Counts    map[Severity]int `json:"counts"`

	// eval/3 additions.
	EvaluatedAt     time.Time    `json:"evaluatedAt"`
	Sections        []Section    `json:"sections"`
	FixFirst        []string     `json:"fixFirst"` // rule IDs, at most three
	PKI             []ChainView  `json:"pki"`
	Vulnerabilities []AttackView `json:"vulnerabilities"`
	ReferenceData   []RefInfo    `json:"referenceData"`
	// DHGroup names the server's DHE prime when it is a published group.
	DHGroup *DHGroupView `json:"dhGroup,omitempty"`

	// Checks is every check this evaluation considered, with its result (PRD-006 REQ-EV-1).
	Checks []Check `json:"checks"`
	// LegacyReport is set when the report predates tls-report/2: the sections
	// that need its data are marked not-collected.
	LegacyReport bool `json:"legacyReport,omitempty"`
	// SSHAlgorithms is, for an SSH endpoint, every advertised algorithm with its verdict.
	SSHAlgorithms []SSHAlgorithm `json:"sshAlgorithms,omitempty"`
	// Baseline is, for an SSH endpoint, how it measures against an SSH baseline (PRD-008 WP-G).
	// SSH servers are judged this way and get no hygiene score (REQ-SHE-5).
	Baseline *Conformance `json:"baseline,omitempty"`

	// eval/9 (PRD-010): the classical strength of every accepted suite (rated by its weakest part)
	// and of every accepted group and presented certificate key.
	SuiteStrength []SuiteStrength `json:"suiteStrength,omitempty"`
	KeyStrength   []KeyStrength   `json:"keyStrength,omitempty"`

	// eval/10 (PRD-011): every algorithm the endpoint uses, by class, with its strength,
	// post-quantum status and uses. Each suite part also says its class, and gains its hash part.
	Algorithms []AlgorithmUse `json:"algorithms,omitempty"`
	// eval/14 (PRD-017): how the endpoint measures against each published standard this program
	// carries (NIST SP 800-52, BSI TR-02102, BCP 195, ...), clause by clause.
	Standards []StandardResult `json:"standards,omitempty"`
	// eval/15 (PRD-018): what each named client would negotiate with this server, computed from the
	// enumerated versions, suites and groups and the client's published defaults; nothing is sent.
	Clients []ClientSim `json:"clients,omitempty"`
	// eval/11 (PRD-014 QA): a truncated SSH MAC is bounded by its tag; SSH next steps name OpenSSH
	// releases only to OpenSSH servers; a baseline requirement with nothing to judge does not apply.
}

// Check is one check the evaluation ran. Title names what was looked for (a problem, as a
// finding would be titled); Result is found, not-found, not-checked (its stage did not run, or
// ran and proved nothing) or not-applicable (the area does not exist for this service).
type Check struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Section  string   `json:"section"`
	Severity Severity `json:"severity"`
	Result   string   `json:"result"`
	// Pass says what was confirmed when the check found nothing.
	Pass string `json:"pass,omitempty"`
}

// CheckedAbsent says whether ev shows the finding id to be absent because something looked: its check
// ran and found nothing, or the area it is about does not exist on the service (except for an HTTP
// finding, which only an HTTP response read shows gone). A check that was not run, or ran and proved
// nothing, is not absence. The findings that have a check only when found (the
// readiness ones) count as absent only when none of the sections they are worked out from proved
// nothing; a finding of unknown origin, only when no section did.
func CheckedAbsent(ev Evaluation, id string) bool {
	for _, f := range ev.Findings {
		if f.ID == id {
			return false
		}
	}
	for _, c := range ev.Checks {
		if c.ID == id {
			// An HTTP finding is gone only when an HTTP response was read and lacked it: "not
			// applicable" there means the service did not answer with HTTP this time, which says
			// nothing about the header it sent before.
			if strings.HasPrefix(id, "HTTP.") {
				return c.Result == "not-found"
			}
			return c.Result == "not-found" || c.Result == "not-applicable"
		}
	}
	from, known := readinessSections[id]
	for _, s := range ev.Sections {
		if known && !slices.Contains(from, s.ID) {
			continue
		}
		if s.Status == StatusInconclusive || (s.Status == StatusNotChecked && s.ReasonCode == tlsprobe.ReasonNotReached) {
			return false
		}
	}
	return true
}

// readinessSections are the report sections each readiness finding is worked out from (TLS and SSH),
// so that a part of the scan they do not depend on (an HTTP request a server that wants a client
// certificate never answers) does not keep their fixes from being verified.
var readinessSections = map[string][]string{
	"PQC.NO-PQ-POSSIBLE":        {SecProtocols, SecSSHVersion, SecKeyExchange},
	"PQC.HNDL-EXPOSED":          {SecProtocols, SecSSHVersion, SecKeyExchange},
	"PQC.HYBRID-NOT-NEGOTIATED": {SecProtocols, SecSSHVersion, SecKeyExchange},
	"PQC.OBSOLETE-DRAFT-GROUP":  {SecKeyExchange},
	"PQC.CLASSICAL-AUTH":        {SecCertificates, SecHostKeys},
	"PQC.SYMMETRIC-INADEQUATE":  {SecSuites},
}

// DHGroupView is a published Diffie-Hellman group the server's prime matched.
type DHGroupView struct {
	Name       string `json:"name"`
	Source     string `json:"source"`
	Bits       int    `json:"bits"`
	Negotiated bool   `json:"rfc7919"`
}

// Evaluate judges a scan report at now, against the bundled root stores and no
// private anchors.
func Evaluate(rep *tlsprobe.Report, now time.Time) Evaluation {
	return EvaluateWith(rep, Input{Now: now})
}

// EvaluateWith judges a scan report with explicit inputs.
func EvaluateWith(rep *tlsprobe.Report, in Input) Evaluation {
	if in.Stores == nil {
		in.Stores = refdata.Stores()
	}
	if in.Distrust == nil {
		in.Distrust = refdata.Distrust()
	}
	if in.KeyRules == nil {
		in.KeyRules = refdata.KeyRules()
	}
	c := newContext(rep, in.Now)
	c.in = in
	c.legacy = rep.SchemaVersion == "" || rep.SchemaVersion == tlsprobe.SchemaVersion1
	if !c.legacy {
		c.analyseChains()
	}

	findings := []Finding{} // never nil: the API sends a list, not null, when nothing is found
	var checks []Check
	checkAt := map[string]int{}
	for _, r := range allRules() {
		if r.legacyOnly && !c.legacy || r.v2Only && c.legacy {
			continue
		}
		hits := r.check(c)
		i, seen := checkAt[r.id]
		if !seen {
			i = len(checks)
			checkAt[r.id] = i
			checks = append(checks, Check{ID: r.id, Title: r.title, Severity: r.severity, Result: "not-found", Pass: passText[r.id],
				Section: sectionOf(Finding{ID: r.id, Category: r.category})})
		}
		if len(hits) > 0 {
			checks[i].Result = "found"
		}
		for _, h := range hits {
			sev := r.severity
			if h.severity != "" {
				sev = h.severity
			}
			ev := r.evidence
			if h.evidence != "" {
				ev = h.evidence
			}
			if r.legacyOnly && !c.legacy || r.v2Only && c.legacy {
				continue
			}
			findings = append(findings, Finding{
				ID: r.id, Title: r.title, Severity: sev, Category: r.category,
				Detail: h.detail, Evidence: ev, Citations: r.citations, Remediation: r.remediation,
			})
		}
	}

	ready := assessReadiness(c)
	pf := pqcFindings(ready)
	findings = append(findings, pf...)
	for _, f := range pf {
		checks = append(checks, Check{ID: f.ID, Title: f.Title, Severity: f.Severity, Result: "found", Section: SecKeyExchange})
	}
	if !containsCheck(checks, "PQC.HNDL-EXPOSED") && !containsCheck(checks, "PQC.NO-PQ-POSSIBLE") {
		checks = append(checks, Check{ID: "PQC.HNDL-EXPOSED", Title: "Traffic is exposed to harvest-now-decrypt-later", Severity: Medium, Result: "not-found", Section: SecKeyExchange,
			Pass: passText["PQC.HNDL-EXPOSED"]})
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() < findings[j].Severity.Rank()
		}
		return findings[i].ID < findings[j].ID
	})

	annotate(findings)

	counts := map[Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	ev := Evaluation{
		Version: Version, Findings: findings, Readiness: ready,
		Hygiene: computeHygiene(c, findings), Counts: counts,
		EvaluatedAt: in.Now.UTC(), LegacyReport: c.legacy, PKI: []ChainView{},
	}
	for _, ch := range c.chains {
		ev.PKI = append(ev.PKI, ch.view)
	}
	ev.Sections = sections(c, findings)
	ev.Standards = evaluateTLSStandards(c)
	ev.Clients = simulateClients(c)
	// A check whose stage did not run, or ran and proved nothing, was not checked, whatever its rule
	// returned: with no certificate seen, "no expired certificate" is not something the scan found.
	skipped := map[string]string{}
	for _, s := range ev.Sections {
		switch s.Status {
		case StatusNotChecked, StatusNotCollected, StatusInconclusive:
			skipped[s.ID] = "not-checked"
		case StatusNotApplicable:
			skipped[s.ID] = "not-applicable"
		}
	}
	for i := range checks {
		if r := skipped[checks[i].Section]; checks[i].Result == "not-found" && r != "" {
			checks[i].Result = r
		}
		// The CRL checks ran only if the scan looked CRLs up: otherwise "nothing found" would
		// read as "not revoked".
		if strings.HasPrefix(checks[i].ID, "REV.") && checks[i].Result == "not-found" && !rep.CRLLookups {
			checks[i].Result = "not-checked"
		}
		// The resumption checks are decided by the resumption probe, which rides on the full
		// handshakes and so runs even for a TLS 1.3-only server, where the hello-features stage
		// does not apply.
		if id := checks[i].ID; id == "FEAT.EARLY-DATA" || id == "FEAT.TICKET-LIFETIME" {
			switch {
			case checks[i].Result == "found":
			case resumptionChecked(rep, id):
				checks[i].Result = "not-found"
			default:
				checks[i].Result = "not-checked"
			}
		}
		// The CA-key check proves a CA key gone only on a chain it could judge: a rescan that sees only
		// the leaf says nothing about the CA the finding named.
		if checks[i].ID == "CERT.CA-KEY-POLICY" && checks[i].Result == "not-found" {
			checks[i].Result = c.caKeyResult()
		}
		// The weak-key checks ran only if the scan tested every served key (a report from 0.8.0
		// on, unless the scan left some untested).
		if strings.HasPrefix(checks[i].ID, "KEY.") && checks[i].Result == "not-found" && !keyTestsRan(rep) {
			checks[i].Result = "not-checked"
		}
	}
	ev.Checks = checks
	ev.FixFirst = fixFirst(findings)
	ev.Vulnerabilities = attacks(findings)
	ev.ReferenceData = referenceData(in.Now)
	ev.SuiteStrength = suiteStrengths(rep)
	ev.KeyStrength = keyStrengths(rep)
	ev.Algorithms = algorithmsInUse(rep, ev.SuiteStrength)
	if rep.DH != nil {
		if p, ok := refdata.LookupDHPrime(rep.DH.PrimeSHA256); ok {
			ev.DHGroup = &DHGroupView{Name: p.Name, Source: p.Source, Bits: p.Bits, Negotiated: p.Negotiated}
		}
	}
	return ev
}

// ctx is the report plus the derived views every rule needs.
type ctx struct {
	rep    *tlsprobe.Report
	now    time.Time
	in     Input
	legacy bool     // the report predates tls-report/2
	chains []*chain // the PKI view of each served chain (tls-report/2 only)

	supported map[string]bool // protocol version name -> supported
	suites    []tlsprobe.SuiteResult
	byVersion map[string][]tlsprobe.SuiteResult
}

func newContext(rep *tlsprobe.Report, now time.Time) *ctx {
	c := &ctx{rep: rep, now: now, supported: map[string]bool{}, byVersion: map[string][]tlsprobe.SuiteResult{}}
	for _, p := range rep.Protocols {
		c.supported[p.Version] = p.Supported
	}
	for _, s := range rep.Suites {
		c.suites = append(c.suites, s)
		c.byVersion[s.Version] = append(c.byVersion[s.Version], s)
	}
	return c
}

// inconclusive reports whether the protocol probe for v proved nothing.
func (c *ctx) inconclusive(v string) bool {
	for _, p := range c.rep.Protocols {
		if p.Version == v {
			return p.Evidence == tlsprobe.EvidenceInconclusive
		}
	}
	return true // never probed
}

func containsCheck(cs []Check, id string) bool {
	for _, c := range cs {
		if c.ID == id {
			return true
		}
	}
	return false
}
