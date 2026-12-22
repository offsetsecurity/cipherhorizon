package pqc

import (
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/offsetsecurity/cipherhorizon/internal/algo"
	"github.com/offsetsecurity/cipherhorizon/internal/cbom"
)

// Documents from other tools often name an algorithm without an OID, in the CycloneDX registry's or
// Java's spelling, or with an OID the catalogue's own entries do not carry.
func TestVerdictsForOtherToolsNames(t *testing.T) {
	for _, tc := range []struct {
		name, oid string
		want      Class
		how       string
	}{
		// No OID, a published spelling: the algorithm it names decides, and the match says so.
		{"RSA-2048", "", Vulnerable, `name "RSA-2048", a published spelling of RSA`},
		{"SHA256withRSA", "", Vulnerable, `name "SHA256withRSA", a published spelling of RSA`},
		{"EC", "", Vulnerable, `name "EC", a published spelling of ECDSA`},
		{"ECDSA-secp256r1", "", Vulnerable, `name "ECDSA-secp256r1", a published spelling of ECDSA`},
		{"FFDH", "", Vulnerable, `name "FFDH", a published spelling of DH`},
		{"EdDSA", "", Vulnerable, `name "EdDSA", a published spelling of Ed25519`},
		{"AES256-GCM", "", Safe, `name "AES256-GCM", a published spelling of AES`},
		{"MLKEM768", "", Safe, `name "MLKEM768", a published spelling of ML-KEM-768`},

		// Curves (RFC 5480, RFC 5639) and PKCS #3 Diffie-Hellman, which CBOMkit writes.
		{"ECDH-secp521r1", "1.3.132.0.35", Vulnerable, "OID under arc 1.3.132.0"},
		{"x", "1.3.36.3.3.2.8.1.1.7", Vulnerable, "OID under arc 1.3.36.3.3.2.8.1.1"},
		{"FFDH", "1.2.840.113549.1.3.1", Vulnerable, "OID 1.2.840.113549.1.3.1"},

		// An OID written with its scheme (RFC 3061), or the "oid:" some tools put before it.
		{"x", "oid:1.2.840.113549.1.1.1", Vulnerable, "OID 1.2.840.113549.1.1.1"},
		{"x", "urn:oid:1.2.840.10045.4.3.2", Vulnerable, "OID under arc 1.2.840.10045"},

		// A hybrid's OID may name only one of its parts; the hybrid's own name says what it is.
		{"X25519MLKEM768", "1.3.101.110", Safe, `name "X25519MLKEM768"`},
		{"SecP256r1MLKEM768", "1.2.840.10045.3.1.7", Safe, `name "SecP256r1MLKEM768"`},
		{"X25519MLKEM768", "1.2.840.113549.1.1.1", Vulnerable, "OID 1.2.840.113549.1.1.1"}, // RSA is no part of it

		// The OID still beats the name when they disagree.
		{"RSA-2048", "2.16.840.1.101.3.4.4.2", Safe, "OID 2.16.840.1.101.3.4.4.2"},

		{"SHA-256", "1.3.14.3.2.26", "", ""},         // SHA-1's OID, which has no verdict
		{"SHA384", "2.16.840.1.101.3.4.2.9", "", ""}, // SHA3-384's, as in a CycloneDX example
		// An OID nobody here knows leaves the name to speak: RSA with SHA3-384, as CBOMkit writes it.
		{"RSA-PKCS1-1.5-SHA3-384", "2.16.840.1.101.3.4.3.15", Vulnerable, `name "RSA-PKCS1-1.5-SHA3-384", a published spelling of RSA`},

		// Not covered, however they are spelled.
		{"RSA-2048-ML-KEM-768", "", "", ""}, // a combination, not a spelling of either part
		{"SHA-512/256", "", "", ""},         // truncated SHA-512: no citation covers it
		{"HMAC-SHA256", "", "", ""},         // the catalogue gives HMAC no verdict
		{"SHA1", "", "", ""},
		{"x", "1.3.132.1.99", "", ""}, // SEC 1's schemes arc also holds KDFs and MACs
	} {
		got, how := verdict(t, tc.name, tc.oid)
		if got != tc.want || how != tc.how {
			t.Errorf("classify(%q, %q) = %q via %q; want %q via %q", tc.name, tc.oid, got, how, tc.want, tc.how)
		}
	}
}

// A spelling never gives a catalogue algorithm a verdict other than its own, or one it was
// deliberately denied.
func TestSpellingsKeepTheCatalogueVerdict(t *testing.T) {
	for _, a := range algo.All() {
		id, ok := algo.Spelling(a.ID)
		if !ok {
			continue
		}
		own, _ := ClassOf(a.ID, "")
		via, _ := ClassOf(id, "")
		if own != via {
			t.Errorf("%s: verdict %q, but as a spelling of %s it is %q", a.ID, own, id, via)
		}
	}
}

// A combiner's OID or name may be that of one of its parts, which says nothing about the whole:
// only the name of a hybrid the catalogue knows gives a verdict.
func TestACombinerIsNotJudgedByOnePart(t *testing.T) {
	for _, tc := range []struct {
		name, oid string
		want      Class
	}{
		{"draft-ietf-tls-hybrid-design-13", "1.3.101.110", ""}, // CycloneDX's own example document
		{"some-hybrid", "2.16.840.1.101.3.4.4.2", ""},
		{"X25519", "", ""},
		{"X25519MLKEM768", "1.3.101.110", Safe},
		{"x25519mlkem768", "", Safe},
	} {
		c := algoComp(tc.name, tc.oid)
		c.CryptoProperties.AlgorithmProperties = &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveCombiner}
		rep := Analyze(&cdx.BOM{Components: &[]cdx.Component{c}})
		got := Class("")
		if len(rep.Findings) == 1 {
			got = rep.Findings[0].Class
		}
		if got != tc.want || len(rep.Findings)+len(rep.Unclassified) != 1 {
			t.Errorf("combiner %q %q: %+v; want %q", tc.name, tc.oid, rep, tc.want)
		}
	}
}

// Principle 7 again: a document cannot bring its own verdict. Whatever verdict a component arrives
// with, only a rule may set one.
func TestAnnotateDropsAVerdictNoRuleGave(t *testing.T) {
	claimed := func(c cdx.Component) cdx.Component {
		c.Properties = &[]cdx.Property{cbom.Property("pqc:status", "quantum-safe"), {Name: "keep", Value: "me"},
			cbom.Property("pqc:rationale", "trust me"), cbom.Property("pqc:matched-by", "me"), cbom.Property("pqc:basis", "me"),
			cbom.Property("pqc:unclassified-reason", "no rule")}
		return c
	}
	bom := &cdx.BOM{Components: &[]cdx.Component{
		claimed(algoComp("Twofish", "")), claimed(algoComp("RSA", "")),
		claimed(cdx.Component{BOMRef: "lib", Type: cdx.ComponentTypeLibrary, Name: "lib"}),
	}}
	Annotate(bom, Analyze(bom))
	for _, c := range *bom.Components {
		var status, names []string
		for _, p := range *c.Properties {
			if p.Name == "cipherhorizon:pqc:status" {
				status = append(status, p.Value)
			}
			names = append(names, p.Name)
		}
		if c.Name == "RSA" {
			if len(status) != 1 || status[0] != string(Vulnerable) {
				t.Errorf("RSA status = %v", status)
			}
			continue
		}
		if got := strings.Join(names, ","); got != "keep,cipherhorizon:pqc:unclassified-reason" {
			t.Errorf("%s keeps %s", c.Name, got)
		}
	}
}
