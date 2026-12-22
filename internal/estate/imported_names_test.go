package estate

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// The certificate rules know a key by the scanner's names (RSA, ECDSA, ML-DSA-65). An imported
// document that names its key's algorithm another way must reach the same rules.
func TestImportedKeyAlgorithmNames(t *testing.T) {
	for _, tc := range []struct{ name, oid, family, want string }{
		{"RSA-2048", "1.2.840.113549.1.1.1", "RSASSA-PKCS1", "RSA"},
		{"RSA-2048", "", "", "RSA"},
		{"RSA-1024", "", "RSASSA-PKCS1", "RSA"},
		{"key", "", "RSASSA-PSS", "RSA"},
		{"EC", "", "", "ECDSA"},
		{"EC-secp256r1", "", "", "ECDSA"},
		{"ECDSA-P256", "", "ECDSA", "ECDSA"},
		{"x", "oid:1.2.840.10045.2.1", "", "ECDSA"},
		{"EdDSA", "", "EdDSA", "Ed25519"},
		{"Ed448", "", "EdDSA", "Ed448"},
		{"ML-DSA-65", "", "ML-DSA", "ML-DSA-65"},
		{"GOSTR3410-2012-256", "", "GOST", "GOST"}, // not ours to name: as the document says
		{"Falcon-512", "", "", "Falcon"},
	} {
		c := cdx.Component{Name: tc.name, CryptoProperties: &cdx.CryptoProperties{OID: tc.oid,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{AlgorithmFamily: tc.family}}}
		if got, _ := importedKeyAlgorithm(c); got != tc.want {
			t.Errorf("importedKeyAlgorithm(%q, oid %q, family %q) = %q; want %q", tc.name, tc.oid, tc.family, got, tc.want)
		}
	}
}

// The rules on CA keys know a curve by the certificate's name for it.
func TestImportedKeyCurveNames(t *testing.T) {
	for in, want := range map[string]string{
		"secp256r1": "P-256", "secg/secp256r1": "P-256", "nist/P-256": "P-256", "x962/prime256v1": "P-256",
		"secp384r1": "P-384", "secg/secp521r1": "P-521", "brainpool/brainpoolP256r1": "brainpoolP256r1", "": "",
	} {
		c := cdx.Component{Name: "EC", CryptoProperties: &cdx.CryptoProperties{
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{EllipticCurve: in}}}
		if _, got := importedKeyAlgorithm(c); got != want {
			t.Errorf("curve %q = %q; want %q", in, got, want)
		}
	}
}
