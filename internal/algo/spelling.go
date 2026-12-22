package algo

import (
	"regexp"
	"strings"
)

// Spelling resolves a published spelling of an algorithm's name to the catalogue ID it names, so
// that a document from another tool which gives a name and no OID is still understood: RSA-2048 and
// SHA256withRSA name RSA, EC-secp256r1 names ECDSA, AES256-GCM names AES. A size, curve, hash, mode
// or padding in the name is read and dropped: the ID is the algorithm, not the variant.
//
// It is a list of published forms, not a search for something familiar. Every form below is one a
// source defines, and it must account for the WHOLE name: "rsa-ish", "RSA-KEM", "AES-512" and any
// combination of two algorithms (MLDSA65-RSA3072-PSS-SHA512) match nothing. The sources:
//
//   - the CycloneDX cryptography registry's name patterns, https://cyclonedx.org/registry/cryptography/
//     (its scanners, CBOMkit among them, write these);
//   - Java Security Standard Algorithm Names (SHA256withRSA, RSA/ECB/PKCS1Padding, EC, XDH);
//   - the ASN.1 names of RFC 8017, RFC 5480 and RFC 3279, and WebCrypto's RSASSA-PKCS1-v1_5;
//   - the IANA TLS supported groups and signature schemes (secp256r1, ffdhe2048, MLKEM768, mldsa65);
//   - OpenSSL's and .NET's hash and cipher names (SHA256, SHA2-256, AES256).
//
// A catalogue ID need not be spelled here: callers look those up first. An algorithm the catalogue
// gives no post-quantum verdict (HMAC, SHA-1, SHA-3) is left out, since resolving it changes nothing.
func Spelling(name string) (id string, ok bool) {
	for _, s := range spellings {
		m := s.form.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if s.id != "" {
			return s.id, true
		}
		return s.idFrom(m[1]), true
	}
	if _, key, ok := SignatureParts(name); ok {
		return key, true
	}
	return "", false
}

// BareOID is a dotted OID without the "urn:oid:" of RFC 3061 or the "oid:" some tools write.
func BareOID(oid string) string {
	oid = strings.ToLower(strings.TrimSpace(oid))
	return strings.TrimPrefix(strings.TrimPrefix(oid, "urn:"), "oid:")
}

type spelling struct {
	id     string
	idFrom func(captured string) string // for a form whose capture picks the ID, instead of id
	form   *regexp.Regexp
}

// The parts a form is built from.
const (
	hashPart = `(?:md2|md5|sha-?1|sha-?(?:224|256|384|512)|sha-?512/(?:224|256)|sha3-(?:224|256|384|512))`
	// Key sizes: 512 to 16384 bits.
	sizePart = `(?:[5-9][0-9]{2}|[1-9][0-9]{3}|1[0-6][0-9]{3})`
	// Curves by their registry names: SECG, X9.62 and Brainpool, which are also TLS group names...
	namedCurve = `(?:sec[pt][0-9]{3}[kr][12]|prime(?:192|239|256)v[1-3]|brainpoolp(?:160|192|224|256|320|384|512)[rt]1)`
	// ...and NIST's and the Edwards and Montgomery ones, which stand only beside an algorithm.
	curvePart = `(?:` + namedCurve + `|p-?(?:192|224|256|384|521)|[bk]-(?:163|233|283|409|571)|(?:curve|edwards)(?:25519|448))`
)

func form(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)\A(?:` + s + `)\z`) }

var spellings = []spelling{
	// RSA: a key size, a scheme, or a Java cipher transformation.
	{id: "RSA", form: form(`rsa[-_]?` + sizePart)},
	{id: "RSA", form: form(`rsa-(?:pkcs1-1\.5|x9\.31)(?:-` + hashPart + `)?(?:-` + sizePart + `)?`)},
	{id: "RSA", form: form(`rsa-(?:pss|oaep)(?:-` + hashPart + `)?(?:-mgf1(?:-` + hashPart + `)?)?(?:-[0-9]{1,3})?(?:-` + sizePart + `)?`)},
	{id: "RSA", form: form(`(?:id-)?(?:rsassa-pss|rsaes-oaep)|(?:rsassa|rsaes)-pkcs1(?:-v1_5)?|rsa-x931|rsaencryption`)},
	{id: "RSA", form: form(`rsa/(?:ecb|none)/(?:nopadding|pkcs1padding|oaeppadding|oaepwith` + hashPart + `andmgf1padding)`)},

	// Java's signature names that SignatureParts, which rates the hash, does not split.
	{id: "RSA", form: form(`(?:none|` + hashPart + `)withrsa(?:andmgf1)?`)},
	{id: "DSA", form: form(`(?:none|` + hashPart + `)withdsa(?:inp1363format)?`)},
	{id: "ECDSA", form: form(`(?:none|` + hashPart + `)withecdsa(?:inp1363format)?`)},

	{id: "DSA", form: form(`id-dsa|dsa(?:-` + sizePart + `)?(?:-` + hashPart + `)?`)},

	// Elliptic curves. EC is a key type that signs or agrees; both rest on the same problem.
	{id: "ECDSA", form: form(`ec(?:-` + curvePart + `)?|id-ecpublickey|ecdsa(?:-` + curvePart + `)?(?:-` + hashPart + `)?`)},
	{id: "ECDH", form: form(`ecdhe?(?:-` + curvePart + `)?|` + namedCurve)},
	{id: "X25519", form: form(`xdh`)},
	{id: "Ed25519", form: form(`eddsa|ed25519(?:ph|ctx)`)},
	{id: "Ed448", form: form(`ed448ph`)},

	// Finite-field Diffie-Hellman, and the RFC 7919 groups.
	{id: "DH", form: form(`dhe|diffie-?hellman|(?:dh|ffdhe?)-` + sizePart + `|ffdhe?(?:-ffdhe(?:2048|3072|4096|6144|8192))?|ffdhe(?:2048|3072|4096|6144|8192)`)},

	// AES at a size the standard defines, in an encryption or key-wrap mode. Its MAC modes are left
	// out, as HMAC is: the citations are about key search on the cipher.
	{id: "AES", form: form(`aes(?:-?(?:128|192|256))?(?:-(?:ecb|cbc|cfb(?:1|8|64|128)?|ofb|ctr|xts|cts|gcm|ccm|gcm-siv|kw|kwp)(?:-(?:pkcs5|pkcs7|nopadding))?(?:-[0-9]{1,3}){0,2})?`)},
	{id: "AES", form: form(`aes(?:_(?:128|192|256))?/(?:ecb|cbc|cfb(?:8|128)?|ofb|ctr|cts|gcm|ccm|kw|kwp)/(?:nopadding|pkcs5padding|pkcs7padding|iso10126padding)`)},
	{id: "ChaCha20-Poly1305", form: form(`chacha20[-_]?poly1305`)},

	{form: form(`sha-?(?:2-)?(256|384|512)`), idFrom: func(n string) string { return "SHA-" + n }},
	{form: form(`ml[-_]?kem[-_]?(512|768|1024)`), idFrom: func(n string) string { return "ML-KEM-" + n }},
	{form: form(`ml[-_]?dsa[-_]?(44|65|87)`), idFrom: func(n string) string { return "ML-DSA-" + n }},
}
