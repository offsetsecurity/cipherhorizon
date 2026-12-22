package algo

import "testing"

// Every spelling here is one a published source defines: the CycloneDX cryptography registry's
// patterns, the Java Security Standard Algorithm Names, WebCrypto, RFC 8017, RFC 8422 and the IANA
// TLS registries. The comments say which tool or source writes it.
func TestSpellings(t *testing.T) {
	for want, names := range map[string][]string{
		"RSA": {
			"RSA-2048", "RSA2048", "rsa_4096", // CBOMkit; key size only
			"RSA-PKCS1-1.5", "RSA-PKCS1-1.5-2048", "RSA-PKCS1-1.5-SHA-256", "RSA-PKCS1-1.5-SHA-256-2048", // registry
			"RSA-PKCS1-1.5-SHA512-2048", "RSA-PKCS1-1.5-SHA3-384", "RSA-X9.31-SHA-1-1024",
			"RSA-PSS", "RSA-PSS-SHA-256", "RSA-PSS-SHA-256-MGF1-32-3072", "RSA-PSS-4096",
			"RSA-OAEP", "RSA-OAEP-SHA-256", "RSA-OAEP-SHA-256-MGF1-2048",
			"RSASSA-PSS", "RSASSA-PKCS1", "RSAES-PKCS1", "RSAES-OAEP", "RSA-X931", // registry families
			"RSASSA-PKCS1-v1_5", "RSAES-PKCS1-v1_5", // RFC 8017, WebCrypto
			"rsaEncryption", "id-RSASSA-PSS", "id-RSAES-OAEP", // RFC 8017 ASN.1 names
			"RSA/ECB/PKCS1Padding", "RSA/ECB/NoPadding", "RSA/None/OAEPPadding", // Java
			"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
			"SHA256withRSA", "SHA1withRSA", "MD5withRSA", "SHA512/256withRSA", "SHA3-224withRSA", "NONEwithRSA", // Java
			"SHA256withRSAandMGF1", "sha256WithRSAEncryption", "SHA256-RSA", "RSA-SHA256", // Java, RFC 8017, Go, CBOM-Lens
		},
		"DSA": {
			"DSA-2048", "DSA-2048-SHA-256", "DSA-SHA-384", "SHA256withDSA", "NONEwithDSA",
			"SHA256withDSAinP1363Format", "dsa-with-SHA1", "id-dsa",
		},
		"ECDSA": {
			"EC", "EC-secp256r1", "EC-secp521r1", "id-ecPublicKey", // CBOMkit, Java, RFC 5480
			"ECDSA-secp256r1", "ECDSA-secp384r1-SHA3-512", "ECDSA-SHA-256", "ECDSA-P-256", "ECDSA-P256", "ECDSA-brainpoolP256r1",
			"SHA256withECDSA", "SHA512withECDSA", "NONEwithECDSA", "SHA384withECDSAinP1363Format", "ecdsa-with-SHA256",
		},
		"ECDH": {
			"ECDHE", "ECDH-secp256r1", "ECDH-secp521r1", "ECDHE-P-384", "ECDH-Curve25519",
			"secp256r1", "secp521r1", "sect571k1", "brainpoolP384r1", // TLS supported groups
		},
		"DH":     {"FFDH", "FFDHE", "FFDHE-ffdhe2048", "ffdhe3072", "FFDH-2048", "DHE", "DH-2048", "DiffieHellman", "Diffie-Hellman"},
		"X25519": {"XDH"},
		"Ed25519": {
			"EdDSA", "Ed25519ph", "Ed25519ctx",
		},
		"Ed448": {"Ed448ph"},
		"AES": {
			"AES-128", "AES-256", "AES256", "AES256-GCM", "AES128-CBC", "AES-GCM", "AES-CBC", "AES-256-ECB", "AES-256-XTS",
			"AES-128-GCM-128-12", "AES-256-CBC-PKCS7", "AES-CBC-PKCS5", "AES-128-CFB8", "AES-256-GCM-SIV", "AES-192-KWP",
			"AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "AES_256/GCM/NoPadding",
		},
		"SHA-256":           {"SHA256", "SHA2-256", "sha-2-256"},
		"SHA-384":           {"SHA384", "SHA2-384"},
		"SHA-512":           {"SHA512", "SHA2-512"},
		"ChaCha20-Poly1305": {"ChaCha20Poly1305", "CHACHA20_POLY1305"},
		"ML-KEM-512":        {"MLKEM512"}, "ML-KEM-768": {"MLKEM768", "ML_KEM_768"}, "ML-KEM-1024": {"MLKEM1024"},
		"ML-DSA-44": {"mldsa44"}, "ML-DSA-65": {"MLDSA65"}, "ML-DSA-87": {"ML_DSA_87"},
	} {
		for _, n := range names {
			if got, ok := Spelling(n); !ok || got != want {
				t.Errorf("Spelling(%q) = %q, %v; want %q", n, got, ok, want)
			}
		}
	}
}

// A name is understood whole or not at all: something that only contains or resembles a known name,
// a combination of two algorithms, or a parameter the algorithm does not have, is not a spelling.
func TestNotASpelling(t *testing.T) {
	for _, n := range []string{
		"", "rsa-ish", "RSAEngine", "my RSA-2048", "RSA-2048 key", "RSA-2048\n", "RSA-KEM", "RSA-12", "RSA-PSS-FOO", "RSA/ECB/FooPadding",
		"SHA256withFoo", "FOOwithRSA", "TLS_RSA_WITH_AES_128_GCM_SHA256", "ECIES", "EC-ish", "ECDSA-secp256", "ECDSA-foo-SHA-256", "ECDH-P-999",
		"AES-512", "AES-256-FOO", "AES-128-CBC-HMAC-SHA1", "AES-256-CMAC", "AES-256-GMAC", "CMAC-AES", "AES/FOO/NoPadding", "AESWrapEngine",
		"SHA-224", "SHA224", "SHA-512/256", "SHA512/256", "SHA512/224", "SHA-1", "SHA3-256", "SHA", "SHA256Digest",
		"HMAC-SHA256", "HmacSHA256", "PBKDF2WithHmacSHA256", "PBES2-AES-256-CBC", "ChaCha20", "XChaCha20-Poly1305",
		// Hybrids and composites must never resolve to one of their parts.
		"RSA-2048-ML-KEM-768", "MLDSA65-RSA3072-PSS-SHA512", "id-MLDSA44-ECDSA-P256-SHA256", "X25519Kyber768Draft00",
		"SecP256r1MLKEM512", "MLKEM512X25519", "ECDH-P-256+ML-KEM-768", "ECDSA-ML-DSA-65", "secp256r1mlkem768", "X-Wing",
		// Pre-standard and modified algorithms are not the standard ones.
		"Kyber768", "Dilithium3", "HashML-DSA-65", "ML-KEM-999", "ML-DSA-65-SHA-512",
	} {
		if got, ok := Spelling(n); ok {
			t.Errorf("Spelling(%q) = %q; want no match", n, got)
		}
	}
}

// Every ID Spelling can return is in the catalogue, and no spelling pulls a catalogue algorithm to
// a different family.
func TestSpellingAgreesWithTheCatalogue(t *testing.T) {
	for _, s := range spellings {
		if s.id != "" {
			MustGet(s.id)
		}
	}
	for _, a := range All() {
		id, ok := Spelling(a.ID)
		if !ok || id == a.ID {
			continue
		}
		if got, want := ClassOfPrimitive(MustGet(id).Primitive).Class, ClassOfPrimitive(a.Primitive).Class; got != want {
			t.Errorf("Spelling(%q) = %q, which is %s, not %s", a.ID, id, got, want)
		}
	}
}
