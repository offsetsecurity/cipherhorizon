package estate_test

import (
	"strconv"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/offsetsecurity/cipherhorizon/internal/estate"
)

// importedCertBOM is a third-party CBOM holding one certificate whose public key, a separate
// component, states the given size in bits.
func importedCertBOM(keyBits int) *cdx.BOM {
	fp := strings.Repeat("ab", 32)
	return &cdx.BOM{Components: &[]cdx.Component{
		{
			Type: cdx.ComponentTypeCryptographicAsset, Name: "example.test", BOMRef: "cert/sha256:" + fp,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{
					SubjectName: "CN=example.test", IssuerName: "CN=Test CA", SubjectPublicKeyRef: "key-1",
				},
			},
		},
		{
			Type: cdx.ComponentTypeCryptographicAsset, Name: "RSA public key", BOMRef: "key-1",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
				RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{Size: &keyBits},
			},
		},
	}}
}

// The key size an import states reaches the certificate, and a size no real key has (from a
// broken or hostile document) is left out rather than recorded or allowed to break the import.
func TestImportedCertificateKeySize(t *testing.T) {
	for _, tc := range []struct {
		bits int
		want string
	}{
		{2048, "2048"},
		{0, ""},
		{-4096, ""},
		{100000, ""},
		{1_000_000_000_000, ""},
	} {
		t.Run(strconv.Itoa(tc.bits), func(t *testing.T) {
			res := estate.FromImportedCBOM(importedCertBOM(tc.bits), estate.ImportHost)
			var got []string
			for _, o := range res.Observations {
				if o.Entity.Kind == estate.KindCertificate {
					got = append(got, o.Entity.Attrs["keyBits"])
				}
			}
			if len(got) != 1 {
				t.Fatalf("certificate observations = %d, want 1 (%+v)", len(got), res)
			}
			if got[0] != tc.want {
				t.Errorf("keyBits = %q, want %q", got[0], tc.want)
			}
		})
	}
}
