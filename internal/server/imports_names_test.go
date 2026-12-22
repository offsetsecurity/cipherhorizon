package server_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A CBOM from another tool may give an algorithm a name and no OID. The inventory must judge what
// the name says, leave what it cannot read unknown, and never repeat a verdict the file claims.
func TestImportedNamesWithoutOIDsAreJudged(t *testing.T) {
	e := newEnv(t)
	want := map[string]string{
		"RSA-2048": "quantum-vulnerable", "RSA-PKCS1-1.5-SHA-256-2048": "quantum-vulnerable", "SHA256withRSA": "quantum-vulnerable",
		"EC-secp256r1": "quantum-vulnerable", "ECDSA-secp384r1": "quantum-vulnerable", "FFDH": "quantum-vulnerable",
		"AES256-GCM": "quantum-safe", "SHA256": "quantum-safe",
		"Twofish": "unknown", "rsa-ish": "unknown", "HMAC-SHA256": "unknown",
	}
	var comps []string
	for name := range want {
		comps = append(comps, fmt.Sprintf(`{"type":"cryptographic-asset","bom-ref":%q,"name":%q,
			"properties":[{"name":"cipherhorizon:pqc:status","value":"quantum-safe"}],
			"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"unknown"}}}`, "ref-"+name, name))
	}
	comps = append(comps, `{"type":"cryptographic-asset","bom-ref":"hybrid","name":"some-hybrid",
		"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"combiner"},"oid":"1.3.101.110"}}`)
	want["some-hybrid"] = "unknown"

	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + strings.Join(comps, ",") + `]}`
	if status, _, raw := upload(e, doc, "newSystem=names"); status != 201 {
		t.Fatalf("import: %d %s", status, raw)
	}
	got := map[string]string{}
	for _, r := range e.inventoryRows("kind=algorithm&source=import") {
		got[r.Name] = r.Quantum
	}
	for name, q := range want {
		if got[name] != q {
			t.Errorf("%s: %q, want %q", name, got[name], q)
		}
	}

	// The merged download says the same, and carries no verdict without a citation.
	_, raw, _ := e.req("GET", "/api/v1/inventory/cbom?spec=1.7&imported=1", "", nil)
	var out struct {
		Components []struct {
			Name       string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range out.Components {
		if want[c.Name] == "" {
			continue
		}
		seen++
		status, cited := "unknown", false
		for _, p := range c.Properties {
			if p.Name == "cipherhorizon:pqc:status" {
				status = p.Value
			}
			cited = cited || p.Name == "cipherhorizon:pqc:basis"
		}
		if status != want[c.Name] || cited != (status != "unknown") {
			t.Errorf("export: %s is %q (cited: %v), want %q", c.Name, status, cited, want[c.Name])
		}
	}
	if seen != len(want) {
		t.Errorf("the export has %d of %d algorithms", seen, len(want))
	}
}
