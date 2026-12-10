package store_test

import (
	"strings"
	"testing"
)

// RootSetChanges compares each host's own two latest active uploads that recorded
// certificates: an upload without certificates, a withdrawn upload and other hosts' uploads
// do not take part.
func TestRootSetChangesUsesEachHostsOwnLatestTwoCertificateUploads(t *testing.T) {
	s, _ := open(t)
	hostIDs := map[string]int64{}
	for _, name := range []string{"web-01", "web-02", "web-03"} {
		h, _, err := s.UpsertHostAsset(name)
		if err != nil {
			t.Fatal(err)
		}
		hostIDs[name] = h.ID
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := s.ExecForTest(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	root := `{"isCA":"true","selfSigned":"true"}`
	exec(`INSERT INTO entities (id, kind, key, name, attrs_json) VALUES
		(901, 'certificate', ?, 'CN=Root One', ?), (902, 'certificate', ?, 'CN=Root Two', ?),
		(903, 'certificate', ?, 'CN=Root Three', ?), (904, 'certificate', ?, 'CN=Root Four', ?),
		(905, 'certificate', ?, 'CN=Intermediate', '{"isCA":"true"}'), (906, 'algorithm', 'algo:aes-256-gcm', 'AES-256-GCM', '{}')`,
		"cert:"+fp('1'), root, "cert:"+fp('2'), root, "cert:"+fp('3'), root, "cert:"+fp('4'), root, "cert:"+fp('5'))
	type upload struct {
		id, ref  int
		host     string
		at       string
		status   string
		entities []int
	}
	for _, u := range []upload{
		{801, 1, "web-01", "2026-05-01T10:00:00Z", "active", []int{901, 902}},
		{802, 2, "web-01", "2026-05-02T10:00:00Z", "active", []int{901, 903, 905}},
		{803, 3, "web-01", "2026-05-03T10:00:00Z", "active", []int{906}},         // no certificates
		{804, 4, "web-01", "2026-05-04T10:00:00Z", "withdrawn", []int{901, 904}}, // withdrawn
		{805, 5, "web-02", "2026-05-01T11:00:00Z", "active", []int{901}},         // unchanged
		{806, 6, "web-02", "2026-05-05T11:00:00Z", "active", []int{901}},
		{807, 7, "web-03", "2026-05-06T11:00:00Z", "active", []int{902, 903, 904}}, // a single upload
	} {
		exec(`INSERT INTO sources (id, class, stream, ref_kind, ref_id, asset_id, received_at, observed_at, status)
			VALUES (?, 'collector', 'host', 'host_snapshot', ?, ?, ?, ?, ?)`, u.id, u.ref, hostIDs[u.host], u.at, u.at, u.status)
		for _, e := range u.entities {
			exec(`INSERT INTO observations (source_id, entity_id, relation, rung, class, method, quality, observed_at)
				VALUES (?, ?, 'holds', 'present', 0, 'x509.parse@1', 'parsed', ?)`, u.id, e, u.at)
		}
	}

	changes, err := s.RootSetChanges()
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 {
		t.Fatalf("%d root set changes, want 1 (web-01): %+v", len(changes), changes)
	}
	c := changes[0]
	if c.AssetID != hostIDs["web-01"] || c.AssetName != "web-01" {
		t.Errorf("change is for %d %q, want web-01", c.AssetID, c.AssetName)
	}
	if got := c.Previous.UTC().Format("2006-01-02"); got != "2026-05-01" {
		t.Errorf("previous upload %s, want 2026-05-01", got)
	}
	if got := c.Latest.UTC().Format("2006-01-02"); got != "2026-05-02" {
		t.Errorf("latest upload %s, want 2026-05-02 (the newer ones hold no certificates or are withdrawn)", got)
	}
	if strings.Join(c.Added, "|") != fp('3') || strings.Join(c.AddedName, "|") != "CN=Root Three" {
		t.Errorf("added %v %v, want Root Three", c.Added, c.AddedName)
	}
	if strings.Join(c.Removed, "|") != fp('2') || strings.Join(c.RemovedNames, "|") != "CN=Root Two" {
		t.Errorf("removed %v %v, want Root Two", c.Removed, c.RemovedNames)
	}
}
