package evidence

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// fullMerge is the subject a node must have once last is added to the observations
// prev it already holds, worked out from all of them: the earlier observations in ID
// order and last after them, stably sorted weakest quality first and then by method,
// with each one's name and attributes applied in that order.
func fullMerge(kind, key string, prev []*Observation, last *Observation) Subject {
	obs := append([]*Observation(nil), prev...)
	sort.Slice(obs, func(i, j int) bool { return obs[i].ID < obs[j].ID })
	obs = append(obs, last)
	sort.SliceStable(obs, func(i, j int) bool {
		qi, _ := QualityOf(*obs[i])
		qj, _ := QualityOf(*obs[j])
		if qi.rank() != qj.rank() {
			return qi.rank() < qj.rank()
		}
		return obs[i].Method < obs[j].Method
	})
	merged := Subject{Kind: kind, Key: key}
	for _, o := range obs {
		if o.Subject.Name != "" {
			merged.Name = o.Subject.Name
		}
		for k, v := range o.Subject.Attrs {
			if merged.Attrs == nil {
				merged.Attrs = map[string]string{}
			}
			merged.Attrs[k] = v
		}
	}
	return merged
}

// mergePool is a set of observations of one artefact that tie in every way the merge
// can tie: equal quality from different methods, equal quality and method with
// different values, a lowered quality, no name, no attributes and an empty map.
func mergePool(t *testing.T) []Observation {
	t.Helper()
	methods := []struct {
		id    string
		lower bool
	}{{MethodFSWalkName, false}, {MethodPEVersion, false}, {MethodPEImports, false}, {MethodPEVersion, true}}
	names := []string{"", "a", "b"}
	attrSets := []map[string]string{
		nil,
		{},
		{"fileVersion": "1.0"},
		{"fileVersion": "2.0", "productName": "P"},
		{"productName": "Q", "path": "x/y"},
		{"path": "x/z", "arch": "amd64", "fileVersion": "3.0"},
	}
	var pool []Observation
	for i := 0; i < 48; i++ {
		m := methods[i%len(methods)]
		o := Observation{
			Stream: StreamHost, Origin: OriginObserved,
			Subject: Subject{Kind: KindArtefact, Key: "file:x", Name: names[i%len(names)], Attrs: attrSets[(i/2)%len(attrSets)]},
			Claim:   Claim{Rung: RungPresent}, Outcome: OutcomeObserved,
			Method: m.id, Source: Source{Kind: "file", Location: fmt.Sprintf("d/%d", i)}, Privilege: "user",
		}
		if m.lower {
			o.Downgrade = &QualityLowered{To: QualityHeuristic, Reason: "test"}
		}
		Finish(&o)
		if err := Validate(o); err != nil {
			t.Fatalf("pool observation %d: %v", i, err)
		}
		pool = append(pool, o)
	}
	return pool
}

// Adding observations one at a time must leave the node exactly as a merge over all
// of its observations would, whatever the order they arrive in, and keep them sorted
// by ID. Re-adding one already there changes nothing.
func TestGraphMergeMatchesAFullMergeInAnyOrder(t *testing.T) {
	pool := mergePool(t)
	for seed := int64(0); seed < 200; seed++ {
		rng := rand.New(rand.NewSource(seed))
		order := rng.Perm(len(pool))
		for i := 0; i < 10; i++ { // some repeats
			order = append(order, order[rng.Intn(len(pool))])
		}
		g := NewGraph(Host{})
		var held []*Observation
		seen := map[string]bool{}
		want := Subject{}
		for step, idx := range order {
			o := pool[idx]
			if err := g.Add(o); err != nil {
				t.Fatal(err)
			}
			if !seen[o.ID] {
				want = fullMerge(KindArtefact, "file:x", held, &o)
				held = append(held, &o)
				seen[o.ID] = true
			}
			n, _ := g.Node("file:x")
			if !reflect.DeepEqual(n.Subject, want) {
				t.Fatalf("seed %d step %d: subject = %+v, want %+v", seed, step, n.Subject, want)
			}
			if len(n.Observations) != len(held) {
				t.Fatalf("seed %d step %d: %d observations, want %d", seed, step, len(n.Observations), len(held))
			}
			for i := 1; i < len(n.Observations); i++ {
				if n.Observations[i-1].ID >= n.Observations[i].ID {
					t.Fatalf("seed %d step %d: observations not sorted by ID at %d", seed, step, i)
				}
			}
		}
	}
}

// An uploaded facts file can name one certificate at 20,000 paths, and every copy is
// an observation of the same node. Adding them must not cost time that grows with the
// square of their number.
func TestGraphAddManyObservationsOfOneSubject(t *testing.T) {
	const count = 20000
	sha := strings.Repeat("ab", 32)
	key := CertificateKey(sha)
	obs := make([]Observation, count)
	for i := range obs {
		obs[i] = Observation{
			Stream: StreamHost, Origin: OriginObserved,
			Subject: Subject{Kind: KindCertificate, Key: key, Name: "CN=test", Attrs: map[string]string{"sha256": sha, "subject": "CN=test"}},
			Claim:   Claim{Rung: RungPresent}, Outcome: OutcomeObserved,
			Method: MethodCertFile, Source: Source{Kind: "file", Location: fmt.Sprintf("etc/ssl/certs/c%05d.pem", i)}, Privilege: "user",
		}
		Finish(&obs[i])
	}

	g := NewGraph(Host{})
	start := time.Now()
	for _, o := range obs {
		if err := g.Add(o); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	t.Logf("%d observations of one certificate added in %s", count, elapsed.Round(time.Millisecond))

	n, ok := g.Node(key)
	if !ok || len(n.Observations) != count {
		t.Fatalf("node holds %d observations, want %d", len(n.Observations), count)
	}
	if !sort.SliceIsSorted(n.Observations, func(i, j int) bool { return n.Observations[i].ID < n.Observations[j].ID }) {
		t.Error("observations are not sorted by ID")
	}
	if n.Subject.Name != "CN=test" || n.Subject.Attrs["sha256"] != sha {
		t.Errorf("merged subject = %+v", n.Subject)
	}
	if elapsed > 10*time.Second {
		t.Errorf("adding %d observations of one subject took %s", count, elapsed)
	}
}
