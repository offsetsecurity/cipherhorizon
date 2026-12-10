package evidence

import (
	"fmt"
	"sort"
)

// Node is one thing on the host and every observation made about it.
type Node struct {
	Subject      Subject
	Observations []*Observation

	// What the merged Subject is worked out from, kept so that adding an
	// observation looks at that observation only (see merge).
	name  lead            // the lead among the observations that set a name
	attrs map[string]lead // per attribute, the lead among the observations that set it
}

// lead is, for one merged field of a node's subject, the strongest (quality rank,
// method) among the observations that set the field, and the one of those with
// the highest ID.
type lead struct {
	rank int
	obs  *Observation
}

// offer returns the lead once o, of quality rank r, is also seen setting the field.
func (l lead) offer(r int, o *Observation) lead {
	switch {
	case l.obs == nil:
		return lead{rank: r, obs: o}
	case r != l.rank:
		if r > l.rank {
			return lead{rank: r, obs: o}
		}
	case o.Method != l.obs.Method:
		if o.Method > l.obs.Method {
			return lead{rank: r, obs: o}
		}
	case o.ID > l.obs.ID:
		return lead{rank: r, obs: o}
	}
	return l
}

// Present returns the observed `present` observations of the node.
func (n *Node) Present() []*Observation {
	var out []*Observation
	for _, o := range n.Observations {
		if o.Origin == OriginObserved && o.Claim.Rung == RungPresent && o.Outcome == OutcomeObserved {
			out = append(out, o)
		}
	}
	return out
}

// Derived returns the derived observations of the node.
func (n *Node) Derived() []*Observation {
	var out []*Observation
	for _, o := range n.Observations {
		if o.Origin == OriginDerived {
			out = append(out, o)
		}
	}
	return out
}

// PresentQuality is the strongest method quality among the node's observed
// `present` observations, and whether there is one. It is what decides whether a
// capability may be derived: a name match alone is not enough (ADR-0002).
func (n *Node) PresentQuality() (Quality, bool) {
	best, found := QualityHeuristic, false
	for _, o := range n.Present() {
		q, err := QualityOf(*o)
		if err != nil {
			continue
		}
		if !found || q.rank() > best.rank() {
			best, found = q, true
		}
	}
	return best, found
}

// Graph holds the normalised evidence for one host: one Node per subject key,
// every observation kept (nothing is averaged), plus the coverage each sensor reported.
type Graph struct {
	Host     Host
	Coverage []Coverage

	nodes map[string]*Node
	byID  map[string]*Observation
}

// NewGraph returns an empty graph for host.
func NewGraph(host Host) *Graph {
	return &Graph{Host: host, nodes: map[string]*Node{}, byID: map[string]*Observation{}}
}

// Add validates o and inserts it. A derived observation's BasedOn must already be
// in the graph, and neither it nor its relations may be stronger than the
// weakest observation it rests on (the central rule). Adding an identical
// observation twice is a no-op.
func (g *Graph) Add(o Observation) error {
	if err := Validate(o); err != nil {
		return fmt.Errorf("observation %s (%s %s): %w", o.ID, o.Subject.Kind, o.Subject.Key, err)
	}
	if _, dup := g.byID[o.ID]; dup {
		return nil
	}
	if o.Origin == OriginDerived {
		weakest := MinClass()
		for _, id := range o.BasedOn {
			in, ok := g.byID[id]
			if !ok {
				return fmt.Errorf("derived observation %s rests on %s, which is not in the graph", o.ID, id)
			}
			weakest = MinClass(weakest, ClassOf(in.Claim))
		}
		if ClassOf(o.Claim) > weakest {
			return fmt.Errorf("derived observation %s claims %s but rests only on %s evidence", o.ID, ClassOf(o.Claim), weakest)
		}
		for i, r := range o.Relations {
			if ClassOf(r.Claim) > weakest {
				return fmt.Errorf("derived observation %s relation %d claims %s but rests only on %s evidence", o.ID, i, ClassOf(r.Claim), weakest)
			}
		}
	}

	cp := o
	g.byID[o.ID] = &cp
	n, ok := g.nodes[o.Subject.Key]
	if !ok {
		n = &Node{Subject: Subject{Kind: o.Subject.Kind, Key: o.Subject.Key}}
		g.nodes[o.Subject.Key] = n
	}
	// Keep the observations sorted by ID by inserting at the right place: a binary
	// search, not a sort of all of them on every insert.
	i := sort.Search(len(n.Observations), func(i int) bool { return n.Observations[i].ID > cp.ID })
	n.Observations = append(n.Observations, nil)
	copy(n.Observations[i+1:], n.Observations[i:])
	n.Observations[i] = &cp
	n.merge(&cp)
	return nil
}

// merge folds the observation just added, o, into the node's subject: attributes
// from the strongest-quality observation win, ties broken by method ID so the
// result is deterministic; among observations that tie on both, o wins, then the
// highest ID. Only o and the per-field leads are looked at, never the node's other
// observations, so the merge costs the same however many observations the node
// holds (an upload can put thousands on one certificate).
func (n *Node) merge(o *Observation) {
	q, _ := QualityOf(*o)
	r := q.rank()
	if o.Subject.Name != "" {
		n.name = n.name.offer(r, o)
	}
	for k := range o.Subject.Attrs {
		if n.attrs == nil {
			n.attrs = map[string]lead{}
		}
		n.attrs[k] = n.attrs[k].offer(r, o)
	}

	// from is the observation a field takes its value from: o if it sets the field
	// and ties the field's lead on quality and method, else the lead.
	from := func(l lead, oSets bool) *Observation {
		if oSets && r == l.rank && o.Method == l.obs.Method {
			return o
		}
		return l.obs
	}
	merged := Subject{Kind: n.Subject.Kind, Key: n.Subject.Key}
	if n.name.obs != nil {
		merged.Name = from(n.name, o.Subject.Name != "").Subject.Name
	}
	for k, l := range n.attrs {
		if merged.Attrs == nil {
			merged.Attrs = make(map[string]string, len(n.attrs))
		}
		_, oSets := o.Subject.Attrs[k]
		merged.Attrs[k] = from(l, oSets).Subject.Attrs[k]
	}
	n.Subject = merged
}

// AddBatch adds every observation and the coverage of a batch. It stops at the
// first invalid observation: a sensor that breaks the contract is a bug, not a
// partial result.
func (g *Graph) AddBatch(b Batch) error {
	for _, o := range b.Observations {
		if err := g.Add(o); err != nil {
			return err
		}
	}
	g.Coverage = append(g.Coverage, b.Coverage...)
	return nil
}

// Node returns the node with the given subject key.
func (g *Graph) Node(key string) (*Node, bool) {
	n, ok := g.nodes[key]
	return n, ok
}

// Nodes returns every node, sorted by key.
func (g *Graph) Nodes() []*Node {
	out := make([]*Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject.Key < out[j].Subject.Key })
	return out
}

// Observation returns an observation by ID.
func (g *Graph) Observation(id string) (*Observation, bool) {
	o, ok := g.byID[id]
	return o, ok
}

// Observations returns every observation, sorted by ID.
func (g *Graph) Observations() []*Observation {
	out := make([]*Observation, 0, len(g.byID))
	for _, o := range g.byID {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Check re-verifies the whole graph against the contract: every observation is
// valid, every derived fact's inputs exist, and nothing claims more than the
// weakest evidence it rests on. Graph.Add already enforces this as evidence is
// added; Check is the independent second look the projection makes before it
// writes anything, so a bug in either place cannot produce an over-claiming report.
func (g *Graph) Check() error {
	for _, o := range g.Observations() {
		if err := Validate(*o); err != nil {
			return fmt.Errorf("observation %s: %w", o.ID, err)
		}
		if o.Origin != OriginDerived {
			continue
		}
		weakest := MinClass()
		for _, id := range o.BasedOn {
			in, ok := g.byID[id]
			if !ok {
				return fmt.Errorf("derived observation %s rests on %s, which is not in the graph", o.ID, id)
			}
			weakest = MinClass(weakest, ClassOf(in.Claim))
		}
		if ClassOf(o.Claim) > weakest {
			return fmt.Errorf("derived observation %s claims %s but rests only on %s evidence", o.ID, ClassOf(o.Claim), weakest)
		}
		for i, r := range o.Relations {
			if ClassOf(r.Claim) > weakest {
				return fmt.Errorf("derived observation %s relation %d claims %s but rests only on %s evidence", o.ID, i, ClassOf(r.Claim), weakest)
			}
		}
	}
	return nil
}
