package graph

import (
	"maps"
	"slices"
	"sync"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Facet is one scope's observation of one thing, as built.
type Facet struct {
	Key   FacetKey
	Class Class
	Kind  contract.Kind
	Form  string
	Ref   bool
	// Label is Atlas-internal and cleaned.
	Label      string
	LabelFlags contract.CleanFlags
	Attrs      map[string]string
	Status     contract.Status
	HasStatus  bool
	Claims     []Claim
	State      ItemState
	Seen       contract.Time
	StaleSince contract.Time
	// Entity is the index of the facet's entity.
	Entity int32
	// Trusted is facet.trusted(): own or declared. It drives status,
	// holdable and every view projection.
	Trusted bool
	// Core says the facet supplies the entity's label, attributes and,
	// when Authoritative, its status.
	Core          bool
	Authoritative bool
	// Suspended says a confirm for this peer facet is suspended because its
	// claim changed.
	Suspended bool
}

// Evidence is one reason a facet edge exists. Scope is the trust scope the
// transport gave (never a payload label).
type Evidence struct {
	Scope      string
	Confidence contract.Confidence
	// Claimed is a peer's own confidence, display only.
	Claimed    contract.Confidence
	HasClaimed bool
	Reason     string
	Need       contract.Need
	Seen       contract.Time
	StaleSince contract.Time
}

// FacetEdge is a dependency edge between two facets of one scope (declared
// edges join any two), with its derived values (design 1.6; peer edges are
// inferred at most).
type FacetEdge struct {
	From, To   int32
	Rel        contract.Rel
	Evidence   []Evidence
	Confidence contract.Confidence
	Need       contract.Need
	Stale      bool
}

// Join is one identity join of an entity's join tree: a two-way identity
// step at its confidence (design 7.1). Rule and the key say what backs it.
type Join struct {
	A, B       int32
	Rule       Rule
	Class      ClaimClass
	Value      string
	KeyScope   string
	Confidence contract.Confidence
}

// Entity is one thing, merged from its facets (design 4.5).
type Entity struct {
	ID   contract.ID
	Kind contract.Kind
	Form string
	// Label is Atlas-internal: never in a contract shape, ID, event, metric
	// or log line.
	Label      string
	Attrs      map[string]string
	Status     contract.Status
	Seen       contract.Time
	StaleSince contract.Time
	// Anchor is the index of the entity's anchor facet; impact seeds start
	// there and an entity's result is its anchor's.
	Anchor int32
	// Facets and Core are sorted facet indexes.
	Facets []int32
	Core   []int32
	// Joins is the entity's join tree.
	Joins []Join
	// Identity is the weakest join in the tree (observed for one facet).
	Identity contract.Confidence
}

// EntityEdge is a facet edge mapped to entities, identical triples merged
// with their evidence de-duplicated by (scope, reason).
type EntityEdge struct {
	From, To   int32
	Rel        contract.Rel
	Evidence   []Evidence
	Confidence contract.Confidence
	Need       contract.Need
	Stale      bool
}

// Conflict is derived state, recomputed every build (design 4.3). Its ID
// is keyed by its code and facets, so any change in them changes it.
type Conflict struct {
	ID     contract.ID
	Code   string
	Facets []FacetKey
	// Accepted says an accept-conflict decision silences it.
	Accepted bool
	// Counts is set on conflict.many only: the listed-out conflicts by code.
	Counts map[string]int
}

// Suggestion is a possible join for the admin, never a union (design 4.2
// step 6, 3.4). For a peer match A is the peer facet.
type Suggestion struct {
	A, B  FacetKey
	Code  string
	Class ClaimClass
}

// Suggestion codes.
const (
	SuggestPossible = "possible-match"
	SuggestPeer     = "peer-match"
)

// SourceSummary is one scope's state in the graph.
type SourceSummary struct {
	Scope string
	Class Class
	State ScopeState
	Items int
}

// ResolveState says what an ID names now.
type ResolveState uint8

// Resolve states.
const (
	ResolveNone ResolveState = iota
	ResolveLive
	ResolveAlias
	ResolveGone
)

// Graph is the immutable result of a build: entities and facets sorted
// with int32 indexes, forward and reverse adjacency in CSR arrays for
// facet and entity edges, per-entity join trees, and the ID maps. Accessors
// that return slices of indexes return views into the graph that callers
// must not modify; accessors that return structs return copies.
type Graph struct {
	facets   []Facet
	edges    []FacetEdge
	entities []Entity
	eedges   []EntityEdge

	fwdStart, fwd   []int32 // facet -> outgoing facet edge indexes
	revStart, rev   []int32 // facet -> incoming facet edge indexes
	efwdStart, efwd []int32 // entity -> outgoing entity edge indexes
	erevStart, erev []int32 // entity -> incoming entity edge indexes
	jStart, jAdj    []int32 // facet -> indexes into joins
	joins           []Join  // every entity's tree joins, by entity

	byID    map[contract.ID]int32
	byKey   map[FacetKey]int32
	aliases map[contract.ID]contract.ID
	tombs   map[contract.ID]contract.Time

	conflicts       []Conflict
	peerConflicts   []Conflict
	suggestions     []Suggestion
	peerSuggestions []Suggestion
	sources         []SourceSummary
	assignment      *Assignment

	// hashOnce guards hash. The canonical encoding itself is not kept: at
	// the 7.6 scale it is about 16 MiB per graph, and the store holds two
	// graphs during a swap (A1Q-4); Canonical encodes again.
	hashOnce sync.Once
	hash     [32]byte
}

// NumFacets returns the number of facets.
func (g *Graph) NumFacets() int { return len(g.facets) }

// Facet returns a copy of facet i.
func (g *Graph) Facet(i int) Facet {
	f := g.facets[i]
	f.Attrs = maps.Clone(f.Attrs)
	f.Claims = slices.Clone(f.Claims)
	return f
}

// FacetIndex returns the index of the facet with key k.
func (g *Graph) FacetIndex(k FacetKey) (int, bool) {
	i, ok := g.byKey[k]
	return int(i), ok
}

// FacetEntity returns the entity index of facet i.
func (g *Graph) FacetEntity(i int) int { return int(g.facets[i].Entity) }

// FacetTrusted reports whether facet i is own or declared.
func (g *Graph) FacetTrusted(i int) bool { return g.facets[i].Trusted }

// FacetStale reports whether facet i is not Live.
func (g *Graph) FacetStale(i int) bool { return g.facets[i].State != StateLive }

// FacetClass returns facet i's scope class.
func (g *Graph) FacetClass(i int) Class { return g.facets[i].Class }

// NumEdges returns the number of facet edges.
func (g *Graph) NumEdges() int { return len(g.edges) }

// Edge returns a copy of facet edge i.
func (g *Graph) Edge(i int) FacetEdge {
	e := g.edges[i]
	e.Evidence = slices.Clone(e.Evidence)
	return e
}

// EdgeEnds returns facet edge i's ends and relation.
func (g *Graph) EdgeEnds(i int) (from, to int, rel contract.Rel) {
	e := &g.edges[i]
	return int(e.From), int(e.To), e.Rel
}

// EdgeDerived returns facet edge i's derived confidence, need and
// staleness.
func (g *Graph) EdgeDerived(i int) (contract.Confidence, contract.Need, bool) {
	e := &g.edges[i]
	return e.Confidence, e.Need, e.Stale
}

// EdgeTrusted reports whether facet edge i has fresh trusted evidence of
// confidence observed or declared (what the hold pass may use).
func (g *Graph) EdgeTrusted(i int) bool {
	for _, ev := range g.edges[i].Evidence {
		if ev.StaleSince.IsZero() && ev.Confidence >= contract.ConfidenceDeclared && !isPeerScope(ev.Scope) {
			return true
		}
	}
	return false
}

// Out returns the indexes of facet f's outgoing edges (f is their from).
func (g *Graph) Out(f int) []int32 { return g.fwd[g.fwdStart[f]:g.fwdStart[f+1]] }

// In returns the indexes of facet f's incoming edges (f is their to).
func (g *Graph) In(f int) []int32 { return g.rev[g.revStart[f]:g.revStart[f+1]] }

// JoinsOf returns the indexes (for Join) of the tree joins at facet f.
func (g *Graph) JoinsOf(f int) []int32 { return g.jAdj[g.jStart[f]:g.jStart[f+1]] }

// Join returns tree join i.
func (g *Graph) Join(i int) Join { return g.joins[i] }

// NumJoins returns the number of tree joins.
func (g *Graph) NumJoins() int { return len(g.joins) }

// NumEntities returns the number of entities.
func (g *Graph) NumEntities() int { return len(g.entities) }

// EntityAt returns a copy of entity i.
func (g *Graph) EntityAt(i int) Entity {
	e := g.entities[i]
	e.Attrs = maps.Clone(e.Attrs)
	e.Facets, e.Core, e.Joins = slices.Clone(e.Facets), slices.Clone(e.Core), slices.Clone(e.Joins)
	return e
}

// EntityIndex returns the index of the live entity id.
func (g *Graph) EntityIndex(id contract.ID) (int, bool) {
	i, ok := g.byID[id]
	return int(i), ok
}

// Entity returns a copy of the live entity id.
func (g *Graph) Entity(id contract.ID) (Entity, bool) {
	i, ok := g.byID[id]
	if !ok {
		return Entity{}, false
	}
	return g.EntityAt(int(i)), true
}

// EntityAnchor returns entity i's anchor facet index.
func (g *Graph) EntityAnchor(i int) int { return int(g.entities[i].Anchor) }

// Resolve says what an ID names now: a live entity; an alias, with the
// current entity's ID (views answer with "current" set); a tombstone, with
// the time it went; or nothing.
func (g *Graph) Resolve(id contract.ID) (contract.ID, ResolveState, contract.Time) {
	if _, ok := g.byID[id]; ok {
		return id, ResolveLive, contract.Time{}
	}
	if t, ok := g.aliases[id]; ok {
		if _, live := g.byID[t]; live {
			return t, ResolveAlias, contract.Time{}
		}
		if gone, ok := g.tombs[t]; ok {
			return t, ResolveGone, gone
		}
		return "", ResolveNone, contract.Time{}
	}
	if gone, ok := g.tombs[id]; ok {
		return id, ResolveGone, gone
	}
	return "", ResolveNone, contract.Time{}
}

// NumEntityEdges returns the number of entity edges.
func (g *Graph) NumEntityEdges() int { return len(g.eedges) }

// EntityEdge returns a copy of entity edge i.
func (g *Graph) EntityEdge(i int) EntityEdge {
	e := g.eedges[i]
	e.Evidence = slices.Clone(e.Evidence)
	return e
}

// EntityOut returns the indexes of entity e's outgoing entity edges.
func (g *Graph) EntityOut(e int) []int32 { return g.efwd[g.efwdStart[e]:g.efwdStart[e+1]] }

// EntityIn returns the indexes of entity e's incoming entity edges.
func (g *Graph) EntityIn(e int) []int32 { return g.erev[g.erevStart[e]:g.erevStart[e+1]] }

// Conflicts returns Atlas's own conflicts: at most MaxConflicts, then one
// conflict.many with counts by code.
func (g *Graph) Conflicts() []Conflict { return cloneConflicts(g.conflicts) }

// PeerConflicts returns the peer conflicts (conflict.peer,
// conflict.peer-claim-changed, and any other conflict over a peer facet,
// such as a peer facet's conflict.key-flood), capped per peer scope and kept
// apart from the own list so a peer can never push real conflicts out (H2,
// A1S-8).
func (g *Graph) PeerConflicts() []Conflict { return cloneConflicts(g.peerConflicts) }

// Suggestions returns Atlas's own possible matches (at most MaxSuggestions).
func (g *Graph) Suggestions() []Suggestion { return slices.Clone(g.suggestions) }

// PeerSuggestions returns the peer matches (at most MaxPeerSuggestions per
// peer scope).
func (g *Graph) PeerSuggestions() []Suggestion { return slices.Clone(g.peerSuggestions) }

// Sources returns the scopes' states.
func (g *Graph) Sources() []SourceSummary { return slices.Clone(g.sources) }

// Assignment returns a copy of the assignment this graph's IDs come from.
func (g *Graph) Assignment() *Assignment {
	a := g.assignment.Apply(Delta{})
	for i := range a.Live {
		a.Live[i].Members = slices.Clone(a.Live[i].Members) // never shared with the graph (A1G-13)
	}
	return a
}

// Hash returns the SHA-256 of the graph's canonical encoding (the journal's
// end-record hash, design 5.3).
func (g *Graph) Hash() [32]byte {
	g.hashOnce.Do(g.encode)
	return g.hash
}

// Canonical returns the graph's canonical encoding (Atlas-internal),
// encoded again at each call (the graph keeps only its hash).
func (g *Graph) Canonical() []byte {
	return g.canonical()
}

// canonical is the canonical encoding. The writer only fails on values the
// build never makes; an empty encoding still hashes deterministically.
func (g *Graph) canonical() []byte {
	b, err := canonicalGraph(g)
	if err != nil {
		return nil
	}
	return b
}

func (g *Graph) encode() {
	g.hash = hashGraph(g)
}

func cloneConflicts(cs []Conflict) []Conflict {
	out := make([]Conflict, len(cs))
	for i, c := range cs {
		c.Facets = slices.Clone(c.Facets)
		c.Counts = maps.Clone(c.Counts)
		out[i] = c
	}
	return out
}

func isPeerScope(s string) bool { return len(s) > 5 && s[:5] == "peer." }

// mergeable reports whether a merge of these facets could hold: one kind,
// no two non-ref facets of one scope, no peer facet (facets not in the
// graph are not checked).
func (g *Graph) mergeable(fs []FacetKey) bool {
	var idx []int
	for _, k := range fs {
		if i, ok := g.byKey[k]; ok {
			idx = append(idx, int(i))
		}
	}
	for x := 0; x < len(idx); x++ {
		fx := &g.facets[idx[x]]
		if fx.Class == ClassPeer {
			return false
		}
		for y := x + 1; y < len(idx); y++ {
			fy := &g.facets[idx[y]]
			if fx.Kind != fy.Kind || !fx.Ref && !fy.Ref && fx.Key.Scope == fy.Key.Scope {
				return false
			}
		}
	}
	return true
}

// confirmable reports whether a confirm could join this peer facet and
// target: a peer service onto an own service or container.
func (g *Graph) confirmable(peer, target FacetKey) bool {
	pi, ok1 := g.byKey[peer]
	ti, ok2 := g.byKey[target]
	if !ok1 || !ok2 {
		return true
	}
	p, t := &g.facets[pi], &g.facets[ti]
	return p.Class == ClassPeer && p.Kind == contract.KindService && t.Class != ClassPeer &&
		(t.Kind == contract.KindService || t.Kind == contract.KindContainer)
}
