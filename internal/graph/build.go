package graph

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Graph caps (design 5.2, documented defaults).
const (
	MaxEntities = 20000
	MaxEdges    = 100000
	MaxFacets   = 50000
	// MaxConflicts is the most own conflicts listed; beyond it one
	// conflict.many carries counts by code.
	MaxConflicts = 1000
	// MaxSuggestions is the most own suggestions listed.
	MaxSuggestions = 200
	// MaxPeerSuggestions is the most suggestions (and, apart, peer
	// conflicts) listed per peer scope; beyond it one summary count.
	MaxPeerSuggestions = 50
)

// Peer budgets (A1G-6, H2): peer facets, edges and peer-only entities count
// against these caps, never against MaxFacets, MaxEdges and MaxEntities, so
// peer data can never make Atlas's own commits fail over a cap. Each peer
// scope's section is capped by its policy (graph v1: 2,000 facets and 8,000
// edges, counting every item that is not Tombstoned, Stale and Missing ones
// included: Ingest refuses an outcome that would grow it past that, A1S-1),
// and the store keeps at most MaxPeerScopes peer scopes, so a store can
// never reach these, and one peer can never use up another's share.
const (
	MaxPeerScopes   = 8
	MaxPeerFacets   = MaxPeerScopes * 2000
	MaxPeerEdges    = MaxPeerScopes * 8000
	MaxPeerEntities = MaxPeerFacets
)

// Inputs is everything Build reads (design 4.2): the sections, the
// decisions, the previous assignment, the ID key and T, the commit time
// recorded in the journal. Build reads no clock: every time it uses is T.
type Inputs struct {
	Sections   []*Section
	Decisions  *Decisions
	Assignment *Assignment
	Key        IDKey
	T          contract.Time
}

// Report counts what a build did and refused: codes and counts only.
type Report struct {
	Facets, Entities, Edges, EntityEdges int
	// SelfLoops counts entity edges dropped because a merge made them
	// self-loops.
	SelfLoops int
	// Dangling counts item edges whose target is not in the live graph.
	Dangling int
	// NonIdentifying counts key values claimed by more than MaxClaimants
	// facets.
	NonIdentifying int
	// Conflicts counts own conflicts by code, before the list cap.
	Conflicts map[string]int
	// PeerConflicts counts peer conflicts by peer scope, before the cap.
	PeerConflicts map[string]int
	// SuggestionsOverflow counts own suggestions beyond MaxSuggestions.
	SuggestionsOverflow int
	// PeerSuggestionsOverflow counts peer suggestions beyond the cap, by
	// peer scope.
	PeerSuggestionsOverflow map[string]int
	// PeerDiag counts key values claimed by two or more facets of one peer
	// scope (peer-internal duplicates), by peer scope: diagnostics, never
	// conflicts.
	PeerDiag map[string]int
}

// Build errors; they carry no input.
var (
	ErrBuildInput = errors.New("graph: bad build input")
	ErrBuildLimit = errors.New("graph: over-limit")
)

// bfacet is a facet during the build.
type bfacet struct {
	key           FacetKey
	scope         Scope
	kind          contract.Kind
	form          string
	ref           bool
	peer          bool
	trusted       bool
	live          bool
	state         ItemState
	label         string
	labelFlags    contract.CleanFlags
	attrs         map[string]string
	status        contract.Status
	hasStatus     bool
	claims        []Claim
	keyFlood      bool
	seen          contract.Time
	staleSince    contract.Time
	phase         int
	authoritative bool
	keys          []keyClaim
	// raw holds, for a facet that is not Live, its claims' strengths
	// before the stale weakening, by claim index; nil otherwise.
	raw []Strength
}

type keyClaim struct {
	k keyID
	s Strength
	// raw is the claim's strength before a Stale facet's IP claims were
	// weakened (equal to s otherwise): R3 and R4's conflict-only pass reads
	// it (A1M-3).
	raw Strength
}

// builder holds one build's state.
type builder struct {
	in      Inputs
	f       []bfacet
	byKey   map[FacetKey]int
	parent  []int
	members [][]int
	joins   []join
	cannot  map[[2]int]string

	claimants     map[keyID][]claimant
	peerClaimants map[keyID][]claimant
	keyList       []keyID
	offending     map[keyID]bool
	ignores       []Decision
	nets          []firstPartyNet

	conflicts     map[contract.ID]Conflict
	peerConflicts map[contract.ID]Conflict
	suspended     map[int]bool
	confirmed     map[int]bool
	report        Report

	edges []bedge
	// stubSecs maps a scope string to its section, for the sections that
	// hold stubs: stubOf searches a section's own sorted stubs, so a build
	// never copies one (R13C-P-1).
	stubSecs map[string]*Section
}

// bedge is a facet edge during the build.
type bedge struct {
	from, to int
	rel      contract.Rel
	ev       []Evidence
}

// Build is the pure merge (design 4.2): Build(Inputs) gives the immutable
// Graph, the assignment delta and a Report. It reads no clock, no
// randomness and no files: identical inputs give byte-identical results,
// whatever the order of sections, items, claims or decisions. A section's
// stubs must be sorted by native key with none repeated, as Ingest and the
// section decoder leave them (ErrBuildInput otherwise). Any error, or
// a failed confinement check, means no graph: the caller keeps the
// previous one and writes nothing.
func Build(in Inputs) (*Graph, Delta, Report, error) { return build(in, nil) }

// builtHook, when set, sees every graph a build returns (a test hook: the
// package's tests check each graph's hash writer against the former one).
var builtHook func(*Graph)

// build is Build. phase, when set (only by tests, to compare the tiers with
// a reference), sees the builder before each merge phase runs.
func build(in Inputs, phase func(b *builder, p int)) (*Graph, Delta, Report, error) {
	if in.Key.IsZero() || in.T.IsZero() {
		return nil, Delta{}, Report{}, ErrBuildInput
	}
	b := &builder{in: in, byKey: map[FacetKey]int{}, cannot: map[[2]int]string{},
		claimants: map[keyID][]claimant{}, peerClaimants: map[keyID][]claimant{}, offending: map[keyID]bool{},
		conflicts: map[contract.ID]Conflict{}, peerConflicts: map[contract.ID]Conflict{},
		suspended: map[int]bool{}, confirmed: map[int]bool{}}
	b.report.Conflicts = map[string]int{}
	b.report.PeerConflicts = map[string]int{}
	b.report.PeerSuggestionsOverflow = map[string]int{}
	b.report.PeerDiag = map[string]int{}
	decisions := in.Decisions.List()
	if err := b.collect(decisions); err != nil {
		return nil, Delta{}, Report{}, err
	}
	var merges, confirms []Decision
	for _, d := range decisions {
		switch d.Kind {
		case DecideSplit:
			for _, l := range d.Left {
				for _, r := range d.Right {
					li, ok1 := b.byKey[l]
					ri, ok2 := b.byKey[r]
					if ok1 && ok2 {
						b.cannot[pairOf(li, ri)] = ConflictSplit
					}
				}
			}
		case DecideReject:
			pi, ok1 := b.byKey[d.Peer]
			ti, ok2 := b.byKey[d.Target]
			if ok1 && ok2 {
				b.cannot[pairOf(pi, ti)] = ConflictSplit
			}
		case DecideMerge:
			merges = append(merges, d)
		case DecideConfirm:
			confirms = append(confirms, d)
		case DecideIgnoreKey:
			b.ignores = append(b.ignores, d)
		}
	}
	for i := range b.f {
		if b.f[i].keyFlood {
			b.conflict(ConflictKeyFlood, []int{i})
		}
	}
	// Steps 2 to 5: must-links, then the phases (networks first, so network
	// scopes resolve before addresses are compared).
	b.applyMerges(merges)
	b.keyList = b.computeKeys(false)
	b.markOffending(b.keyList)
	if phase != nil {
		phase(b, 0)
	}
	b.runPhase(0)
	b.collectNets()
	netKeys := b.computeKeys(true)
	b.markOffending(netKeys)
	b.keyList = append(b.keyList, netKeys...)
	slices.SortFunc(b.keyList, compareKeyID)
	b.keyList = slices.CompactFunc(b.keyList, func(x, y keyID) bool { return x == y })
	for p := 1; p < phases; p++ {
		if phase != nil {
			phase(b, p)
		}
		b.runPhase(p)
	}
	b.peerDiagnostics()
	if err := b.collectEdges(decisions); err != nil {
		return nil, Delta{}, Report{}, err
	}
	// Step 7, then the suggestions over the final unions.
	b.applyConfirms(confirms)
	sugg, peerSugg := b.suggestions()
	g, next, err := b.assemble(sugg, peerSugg)
	if err != nil {
		return nil, Delta{}, Report{}, err
	}
	prev := in.Assignment
	if prev == nil {
		prev = &Assignment{}
	}
	if err := checkConfinement(g, decisions); err != nil {
		return nil, Delta{}, Report{}, err
	}
	if builtHook != nil {
		builtHook(g)
	}
	return g, diffAssignment(prev, next), b.report, nil
}

// collect gathers the facets of every section (Live, Stale and Missing, not
// Tombstoned) and the declared facets, sorted by facet key.
func (b *builder) collect(decisions []Decision) error {
	seen := map[string]bool{}
	peerScopes := 0
	n := len(decisions) // declared entities are at most one each
	for _, s := range b.in.Sections {
		if s != nil {
			n += len(s.Items)
		}
	}
	b.f = make([]bfacet, 0, n)
	for _, s := range b.in.Sections {
		if s == nil || s.Scope.IsZero() || s.Scope.class == ClassDeclared || seen[s.Scope.String()] {
			return ErrBuildInput
		}
		seen[s.Scope.String()] = true
		if s.Scope.class == ClassPeer {
			peerScopes++
		}
		// A section's stubs are sorted by native key with none repeated,
		// as the section decoder and Ingest leave them: stubOf searches
		// them in place (R13C-P-1).
		for i := 1; i < len(s.Stubs); i++ {
			if s.Stubs[i-1].Native >= s.Stubs[i].Native {
				return ErrBuildInput
			}
		}
		if len(s.Stubs) > 0 {
			if b.stubSecs == nil {
				b.stubSecs = map[string]*Section{}
			}
			b.stubSecs[s.Scope.String()] = s
		}
		for i := range s.Items {
			it := &s.Items[i]
			if it.State() == StateTombstoned {
				continue
			}
			f := bfacet{key: FacetKey{Scope: s.Scope.String(), Native: it.Native}, scope: s.Scope, kind: it.Kind,
				form: it.Form, ref: it.Ref, peer: s.Scope.class == ClassPeer, trusted: s.Scope.trusted(),
				live: it.State() == StateLive, state: it.State(), label: it.Label, labelFlags: it.LabelFlags,
				attrs: maps.Clone(it.Attrs), status: it.Status, hasStatus: it.HasStatus, keyFlood: it.KeyFlood,
				seen: it.Seen, staleSince: it.StaleSince}
			f.claims = slices.Clone(it.Claims)
			if !f.live && !f.peer {
				f.raw = make([]Strength, len(f.claims))
				for j := range f.claims {
					f.raw[j] = f.claims[j].Strength
				}
			}
			for j := range f.claims {
				if f.peer || (!f.live && f.claims[j].Class == ClassIP) {
					f.claims[j].Strength = Weak // any IP of a stale facet; every peer claim
				}
			}
			if kr, ok := s.Scope.kindRule(it.Kind); ok && s.Scope.class == ClassOwn && !it.Ref {
				f.authoritative = kr.Authoritative
			}
			b.f = append(b.f, f)
		}
	}
	for _, d := range decisions {
		if d.Kind != DecideDeclareEntity {
			continue
		}
		e := d.Entity
		b.f = append(b.f, bfacet{key: declaredKey(d.ID), scope: DeclaredScope(), kind: e.Kind, form: e.Form,
			trusted: true, live: true, label: e.Label, attrs: maps.Clone(e.Attrs), status: contract.StatusUnknown,
			seen: d.Created})
	}
	peerFacets := 0
	for i := range b.f {
		if b.f[i].peer {
			peerFacets++
		}
	}
	if len(b.f)-peerFacets > MaxFacets || peerFacets > MaxPeerFacets || peerScopes > MaxPeerScopes {
		return ErrBuildLimit
	}
	slices.SortFunc(b.f, func(x, y bfacet) int { return compareFacetKey(x.key, y.key) })
	b.parent = make([]int, len(b.f))
	b.members = make([][]int, len(b.f))
	one := make([]int, len(b.f)) // each facet's own one-member window, capped: a union copies it out
	for i := range b.f {
		b.byKey[b.f[i].key] = i
		b.parent[i] = i
		one[i] = i
		b.members[i] = one[i : i+1 : i+1]
		b.f[i].phase = phaseOf(b.f[i].kind, b.f[i].form)
	}
	return nil
}

// stubOf returns the stub on facet key k, or nil: a binary search in the
// stubs of k's own section (sorted by native key, collect checks), so a
// lookup costs O(log stubs) and allocates nothing (R13C-P-1).
func (b *builder) stubOf(k FacetKey) *Stub {
	s := b.stubSecs[k.Scope]
	if s == nil {
		return nil
	}
	i, ok := slices.BinarySearchFunc(s.Stubs, k.Native, func(st Stub, n string) int { return strings.Compare(st.Native, n) })
	if !ok {
		return nil
	}
	return &s.Stubs[i]
}

// collectEdges gathers the facet edges: each item's own edges (intra-scope)
// and the declared edges, merging evidence of identical triples, and
// leaves them sorted by (from, rel, to).
//
// Facet indexes stand for facet keys (b.byKey is one to one), so a triple
// is its indexes and rel. Every edge is first listed with its one item of
// evidence, a one-element window of one shared array, capped so a second
// item copies it out; a stable sort then brings identical triples together
// in input order, and each run merges into its first edge with its evidence
// in input order, as a map from triple to edge gave (P-1 of the 968d738
// performance check).
func (b *builder) collectEdges(decisions []Decision) error {
	n := 0
	for _, s := range b.in.Sections {
		for i := range s.Items {
			n += len(s.Items[i].Edges)
		}
	}
	for _, d := range decisions {
		if d.Kind == DecideDeclareEdge {
			n++
		}
	}
	all := make([]bedge, 0, n)
	first := make([]Evidence, 0, n)
	add := func(from, to int, rel contract.Rel, ev Evidence) {
		first = append(first, ev)
		all = append(all, bedge{from: from, to: to, rel: rel, ev: first[len(first)-1 : len(first) : len(first)]})
	}
	for _, s := range b.in.Sections {
		for i := range s.Items {
			it := &s.Items[i]
			if it.State() == StateTombstoned {
				continue
			}
			from := b.byKey[FacetKey{Scope: s.Scope.String(), Native: it.Native}]
			for _, e := range it.Edges {
				to, ok := b.byKey[FacetKey{Scope: s.Scope.String(), Native: e.To}]
				if !ok || to == from {
					b.report.Dangling++
					continue
				}
				ev := Evidence{Scope: s.Scope.String(), Confidence: contract.ConfidenceObserved, Reason: e.Reason,
					Need: e.Need, Seen: e.Seen, StaleSince: e.StaleSince}
				if s.Scope.class == ClassPeer {
					ev.Confidence, ev.Claimed, ev.HasClaimed = contract.ConfidenceInferred, e.Claimed, e.HasClaimed
				}
				if ev.StaleSince.IsZero() && it.State() != StateLive {
					ev.StaleSince = it.StaleSince
				}
				add(from, to, e.Rel, ev)
			}
		}
	}
	for _, d := range decisions {
		if d.Kind != DecideDeclareEdge {
			continue
		}
		from, ok1 := b.byKey[d.Edge.From]
		to, ok2 := b.byKey[d.Edge.To]
		if !ok1 || !ok2 || from == to || b.f[from].peer || b.f[to].peer {
			continue // dormant, or naming a peer facet (refused at Add)
		}
		add(from, to, d.Edge.Rel, Evidence{Scope: declaredName, Confidence: contract.ConfidenceDeclared,
			Reason: "decision.declare-edge", Need: d.Edge.Need, Seen: d.Created})
	}
	all = sortByFrom(all, len(b.f), func(e bedge) int { return e.from }, compareRelTo)
	b.edges = all[:0]
	for _, e := range all {
		if k := len(b.edges) - 1; k >= 0 && b.edges[k].from == e.from && b.edges[k].rel == e.rel && b.edges[k].to == e.to {
			b.edges[k].ev = append(b.edges[k].ev, e.ev...)
			continue
		}
		b.edges = append(b.edges, e)
	}
	peerEdges := 0
	for _, e := range b.edges {
		if b.f[e.from].peer {
			peerEdges++
		}
	}
	if len(b.edges)-peerEdges > MaxEdges || peerEdges > MaxPeerEdges {
		return ErrBuildLimit
	}
	return nil
}

// peerDiagnostics counts peer-internal duplicates: a key value claimed by
// two or more facets of one peer scope. They never raise a conflict.
func (b *builder) peerDiagnostics() {
	for _, cs := range b.peerClaimants {
		byScope := map[string]int{}
		for _, c := range cs {
			byScope[b.f[c.f].key.Scope]++
		}
		for s, n := range byScope {
			if n > 1 {
				b.report.PeerDiag[s]++
			}
		}
	}
}

// suggestions lists possible joins, never unions (design 4.2 step 6, 3.4):
// own facets of one kind in different entities that share a name, an IP,
// or any key both claim only weakly; and peer facets that share a key with
// own services or containers. A peer match with one target entity is a
// suggestion, with several a conflict.peer; a target that is a proxy
// listener (the to of a served-by edge) is never suggested (BRAI-11).
func (b *builder) suggestions() ([]Suggestion, []Suggestion) {
	type pairKey [2]int
	done := map[pairKey]bool{}
	var own []Suggestion
	for _, k := range b.keyList {
		if b.offending[k] {
			continue
		}
		cs := b.claimants[k]
		if len(cs) < 2 || len(cs) > MaxClaimants {
			continue
		}
		for x := 0; x < len(cs); x++ {
			for y := x + 1; y < len(cs); y++ {
				fx, fy := cs[x].f, cs[y].f
				if b.f[fx].ref || b.f[fy].ref || b.find(fx) == b.find(fy) {
					continue
				}
				if !(k.class == ClassIP || k.class.name() || cs[x].s == Weak && cs[y].s == Weak) {
					continue
				}
				if _, bad := b.cannotLink(fx, fy); bad {
					continue
				}
				pk := pairKey{min(fx, fy), max(fx, fy)}
				if done[pk] {
					continue
				}
				done[pk] = true
				own = append(own, Suggestion{A: b.f[pk[0]].key, B: b.f[pk[1]].key, Code: SuggestPossible, Class: k.class})
			}
		}
	}
	slices.SortFunc(own, compareSuggestion)
	if len(own) > MaxSuggestions {
		b.report.SuggestionsOverflow = len(own) - MaxSuggestions
		own = own[:MaxSuggestions]
	}
	proxied := map[int]bool{}
	for _, e := range b.edges {
		if e.rel == contract.RelServedBy {
			proxied[e.to] = true
		}
	}
	perScope := map[string][]Suggestion{}
	var peerOrder []int
	for i := range b.f {
		if b.f[i].peer && b.f[i].kind == contract.KindService && !b.confirmed[i] {
			peerOrder = append(peerOrder, i)
		}
	}
	for _, p := range peerOrder {
		targets := map[int][]int{} // target root -> matching facets
		var classOf ClaimClass
		for _, kc := range b.f[p].keys {
			for _, c := range b.claimants[kc.k] {
				t := &b.f[c.f]
				if t.ref || (t.kind != contract.KindService && t.kind != contract.KindContainer) || proxied[c.f] {
					continue
				}
				if _, rej := b.cannot[pairOf(p, c.f)]; rej {
					continue
				}
				r := b.find(c.f)
				if !slices.Contains(targets[r], c.f) {
					targets[r] = append(targets[r], c.f)
					if classOf == classNone {
						classOf = kc.k.class
					}
				}
			}
		}
		scope := b.f[p].key.Scope
		switch {
		case len(targets) == 1:
			for _, fs := range targets {
				slices.Sort(fs)
				perScope[scope] = append(perScope[scope], Suggestion{A: b.f[p].key, B: b.f[fs[0]].key, Code: SuggestPeer, Class: classOf})
			}
		case len(targets) > 1:
			fs := []int{p}
			for _, t := range targets {
				fs = append(fs, t...)
			}
			b.conflict(ConflictPeer, fs)
		}
	}
	var peer []Suggestion
	scopes := slices.Sorted(maps.Keys(perScope))
	for _, s := range scopes {
		list := perScope[s]
		slices.SortFunc(list, compareSuggestion)
		if len(list) > MaxPeerSuggestions {
			b.report.PeerSuggestionsOverflow[s] = len(list) - MaxPeerSuggestions
			list = list[:MaxPeerSuggestions]
		}
		peer = append(peer, list...)
	}
	return own, peer
}

func compareSuggestion(x, y Suggestion) int {
	return cmp.Or(strings.Compare(x.Code, y.Code), compareFacetKey(x.A, y.A), compareFacetKey(x.B, y.B))
}

// assemble derives the entities, assigns IDs and builds the immutable graph.
func (b *builder) assemble(sugg, peerSugg []Suggestion) (*Graph, *Assignment, error) {
	byRoot := map[int][]int{}
	for i := range b.f {
		r := b.find(i)
		byRoot[r] = append(byRoot[r], i)
	}
	roots := slices.Sorted(maps.Keys(byRoot))
	peerOnly := 0
	for _, r := range roots {
		if !slices.ContainsFunc(byRoot[r], func(f int) bool { return !b.f[f].peer }) {
			peerOnly++
		}
	}
	if len(roots)-peerOnly > MaxEntities || peerOnly > MaxPeerEntities {
		return nil, nil, ErrBuildLimit
	}
	joinsBy := map[int][]join{}
	for _, j := range b.joins {
		r := b.find(j.a)
		joinsBy[r] = append(joinsBy[r], j)
	}
	type ent struct {
		fs     []int
		anchor int
		tree   []join
		core   []int
		d      derived
	}
	ents := make([]ent, len(roots))
	cs := make([]cluster, len(roots))
	for i, r := range roots {
		fs := byRoot[r]
		slices.Sort(fs)
		e := ent{fs: fs, anchor: b.anchorOf(fs)}
		e.tree = b.joinTree(fs, joinsBy[r])
		e.core = b.coreOf(e.anchor, e.tree)
		e.d = b.derive(fs, e.anchor, e.core)
		ents[i] = e
		keys := make([]FacetKey, len(fs))
		ranks := make([]uint8, len(fs))
		var uids map[FacetKey][]string
		for j, f := range fs {
			keys[j] = b.f[f].key
			switch {
			case b.f[f].peer:
				ranks[j] = classPeer
			case b.f[f].ref:
				ranks[j] = classRef
			}
			if u := uidValues(b.f[f].claims); len(u) > 0 {
				if uids == nil {
					uids = map[FacetKey][]string{}
				}
				uids[keys[j]] = u
			}
		}
		cs[i] = cluster{members: keys, anchor: b.f[e.anchor].key, rank: ranks, uids: uids}
		// An anchor on a stub's key whose uids disagree is another thing
		// than the one the stub remembers (R1112-N-2). Ingest never leaves
		// an item on a stub's key; this holds for any input.
		if st := b.stubOf(cs[i].anchor); st != nil && uidChanged(st.UIDs, b.f[e.anchor].claims) {
			cs[i].noTomb = true
		}
	}
	ids, next, err := assign(cs, b.in.Assignment, b.in.Key, b.in.T)
	if err != nil {
		return nil, nil, err
	}
	// Entities sorted by ID; facets keep key order.
	order := make([]int, len(ents))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(x, y int) int { return strings.Compare(string(ids[x]), string(ids[y])) })
	g := &Graph{byID: make(map[contract.ID]int32, len(ents)), byKey: make(map[FacetKey]int32, len(b.f)), aliases: map[contract.ID]contract.ID{},
		tombs: map[contract.ID]contract.Time{}, assignment: next}
	g.facets = make([]Facet, len(b.f))
	for i := range b.f {
		f := &b.f[i]
		g.facets[i] = Facet{Key: f.key, Class: f.scope.class, Kind: f.kind, Form: f.form, Ref: f.ref, Label: f.label,
			LabelFlags: f.labelFlags, Attrs: f.attrs, Status: f.status, HasStatus: f.hasStatus, Claims: f.claims,
			State: f.state, Seen: f.seen, StaleSince: f.staleSince, Trusted: f.trusted,
			Authoritative: f.authoritative, Suspended: b.suspended[i]}
		g.byKey[f.key] = int32(i)
	}
	g.entities = make([]Entity, 0, len(order))
	for ei, oi := range order {
		e := ents[oi]
		ent := Entity{ID: ids[oi], Kind: e.d.kind, Form: e.d.form, Label: e.d.label, Attrs: e.d.attrs,
			Status: e.d.status, Seen: e.d.seen, StaleSince: e.d.staleSince, Anchor: int32(e.anchor),
			Identity: contract.ConfidenceObserved}
		ent.Facets = make([]int32, 0, len(e.fs))
		for _, f := range e.fs {
			ent.Facets = append(ent.Facets, int32(f))
			g.facets[f].Entity = int32(ei)
		}
		if len(e.core) > 0 {
			ent.Core = make([]int32, 0, len(e.core))
		}
		for _, f := range e.core {
			ent.Core = append(ent.Core, int32(f))
			g.facets[f].Core = true
		}
		if len(e.tree) > 0 {
			ent.Joins = make([]Join, 0, len(e.tree))
		}
		for _, j := range e.tree {
			ent.Joins = append(ent.Joins, Join{A: int32(j.a), B: int32(j.b), Rule: j.rule, Class: j.key.class,
				Value: j.key.value, KeyScope: j.key.kscope, Confidence: j.conf})
			if j.conf < ent.Identity {
				ent.Identity = j.conf
			}
		}
		g.entities = append(g.entities, ent)
		g.byID[ent.ID] = int32(ei)
	}
	g.authoritativeOnlyCore()
	for _, a := range next.Aliases {
		g.aliases[a.ID] = a.Target
	}
	for _, tb := range next.Tombs {
		g.tombs[tb.ID] = tb.Gone
	}
	b.buildEdges(g)
	b.cycles(g)
	g.conflicts, g.peerConflicts = b.finishConflicts()
	g.suggestions, g.peerSuggestions = sugg, peerSugg
	for _, s := range b.in.Sections {
		n := 0
		for i := range s.Items {
			if s.Items[i].State() != StateTombstoned {
				n++
			}
		}
		g.sources = append(g.sources, SourceSummary{Scope: s.Scope.String(), Class: s.Scope.class, State: s.State, Items: n})
	}
	slices.SortFunc(g.sources, func(x, y SourceSummary) int { return strings.Compare(x.Scope, y.Scope) })
	g.index()
	b.report.Facets, b.report.Entities, b.report.Edges, b.report.EntityEdges = len(g.facets), len(g.entities), len(g.edges), len(g.eedges)
	return g, next, nil
}

// authoritativeOnlyCore clears Authoritative on facets that are not core:
// only authoritative core facets carry status.
func (g *Graph) authoritativeOnlyCore() {
	for i := range g.facets {
		if !g.facets[i].Core {
			g.facets[i].Authoritative = false
		}
	}
}

// buildEdges makes the facet edges with their derived values, then the
// entity edges: identical triples merged, evidence de-duplicated by (scope,
// reason) keeping the best, self-loops a merge created dropped and counted.
//
// collectEdges left the builder's edges sorted by (from, rel, to).
func (b *builder) buildEdges(g *Graph) {
	type ekey struct {
		from, to int32
		rel      contract.Rel
	}
	// The builder's edges are not read after this, so their evidence is
	// deduplicated in place. An entity edge made from one facet edge shares
	// that edge's evidence (capped, so nothing appends into it) and derived
	// values: dedupEvidence is idempotent. Only an entity edge that merged
	// two or more facet edges is deduplicated and derived again.
	eidx := make(map[ekey]int, len(b.edges))
	g.edges = make([]FacetEdge, 0, len(b.edges))
	g.eedges = make([]EntityEdge, 0, len(b.edges))
	merged := make([]bool, 0, len(b.edges))
	var buf []contract.Evidence
	for i := range b.edges {
		e := &b.edges[i]
		ev := dedupEvidence(e.ev)
		ev = ev[:len(ev):len(ev)]
		fe := FacetEdge{From: int32(e.from), To: int32(e.to), Rel: e.rel, Evidence: ev}
		fe.Confidence, fe.Need, fe.Stale = deriveEdgeBuf(&buf, e.rel, ev)
		g.edges = append(g.edges, fe)
		ef, et := g.facets[e.from].Entity, g.facets[e.to].Entity
		if ef == et {
			b.report.SelfLoops++
			continue
		}
		k := ekey{ef, et, e.rel}
		if j, ok := eidx[k]; ok {
			merged[j] = true
			g.eedges[j].Evidence = append(g.eedges[j].Evidence, ev...)
			continue
		}
		eidx[k] = len(g.eedges)
		g.eedges = append(g.eedges, EntityEdge{From: ef, To: et, Rel: e.rel, Evidence: ev, Confidence: fe.Confidence,
			Need: fe.Need, Stale: fe.Stale})
		merged = append(merged, false)
	}
	for j := range g.eedges {
		if !merged[j] {
			continue
		}
		e := &g.eedges[j]
		e.Evidence = dedupEvidence(e.Evidence)
		e.Confidence, e.Need, e.Stale = deriveEdgeBuf(&buf, e.Rel, e.Evidence)
	}
	// Sorted by (from ID, rel, to ID): entities are sorted by their unique
	// IDs, so entity indexes compare as the IDs do. The sorted copy is
	// exactly sized, so the graph keeps no unused tail.
	g.eedges = sortByFrom(g.eedges, len(g.entities), func(e EntityEdge) int { return int(e.From) }, func(x, y EntityEdge) int {
		return cmp.Or(strings.Compare(string(x.Rel), string(y.Rel)), cmp.Compare(x.To, y.To))
	})
}

func compareRelTo(x, y bedge) int {
	return cmp.Or(strings.Compare(string(x.rel), string(y.rel)), cmp.Compare(x.to, y.to))
}

// sortByFrom returns a new slice of es stably sorted by from(e), then by
// rest within each from: a counting sort on the from index (0 to n-1), then
// a stable sort of each run. It is the order one stable sort by (from,
// rest) gives, without moving each large element O(log E) times (P-1 of
// the 968d738 performance check).
func sortByFrom[E any](es []E, n int, from func(E) int, rest func(x, y E) int) []E {
	start := make([]int, n+1)
	for i := range es {
		start[from(es[i])+1]++
	}
	for v := 0; v < n; v++ {
		start[v+1] += start[v]
	}
	out := make([]E, len(es))
	pos := slices.Clone(start[:n])
	for i := range es {
		v := from(es[i])
		out[pos[v]] = es[i]
		pos[v]++
	}
	for v := 0; v < n; v++ {
		if run := out[start[v]:start[v+1]]; len(run) > 1 {
			slices.SortStableFunc(run, rest)
		}
	}
	return out
}

// dedupEvidence sorts evidence (own and declared before peer, so peer
// evidence can never push Atlas's own out of the cap; then fresh first,
// strongest first, scope and reason), keeps one item per (scope, reason)
// and at most contract.MaxEvidence. It sorts in's array in place and returns
// a prefix of it: callers pass evidence they own. One item is returned as
// is (nothing to sort or drop), and a short list is deduplicated by a scan
// instead of a set (P-1 of the 968d738 performance check).
func dedupEvidence(in []Evidence) []Evidence {
	if len(in) <= 1 {
		return in
	}
	out := in
	slices.SortFunc(out, func(x, y Evidence) int {
		if xp, yp := isPeerScope(x.Scope), isPeerScope(y.Scope); xp != yp {
			if xp {
				return 1
			}
			return -1
		}
		xs, ys := !x.StaleSince.IsZero(), !y.StaleSince.IsZero()
		if xs != ys {
			if xs {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(y.Confidence, x.Confidence), strings.Compare(x.Scope, y.Scope),
			strings.Compare(x.Reason, y.Reason), cmp.Compare(x.Seen.Unix(), y.Seen.Unix()))
	})
	kept := out[:0]
	if len(out) <= dedupScan {
		for _, e := range out {
			if !slices.ContainsFunc(kept, func(k Evidence) bool { return k.Scope == e.Scope && k.Reason == e.Reason }) {
				kept = append(kept, e)
			}
		}
	} else {
		seen := make(map[[2]string]bool, len(out))
		for _, e := range out {
			k := [2]string{e.Scope, e.Reason}
			if seen[k] {
				continue
			}
			seen[k] = true
			kept = append(kept, e)
		}
	}
	if len(kept) > contract.MaxEvidence {
		kept = kept[:contract.MaxEvidence]
	}
	slices.SortFunc(kept, func(x, y Evidence) int {
		return cmp.Or(strings.Compare(x.Scope, y.Scope), strings.Compare(x.Reason, y.Reason))
	})
	return kept
}

// dedupScan is the longest evidence list dedupEvidence scans without a set.
const dedupScan = 32

// deriveEdge applies design 1.6 to an edge's evidence.
func deriveEdge(rel contract.Rel, ev []Evidence) (contract.Confidence, contract.Need, bool) {
	var buf []contract.Evidence
	return deriveEdgeBuf(&buf, rel, ev)
}

// deriveEdgeBuf is deriveEdge with a scratch list the caller keeps across
// calls (Derive keeps nothing of it).
func deriveEdgeBuf(buf *[]contract.Evidence, rel contract.Rel, ev []Evidence) (contract.Confidence, contract.Need, bool) {
	ce := contract.Edge{Rel: rel, Evidence: (*buf)[:0]}
	for _, e := range ev {
		ce.Evidence = append(ce.Evidence, contract.Evidence{Scope: e.Scope, Confidence: e.Confidence, Reason: e.Reason,
			Need: e.Need, Seen: e.Seen, StaleSince: e.StaleSince})
	}
	*buf = ce.Evidence
	return ce.Derive()
}

// cycles raises conflict.cycle for strongly connected components over
// runs-on and stored-on (edges kept), and conflict.sinkless for a
// connected-via component with no sink (SECU-9).
func (b *builder) cycles(g *Graph) {
	n := len(g.entities)
	adj := make([][]int, n)
	for _, e := range g.eedges {
		if e.Rel == contract.RelRunsOn || e.Rel == contract.RelStoredOn {
			adj[e.From] = append(adj[e.From], int(e.To))
		}
	}
	for _, scc := range tarjan(adj) {
		if len(scc) < 2 {
			continue
		}
		var fs []int
		for _, e := range scc {
			fs = append(fs, b.facetIndex(g, e))
		}
		b.conflict(ConflictCycle, fs)
	}
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	out := make([]int, n)
	in := make([]bool, n)
	for _, e := range g.eedges {
		if e.Rel != contract.RelConnectedVia {
			continue
		}
		out[e.From]++
		in[e.From], in[e.To] = true, true
		x, y := find(int(e.From)), find(int(e.To))
		if x != y {
			parent[max(x, y)] = min(x, y)
		}
	}
	comps := map[int][]int{}
	for i := 0; i < n; i++ {
		if in[i] {
			comps[find(i)] = append(comps[find(i)], i)
		}
	}
	for _, r := range slices.Sorted(maps.Keys(comps)) {
		sink := false
		for _, e := range comps[r] {
			sink = sink || out[e] == 0
		}
		if !sink {
			var fs []int
			for _, e := range comps[r] {
				fs = append(fs, b.facetIndex(g, e))
			}
			b.conflict(ConflictSinkless, fs)
		}
	}
}

func (b *builder) facetIndex(g *Graph, e int) int { return int(g.entities[e].Anchor) }

// tarjan returns the strongly connected components of a graph.
func tarjan(adj [][]int) [][]int {
	n := len(adj)
	index, low := make([]int, n), make([]int, n)
	on := make([]bool, n)
	for i := range index {
		index[i] = -1
	}
	var stack []int
	var out [][]int
	next := 0
	type frame struct{ v, i int }
	for s := 0; s < n; s++ {
		if index[s] >= 0 {
			continue
		}
		work := []frame{{s, 0}}
		index[s], low[s] = next, next
		next++
		stack = append(stack, s)
		on[s] = true
		for len(work) > 0 {
			top := &work[len(work)-1]
			if top.i < len(adj[top.v]) {
				w := adj[top.v][top.i]
				top.i++
				if index[w] < 0 {
					index[w], low[w] = next, next
					next++
					stack = append(stack, w)
					on[w] = true
					work = append(work, frame{w, 0})
				} else if on[w] {
					low[top.v] = min(low[top.v], index[w])
				}
				continue
			}
			v := top.v
			work = work[:len(work)-1]
			if len(work) > 0 {
				low[work[len(work)-1].v] = min(low[work[len(work)-1].v], low[v])
			}
			if low[v] == index[v] {
				var comp []int
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					on[w] = false
					comp = append(comp, w)
					if w == v {
						break
					}
				}
				slices.Sort(comp)
				out = append(out, comp)
			}
		}
	}
	return out
}

// finishConflicts sorts the conflicts, marks accepted ones, caps the own
// list at MaxConflicts (then one conflict.many with counts by code) and the
// peer list at MaxPeerSuggestions per peer scope. A conflict over facets of
// several peers is counted in each of those peers' lists, against each
// one's cap, and listed while any of them has room (C-075, set 2): it never
// rides on the first peer's cap alone.
func (b *builder) finishConflicts() ([]Conflict, []Conflict) {
	accepted := map[contract.ID]bool{}
	for _, d := range b.in.Decisions.List() {
		if d.Kind == DecideAcceptConflict {
			accepted[d.Conflict] = true
		}
	}
	sortC := func(m map[contract.ID]Conflict) []Conflict {
		out := make([]Conflict, 0, len(m))
		for _, c := range m {
			c.Accepted = accepted[c.ID]
			out = append(out, c)
		}
		slices.SortFunc(out, func(x, y Conflict) int {
			return cmp.Or(strings.Compare(x.Code, y.Code), strings.Compare(string(x.ID), string(y.ID)))
		})
		return out
	}
	own := sortC(b.conflicts)
	for _, c := range own {
		b.report.Conflicts[c.Code]++
	}
	if len(own) > MaxConflicts {
		rest := own[MaxConflicts:]
		counts := map[string]int{}
		for _, c := range rest {
			counts[c.Code]++
		}
		own = append(own[:MaxConflicts:MaxConflicts], Conflict{ID: b.in.Key.Conflict(ConflictMany, nil), Code: ConflictMany, Counts: counts})
	}
	peerAll := sortC(b.peerConflicts)
	perScope := map[string]int{}
	var peer []Conflict
	for _, c := range peerAll {
		var scopes []string
		for _, f := range c.Facets {
			if f.peer() && !slices.Contains(scopes, f.Scope) {
				scopes = append(scopes, f.Scope)
			}
		}
		listed := false
		for _, s := range scopes {
			b.report.PeerConflicts[s]++
			if perScope[s] < MaxPeerSuggestions {
				perScope[s]++
				listed = true
			}
		}
		if listed {
			peer = append(peer, c)
		}
	}
	return own, peer
}

// index builds the CSR adjacency arrays.
func (g *Graph) index() {
	nf, ne := len(g.facets), len(g.entities)
	g.fwdStart, g.fwd = csr(nf, len(g.edges), func(i int) int { return int(g.edges[i].From) })
	g.revStart, g.rev = csr(nf, len(g.edges), func(i int) int { return int(g.edges[i].To) })
	g.efwdStart, g.efwd = csr(ne, len(g.eedges), func(i int) int { return int(g.eedges[i].From) })
	g.erevStart, g.erev = csr(ne, len(g.eedges), func(i int) int { return int(g.eedges[i].To) })
	for i := range g.entities {
		g.joins = append(g.joins, g.entities[i].Joins...)
	}
	g.jStart = make([]int32, nf+1)
	for _, j := range g.joins {
		g.jStart[j.A+1]++
		g.jStart[j.B+1]++
	}
	for i := 0; i < nf; i++ {
		g.jStart[i+1] += g.jStart[i]
	}
	g.jAdj = make([]int32, g.jStart[nf])
	fill := slices.Clone(g.jStart[:nf])
	for i, j := range g.joins {
		g.jAdj[fill[j.A]] = int32(i)
		fill[j.A]++
		g.jAdj[fill[j.B]] = int32(i)
		fill[j.B]++
	}
}

// csr groups m items by node (key(i) in [0, n)) into start offsets and the
// item indexes, in item order.
func csr(n, m int, key func(int) int) ([]int32, []int32) {
	start := make([]int32, n+1)
	for i := 0; i < m; i++ {
		start[key(i)+1]++
	}
	for i := 0; i < n; i++ {
		start[i+1] += start[i]
	}
	out := make([]int32, m)
	fill := slices.Clone(start[:n])
	for i := 0; i < m; i++ {
		k := key(i)
		out[fill[k]] = int32(i)
		fill[k]++
	}
	return start, out
}
