package graph

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Query errors (impact, path and needs). They carry no input.
var (
	// ErrBadQuery is a malformed query: no seed or too many, a seed naming
	// both an entity and a facet (or neither), an unknown mode or
	// direction, or a nil graph.
	ErrBadQuery = errors.New("graph: bad query")
	// ErrNotFound is an ID or facet the graph does not hold: never seen, or
	// purged.
	ErrNotFound = errors.New("graph: not found")
	// ErrGone is an entity tombstoned within its 7 days.
	ErrGone = errors.New("graph: gone")
)

// Impact caps (design 7.3, documented defaults).
const (
	// MaxImpactItems is the most items an impact result lists; counts stay
	// exact beyond it (Truncated).
	MaxImpactItems = 20000
	// MaxImpactRounds is the most fixpoint rounds a pass runs between
	// reachability checks; reaching it sets Incomplete.
	MaxImpactRounds = 64
	// MaxSeeds is the most seeds one query takes; more are refused
	// (ErrBadQuery), never lowered, unlike the options' caps (A1Q-17).
	MaxSeeds = 1000
)

// Seed is what an impact question starts from: an entity (by its ID or an
// alias of it; the anchor facet is seeded) or one facet ("the NAS as UniFi
// sees it"). Exactly one of the two is set.
type Seed struct {
	Entity contract.ID
	Facet  FacetKey
}

// ImpactOptions bounds one impact query. A zero field is the default; a
// value above the default is lowered to it.
type ImpactOptions struct {
	MaxItems  int
	MaxRounds int
}

// JoinStep is an identity step a chain takes inside one entity, between
// two of its facets along the entity's join tree: Reason and Confidence
// are those of the weakest join on that stretch (the first one met, on a
// tie), Stale says a facet on it is not Live.
type JoinStep struct {
	Reason     string
	Confidence contract.Confidence
	Stale      bool
}

// Step is one dependency step between two entities: From needs To through
// Rel. Confidence and Stale are those of the facet edge the chain uses.
// Join, when HasJoin, is the identity step the chain takes inside one of
// the two entities: for an impact via, inside From (from the facet that
// owns the edge to From's anchor); for a path hop, inside To (from the
// facet the edge reaches to the facet the next hop leaves from, or to To's
// anchor on the last hop).
type Step struct {
	From       contract.ID
	Rel        contract.Rel
	To         contract.ID
	Confidence contract.Confidence
	Stale      bool
	Join       JoinStep
	HasJoin    bool
}

// ImpactItem is one affected entity (design 7.3), seeds excluded.
type ImpactItem struct {
	Entity contract.ID
	Kind   contract.Kind
	// Status is the entity's current status, so a reader can say "3
	// already down".
	Status contract.Status
	// Effect is the effect the inferred pass's state at the entity's anchor
	// reports (the worse of run state and reach: stop > cutoff > degrade),
	// or EffectUnknown when that is none but the unknown flag reached it.
	Effect contract.Effect
	// Firm is the declared pass's effect when it is not none and lower than
	// Effect ("certain to degrade, may stop"); EffectNone otherwise. A
	// cut-off passed through a capped step never makes it (A1Q-19).
	Firm contract.Effect
	// Confidence is the highest level whose pass gives Effect (inferred for
	// an unknown effect).
	Confidence contract.Confidence
	// Holdable says the hold pass alone gives Effect: a chain of trusted,
	// fresh, observed-or-declared edges and joins reaches the anchor. It
	// implies Confidence observed or declared (A1Q-16) and not Stale (the
	// hold pass admits a subset of the fresh pass's edges, joins and
	// facets, under stricter rules; A1D-7).
	Holdable bool
	// Stale says the fresh pass gives a lower effect.
	Stale bool
	// Depth counts the dependency steps of the shortest derivation of
	// Effect from a seed on the inferred pass (identity joins cost nothing).
	// Via is the first step of that derivation, from the entity toward a
	// seed. ViaEffect is the effect of the part of Via.To's facet state the
	// step used (its run state degrade or stop, or its cut-off; the step's
	// rule turns it into Effect), or EffectUnknown when the step carried
	// the unknown flag. It can be lower than Via.To's own effect when a
	// feedback loop lifted Via.To later, or when the step used the run
	// state of a target that is also cut off; Via.To's via then explains
	// its own effect, not this one.
	Depth     int
	Via       Step
	ViaEffect contract.Effect
}

// ImpactCounts counts every affected entity (seeds excluded), whatever the
// item cap.
type ImpactCounts struct {
	Stop, Cutoff, Degrade, Unknown int
}

// ImpactResult is the answer to "what does this outage affect".
type ImpactResult struct {
	// Seeds are the seeds' entities, resolved (an alias answers with the
	// current ID), sorted and unique.
	Seeds []contract.ID
	Mode  contract.Mode
	// Items are sorted by effect (worst first), depth, kind, then ID.
	Items  []ImpactItem
	Counts ImpactCounts
	// Loops counts the edges from a seed facet to a facet of an affected
	// entity (a dependency cycle through the seed). Such an edge is never
	// followed: a seed facet is never raised. An edge from another facet of
	// a seed's entity is followed like any other edge and is not a loop
	// (A1M-6).
	Loops int
	// Truncated says Items was cut at the item cap; Counts are exact.
	Truncated bool
	// Incomplete says a pass reached the round cap: effects and counts are
	// lower bounds (CONS-15 keeps this apart from Truncated).
	Incomplete bool
}

// pass is one of impact's five fixpoint passes (design 7.3).
type pass uint8

const (
	passObserved pass = iota
	passDeclared
	passInferred
	// passHold uses the declared level's rules over trusted, fresh,
	// observed-or-declared edges and joins only.
	passHold
	// passFresh uses the inferred level's rules with stale edges, facets
	// and joins inactive.
	passFresh
	numPasses
)

// capOK says the pass applies the inferred level's rules: a cut-off target
// passes its table effect through stored-on, depends-on and proxies-to (the
// steps capped at inferred), and counts as down for any-of.
func (p pass) capOK() bool { return p == passInferred || p == passFresh }

// level is the lowest edge and join confidence a level pass admits.
func (p pass) level() contract.Confidence {
	switch p {
	case passObserved:
		return contract.ConfidenceObserved
	case passDeclared, passHold:
		return contract.ConfidenceDeclared
	}
	return contract.ConfidenceInferred
}

// fstate is one facet's state in one pass (A1Q-19). It has two monotone
// components: the run state (ok < degrade < stop) in the low two bits, and
// the reach (reachable < cut off) in bit 2. A cut-off seed or a
// reachability cut-off sets the reach, never the run state.
type fstate uint8

const (
	runOK      fstate = 0
	runDegrade fstate = 1
	runStop    fstate = 2
	runMask    fstate = 3
	cutOff     fstate = 4
	numFstates        = 8
)

func (s fstate) run() fstate { return s & runMask }

func (s fstate) cut() bool { return s&cutOff != 0 }

// join is the least state at least s and t: the larger run state, and cut
// off when either is.
func (s fstate) join(t fstate) fstate { return max(s.run(), t.run()) | (s|t)&cutOff }

// leq says s is at most t in both components.
func (s fstate) leq(t fstate) bool { return s.join(t) == t }

// effect is the effect state s reports: the worse of its run state and its
// reach, in the order stop > cutoff > degrade (run state ok and cut off
// reports cutoff).
func (s fstate) effect() contract.Effect {
	switch {
	case s.run() == runStop:
		return contract.EffectStop
	case s.cut():
		return contract.EffectCutoff
	case s.run() == runDegrade:
		return contract.EffectDegrade
	}
	return contract.EffectNone
}

// stateOf maps an effect of the design 1.9 step table to the component it
// sets: stop and degrade are run states, cutoff is the reach.
func stateOf(e contract.Effect) fstate {
	switch e {
	case contract.EffectStop:
		return runStop
	case contract.EffectDegrade:
		return runDegrade
	case contract.EffectCutoff:
		return cutOff
	}
	return runOK
}

// impactQuery holds one query's state. It reads the Graph, which is
// immutable, and writes only its own arrays, so queries run concurrently.
type impactQuery struct {
	g         *Graph
	mode      contract.Mode
	maxRounds int

	seedF []bool // seed facets: seeded, never raised
	seedE []bool // entities holding a seed facet
	// exempt marks the cause end's facets, exempt from the hold and fresh
	// facet filters (A1Q-18, A1M-4/A1M-5/A1D-1): every facet of an entity
	// seed, the one facet of a facet seed.
	exempt []bool
	seeds  []int32

	// The connected-via structure: facet edges of that relation whose two
	// ends lie in different entities, by entity.
	cvOut, cvIn [][]int32
	root        []bool  // incoming but no outgoing connected-via edges
	base        []bool  // reaches a root with nothing blocked
	trustedEdge []bool  // EdgeTrusted, per facet edge
	cls         []uint8 // per facet edge: relation code << 1 | soft need
	// group counts each route entity's proxies-to edges out of any of its
	// facets, and anyFacets lists the facets owning them (A1Q-3: any-of is
	// over the entity's whole upstream set).
	group     []int32
	anyFacets [][]int32

	// stretch is, per facet, the identity stretch from it to its entity's
	// anchor (for a via's join), filled by result.
	stretch []JoinStep

	st         [numPasses][]fstate
	dark       [numPasses][]bool // baseline-reachable, cannot reach a root now
	seedcut    [numPasses][]bool // cut-off-mode seeds and their joined facets
	incomplete bool

	// Per-pass scratch for the fixpoint: which edges and joins the pass
	// admits, and the worklist state.
	on, jon, fon []bool
	proc         []fstate
	// work holds the facets to process, one bucket per reported effect
	// (degrade, cutoff, stop); drain takes the worst first.
	work [3][]int32
	// down counts per entity the upstreams down at the pass; aff and act
	// count per facet its affected upstreams and its active edges.
	down, aff, act []int32
}

// Impact answers "what does this outage affect" (design 7, with ADDENDUM 2
// H3, CONS-6 and the round-2 decisions A1Q-18 and A1Q-19). It runs a least
// fixpoint per confidence level (observed, declared, inferred) over the
// facet graph, where dependency edges pass effects by the step rules below
// and identity joins copy them both ways at their own confidence; then a
// hold pass over trusted, fresh, observed-or-declared edges and joins, and
// a fresh pass without stale edges, facets and joins. The seeds are the
// query's cause end, the thing whose failure is asked about, as needs and
// path have theirs (A1M-4, A1M-5, A1D-1): the cause end's facets (every
// facet of an entity seed, the one facet of a facet seed) take part in the
// hold and fresh passes even when they are stale or a peer's: a seed is
// what the user says goes down (A1Q-18). Every other facet must pass: Live
// for the fresh pass, Live and trusted for the hold pass. Edges and joins
// keep their own filters (a join with a facet that is not Live is stale,
// a hold join needs Live, trusted facets, the seed's included). An
// entity's result is its anchor facet's.
//
// Each facet carries two monotone components (A1Q-19): its run state (ok,
// degrade, stop) and its reach (reachable, cut off). A seed in stop mode is
// stopped; a seed in cutoff mode, and a facet a reachability cut-off
// reaches, are cut off, which sets the reach and never the run state. The
// steps, at each pass:
//   - runs-on and identity joins copy both components;
//   - served-by gives stop on a stopped or cut-off target (clients reach a
//     route, so unreachable means stopped) and degrade on a degraded one;
//   - stored-on and depends-on give design 1.9's effect on a stopped or
//     degraded target (hard: stop, degrade; soft: degrade, none), and on a
//     cut-off target their table effect (hard: stop; soft: degrade) only
//     in the passes with the inferred level's rules, nothing above;
//   - proxies-to is any-of over the route entity's whole upstream set (the
//     proxies-to edges out of any of its facets, A1Q-3): a route facet
//     stops when it has an active upstream edge and every upstream of its
//     entity (any confidence) is down at the pass, down meaning stopped, or
//     cut off under the inferred level's rules; it degrades when an
//     upstream on an active edge of it has a run-state effect, or is cut
//     off under the inferred level's rules. The stop reaches the anchor
//     through joins active at that pass.
//
// The reported effect is the worse of the two components in the order
// stop > cutoff > degrade. So the cut-off of a target, passed through a
// capped step, reaches a dependent only in the inferred and fresh passes:
// it adds nothing to firm or holdable, and when it alone decides the
// effect the item reads inferred. A firm effect can still come from the
// target's own run state through the same step (C-067; vector
// cut-degraded-target).
//
// connected-via is reachability to roots (entities with incoming but no
// outgoing connected-via edges), walked at the entity level over every
// connected-via edge whatever its confidence. An entity is dark at a pass
// when it reaches a root with nothing blocked and cannot reach one now,
// blocked meaning the edge's target facet is stopped (or is a cut-off-mode
// seed or joined to one). A dark entity's facet that owns an active
// connected-via edge whose target is blocked, or is cut off inside another
// dark entity, is cut off (H3): the cut-off starts on the facet that owns
// the edge and reaches the anchor only through joins active at that pass,
// so an inferred join never makes it firmer or holdable. A component with
// no sink is never dark (the build raises conflict.sinkless for it).
//
// An unknown relation raises only the unknown flag, which spreads to
// dependents through every edge and join (never through a seed facet); an
// entity with only the flag reports EffectUnknown.
//
// Impact reads no clock and changes nothing; it is safe for concurrent use.
func Impact(g *Graph, seeds []Seed, mode contract.Mode, o ImpactOptions) (ImpactResult, error) {
	if g == nil || len(seeds) == 0 || len(seeds) > MaxSeeds || (mode != contract.ModeStop && mode != contract.ModeCutoff) {
		return ImpactResult{}, ErrBadQuery
	}
	q := &impactQuery{g: g, mode: mode, maxRounds: capOption(o.MaxRounds, MaxImpactRounds)}
	if err := q.resolveSeeds(seeds); err != nil {
		return ImpactResult{}, err
	}
	q.prepare()
	for p := pass(0); p < numPasses; p++ {
		q.run(p)
	}
	return q.result(capOption(o.MaxItems, MaxImpactItems)), nil
}

// capOption returns v when it is in (0, max], else max.
func capOption(v, max int) int {
	if v <= 0 || v > max {
		return max
	}
	return v
}

// resolveEntity maps an ID (or an alias of one) to its live entity index.
func (g *Graph) resolveEntity(id contract.ID) (int, error) {
	cur, st, _ := g.Resolve(id)
	switch st {
	case ResolveLive, ResolveAlias:
		return int(g.byID[cur]), nil
	case ResolveGone:
		return 0, ErrGone
	}
	return 0, ErrNotFound
}

func (q *impactQuery) resolveSeeds(seeds []Seed) error {
	g := q.g
	q.seedF = make([]bool, len(g.facets))
	q.seedE = make([]bool, len(g.entities))
	q.exempt = make([]bool, len(g.facets))
	for _, s := range seeds {
		hasE, hasF := s.Entity != "", s.Facet != (FacetKey{})
		var f int32
		switch {
		case hasE == hasF:
			return ErrBadQuery
		case hasE:
			e, err := g.resolveEntity(s.Entity)
			if err != nil {
				return err
			}
			f = g.entities[e].Anchor
			for _, x := range g.entities[e].Facets {
				q.exempt[x] = true
			}
		default:
			i, ok := g.byKey[s.Facet]
			if !ok {
				return ErrNotFound
			}
			f = i
			q.exempt[f] = true
		}
		if !q.seedF[f] {
			q.seedF[f] = true
			q.seeds = append(q.seeds, f)
		}
		q.seedE[g.facets[f].Entity] = true
	}
	slices.Sort(q.seeds)
	return nil
}

// prepare builds the query's view of the connected-via graph, the
// baseline reachability and the per-entity any-of groups.
func (q *impactQuery) prepare() {
	g := q.g
	ne := len(g.entities)
	q.cvOut, q.cvIn = make([][]int32, ne), make([][]int32, ne)
	q.trustedEdge = make([]bool, len(g.edges))
	q.cls = make([]uint8, len(g.edges))
	q.group, q.anyFacets = make([]int32, ne), make([][]int32, ne)
	for i := range g.edges {
		e := &g.edges[i]
		q.trustedEdge[i] = g.EdgeTrusted(i)
		q.cls[i] = edgeClass(e.Rel, e.Need)
		switch e.Rel {
		case contract.RelProxiesTo:
			x := g.facets[e.From].Entity
			q.group[x]++
			if !slices.Contains(q.anyFacets[x], e.From) {
				q.anyFacets[x] = append(q.anyFacets[x], e.From)
			}
		case contract.RelConnectedVia:
			x, y := g.facets[e.From].Entity, g.facets[e.To].Entity
			if x != y {
				q.cvOut[x] = append(q.cvOut[x], int32(i))
				q.cvIn[y] = append(q.cvIn[y], int32(i))
			}
		}
	}
	q.root = make([]bool, ne)
	for x := 0; x < ne; x++ {
		q.root[x] = len(q.cvIn[x]) > 0 && len(q.cvOut[x]) == 0
	}
	q.base = q.reach(func(int32) bool { return true })
}

// reach returns the entities that reach a root through connected-via
// edges whose target facet passes ok: a reverse walk from every root.
func (q *impactQuery) reach(ok func(to int32) bool) []bool {
	g := q.g
	seen := make([]bool, len(g.entities))
	var stack []int32
	for x, r := range q.root {
		if r {
			seen[x] = true
			stack = append(stack, int32(x))
		}
	}
	for len(stack) > 0 {
		y := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, ei := range q.cvIn[y] {
			e := &g.edges[ei]
			x := g.facets[e.From].Entity
			if !seen[x] && ok(e.To) {
				seen[x] = true
				stack = append(stack, x)
			}
		}
	}
	return seen
}

// facetOn says facet f takes part in pass p: every facet at the level
// passes; Live and trusted ones in the hold pass; Live ones in the fresh
// pass. The cause end's facets always take part (A1Q-18, A1D-1): the seed
// is given, and its staleness shows in its entity's status.
func (q *impactQuery) facetOn(p pass, f int32) bool {
	return q.exempt[f] || facetPasses(&q.g.facets[f], p)
}

// facetPasses is pass p's facet filter with no seed exemption.
func facetPasses(fc *Facet, p pass) bool {
	switch p {
	case passHold:
		return fc.State == StateLive && fc.Trusted
	case passFresh:
		return fc.State == StateLive
	}
	return true
}

// edgeOn says facet edge i is active in pass p: its derived confidence
// reaches the level; in the hold pass it has fresh trusted evidence of
// confidence observed or declared (EdgeTrusted); in the fresh pass it is
// not stale. Both ends must take part in the pass.
func (q *impactQuery) edgeOn(p pass, i int32) bool {
	e := &q.g.edges[i]
	if !q.facetOn(p, e.From) || !q.facetOn(p, e.To) {
		return false
	}
	switch p {
	case passHold:
		return q.trustedEdge[i]
	case passFresh:
		return !e.Stale
	}
	return e.Confidence >= p.level()
}

// joinOn says join j is active in pass p: its confidence reaches the level
// (observed or declared for the hold pass), and both its facets pass the
// pass's facet filter. A join keeps its own filter at a seed (A1Q-18,
// A1D-1: the cause end's facets are exempt, its joins are not): a join
// with a facet that is not Live is a stale join (as path and needs read
// it, and as a via's JoinStep says), so it is inactive in the fresh and
// hold passes even when that facet is a seed's, and a hold join needs
// Live, trusted facets.
func (q *impactQuery) joinOn(p pass, j *Join) bool {
	g := q.g
	if !facetPasses(&g.facets[j.A], p) || !facetPasses(&g.facets[j.B], p) {
		return false
	}
	return p == passFresh || j.Confidence >= p.level()
}

// isDown says an upstream in state x counts as down for any-of at pass p:
// stopped, or cut off under the inferred level's rules.
func isDown(p pass, x fstate) bool {
	return x.run() == runStop || x.cut() && p.capOK()
}

// affected says an upstream in state x makes an any-of route degrade at
// pass p: a run-state effect, or a cut-off under the inferred level's rules.
func affected(p pass, x fstate) bool {
	return x.run() != runOK || x.cut() && p.capOK()
}

// run computes pass p: the least fixpoint from the seeds, then rounds of
// reachability, each adding cut-offs and running the fixpoint again, until
// a round adds no dark entity or the round cap is reached.
func (q *impactQuery) run(p pass) {
	g := q.g
	nf := len(g.facets)
	st := make([]fstate, nf)
	q.st[p] = st
	q.dark[p] = make([]bool, len(g.entities))
	q.seedcut[p] = make([]bool, nf)
	q.proc = make([]fstate, nf)
	q.down, q.aff, q.act = make([]int32, len(g.entities)), make([]int32, nf), make([]int32, nf)
	q.on, q.jon, q.fon = make([]bool, len(g.edges)), make([]bool, len(g.joins)), make([]bool, nf)
	for f := range q.fon {
		q.fon[f] = q.facetOn(p, int32(f))
	}
	for i := range g.edges {
		q.on[i] = q.edgeOn(p, int32(i))
		if q.on[i] && q.cls[i]>>1 == codeProxiesTo {
			q.act[g.edges[i].From]++
		}
	}
	for j := range g.joins {
		q.jon[j] = q.joinOn(p, &g.joins[j])
	}
	seedState := runStop
	if q.mode == contract.ModeCutoff {
		seedState = cutOff
	}
	for _, f := range q.seeds {
		st[f] = seedState
		q.push(p, f)
	}
	if q.mode == contract.ModeCutoff {
		q.markSeedcut(p)
	}
	rounds := 1
	q.drain(p)
	for {
		now := q.reach(func(to int32) bool { return q.passable(p, to) })
		var newly []int32
		for x := range g.entities {
			if q.base[x] && !now[x] && !q.dark[p][x] {
				newly = append(newly, int32(x))
			}
		}
		if len(newly) == 0 {
			return
		}
		if rounds >= q.maxRounds {
			q.incomplete = true
			return
		}
		for _, x := range newly {
			q.dark[p][x] = true
		}
		for _, x := range newly {
			for _, ei := range q.cvOut[x] {
				q.cutCheck(p, ei)
			}
			for _, ei := range q.cvIn[x] {
				q.cutCheck(p, ei)
			}
		}
		rounds++
		q.drain(p)
	}
}

// markSeedcut marks the cut-off-mode seed facets and every facet joined to
// one through joins active in p: they block forwarding.
func (q *impactQuery) markSeedcut(p pass) {
	g, cut := q.g, q.seedcut[p]
	var stack []int32
	for _, f := range q.seeds {
		cut[f] = true
		stack = append(stack, f)
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, ji := range g.JoinsOf(int(f)) {
			j := &g.joins[ji]
			o := j.A ^ j.B ^ f
			if !cut[o] && q.jon[ji] {
				cut[o] = true
				stack = append(stack, o)
			}
		}
	}
}

// passable says the walk may enter an entity through facet to at pass p:
// to is neither stopped nor a cut-off-mode seed (or joined to one).
func (q *impactQuery) passable(p pass, to int32) bool {
	return q.st[p][to].run() < runStop && !q.seedcut[p][to]
}

// cutCheck applies the connected-via rule to edge ei (fx -> fy) at pass p:
// when fx's entity is dark, the edge is active and fy is blocked, or is cut
// off inside a dark entity, fx is cut off (its reach, never its run state).
func (q *impactQuery) cutCheck(p pass, ei int32) {
	g := q.g
	e := &g.edges[ei]
	x, y := g.facets[e.From].Entity, g.facets[e.To].Entity
	if x == y || !q.dark[p][x] || !q.on[ei] {
		return
	}
	if to := q.st[p][e.To]; (to.run() == runStop || to.cut()) && (!q.passable(p, e.To) || q.dark[p][y]) {
		q.raise(p, e.From, cutOff)
	}
}

// push queues facet f in the bucket of its reported effect in pass p. A
// facet may sit in several buckets after rising; drain skips an entry
// whose state it has already processed.
func (q *impactQuery) push(p pass, f int32) {
	b := q.st[p][f].effect() - contract.EffectDegrade
	q.work[b] = append(q.work[b], f)
}

// raise lifts facet f to at least v in pass p (each component to its
// maximum). Seed facets are never raised (an edge from a seed facet is
// not followed; Loops counts those to affected entities, A1M-6), and
// facets outside the pass take no state.
func (q *impactQuery) raise(p pass, f int32, v fstate) {
	n := q.st[p][f].join(v)
	if n == q.st[p][f] || q.seedF[f] || !q.fon[f] {
		return
	}
	q.st[p][f] = n
	q.push(p, f)
}

// drain runs the worklist to the least fixpoint. Each facet's change is
// processed against the state it had when last processed, so the any-of
// counters stay exact and every facet is processed at most once per rise
// (a state rises at most three times: twice in run state, once in reach).
// The worst states go first, so most facets settle in one rise (the
// fixpoint itself does not depend on the order).
func (q *impactQuery) drain(p pass) {
	g := q.g
	st := q.st[p]
	for {
		b := len(q.work) - 1
		for b >= 0 && len(q.work[b]) == 0 {
			b--
		}
		if b < 0 {
			return
		}
		t := q.work[b][len(q.work[b])-1]
		q.work[b] = q.work[b][:len(q.work[b])-1]
		old, cur := q.proc[t], st[t]
		if cur == old {
			continue
		}
		q.proc[t] = cur
		for _, ei := range g.In(int(t)) {
			s := g.edges[ei].From
			switch c := q.cls[ei]; c >> 1 {
			case codeProxiesTo:
				if x := g.facets[s].Entity; !isDown(p, old) && isDown(p, cur) {
					q.down[x]++
					for _, f := range q.anyFacets[x] {
						q.raise(p, f, q.anyOf(f))
					}
				}
				if !affected(p, old) && affected(p, cur) && q.on[ei] {
					q.aff[s]++
				}
				q.raise(p, s, q.anyOf(s))
			case codeConnectedVia:
				if cur.run() == runStop || cur.cut() {
					q.cutCheck(p, ei)
				}
			default:
				if q.on[ei] {
					q.raise(p, s, stepTable[c][capIndex(p)][cur])
				}
			}
		}
		for _, ji := range g.JoinsOf(int(t)) {
			if q.jon[ji] {
				j := &g.joins[ji]
				q.raise(p, j.A^j.B^t, cur)
			}
		}
	}
}

// stepRule is an all-of step (A1Q-19): the state a dependent gets through
// relation r with need n from a target in state x, with capOK when the pass
// applies the inferred level's rules. The target's run state passes by
// design 1.9's table (a stopped or degraded target). Its reach passes by
// the table's cut-off column: runs-on copies the cut-off, served-by gives
// stop, and a step the table caps at inferred (stored-on, depends-on) gives
// its effect only under the inferred level's rules and nothing above.
func stepRule(capOK bool, r contract.Rel, n contract.Need, x fstate) fstate {
	var out fstate
	if run := x.run(); run != runOK {
		target := contract.EffectDegrade
		if run == runStop {
			target = contract.EffectStop
		}
		if eff, capped, _ := r.Step(n, target); !capped || capOK {
			out = out.join(stateOf(eff))
		}
	}
	if x.cut() {
		if eff, capped, _ := r.Step(n, contract.EffectCutoff); !capped || capOK {
			out = out.join(stateOf(eff))
		}
	}
	return out
}

// The query tables. An edge's class is its relation code (the rev-1
// relations in contract.Rels order, then the unknown relation) shifted
// left by one, plus one for a soft need; stepTable holds stepRule for
// every class, both rule sets and every target state, so the hot loops
// compare no strings.
var (
	relCodes                                     map[contract.Rel]uint8
	codeUnknown, codeProxiesTo, codeConnectedVia uint8
	stepTable                                    [][2][numFstates]fstate
)

func init() {
	rels := contract.Rels()
	relCodes = make(map[contract.Rel]uint8, len(rels))
	for i, r := range rels {
		relCodes[r] = uint8(i)
	}
	codeUnknown = uint8(len(rels))
	codeProxiesTo, codeConnectedVia = relCodes[contract.RelProxiesTo], relCodes[contract.RelConnectedVia]
	stepTable = make([][2][numFstates]fstate, 2*(len(rels)+1))
	for c := range stepTable {
		r, n := contract.RelUnknown, contract.NeedHard
		if c>>1 < len(rels) {
			r = rels[c>>1]
		}
		if c&1 == 1 {
			n = contract.NeedSoft
		}
		for x := fstate(0); x < numFstates; x++ {
			stepTable[c][0][x] = stepRule(false, r, n, x)
			stepTable[c][1][x] = stepRule(true, r, n, x)
		}
	}
}

// edgeClass returns an edge's class for the query tables.
func edgeClass(r contract.Rel, n contract.Need) uint8 {
	code, ok := relCodes[r]
	if !ok {
		code = codeUnknown
	}
	c := code << 1
	if n == contract.NeedSoft {
		c |= 1
	}
	return c
}

// capIndex is 1 when pass p applies the inferred level's rules.
func capIndex(p pass) int {
	if p.capOK() {
		return 1
	}
	return 0
}

// unknownEdge says facet edge i has a relation that raises only the
// unknown flag.
func (q *impactQuery) unknownEdge(i int32) bool { return q.cls[i]>>1 == codeUnknown }

// anyOf is the any-of rule for route facet s (design 7.2, A1Q-3, A1Q-19):
// stop when s has an active upstream edge and every upstream of its entity,
// whatever its edge's confidence and whichever facet owns it, is down; else
// degrade when an upstream on an active edge of s is affected.
func (q *impactQuery) anyOf(s int32) fstate {
	x := q.g.facets[s].Entity
	switch {
	case q.act[s] > 0 && q.down[x] == q.group[x]:
		return runStop
	case q.aff[s] > 0:
		return runDegrade
	}
	return runOK
}

// flags spreads the unknown flag over the edges and joins pass p admits
// (all of them for the inferred pass): a dependent through an unknown
// relation of an affected facet gets it, and it spreads to dependents
// through every edge and join. Like a state, the flag never lands on a
// seed facet, so it never spreads through one (a seed is stopped for
// sure; a flag on it would only mark its member-of neighbours unknown).
func (q *impactQuery) flags(p pass) []bool {
	g := q.g
	st := q.st[p]
	flag := make([]bool, len(g.facets))
	var stack []int32
	mark := func(f int32) {
		if !flag[f] && !q.seedF[f] && q.facetOn(p, f) {
			flag[f] = true
			stack = append(stack, f)
		}
	}
	usable := func(ei int32) bool { return p == passInferred || q.edgeOn(p, ei) }
	for i := range g.edges {
		e := &g.edges[i]
		if q.unknownEdge(int32(i)) && st[e.To] != runOK && usable(int32(i)) {
			mark(e.From)
		}
	}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, ei := range g.In(int(x)) {
			if usable(ei) {
				mark(g.edges[ei].From)
			}
		}
		for _, ji := range g.JoinsOf(int(x)) {
			j := &g.joins[ji]
			if p == passInferred || q.joinOn(p, j) {
				mark(j.A ^ j.B ^ x)
			}
		}
	}
	return flag
}

// Derivations give each affected entity its depth and via (design 7.3).
// A pass's least fixpoint can lift a facet above what any chain of steps
// from a seed gives it on its own: a feedback loop can turn a cut-off into
// a stop, and then the stop's only support at the fixpoint is circular. So
// depth and via come from derivations of atoms on the inferred pass. A
// state is the join of its atoms: run state at least degrade, run state
// stop (which derives at least degrade too), cut off, and the unknown flag.
// "Facet f has atom a" holds at depth 0 for a seed's own atoms, at the same
// depth as the other end through a join, and one step after an atom of a
// step's target from which the step's rule gives it. A derivation may use
// a weaker atom of a target than the one its effect reports.

// Atom indexes.
const (
	thDegrade = iota // run state at least degrade
	thCutoff         // cut off
	thStop           // run state stop
	thFlag           // the unknown flag
	numTh
)

var (
	// thState is the state of each run or reach atom alone.
	thState = [...]fstate{runDegrade, cutOff, runStop}
	// thEffect is the effect each run or reach atom reports alone.
	thEffect = [...]contract.Effect{contract.EffectDegrade, contract.EffectCutoff, contract.EffectStop}
)

// thOf maps a known effect to the atom that reports it, -1 for none and
// unknown.
func thOf(e contract.Effect) int {
	switch e {
	case contract.EffectDegrade:
		return thDegrade
	case contract.EffectCutoff:
		return thCutoff
	case contract.EffectStop:
		return thStop
	}
	return -1
}

// cuts says connected-via edge ei (fx -> fy) cuts fx off on the inferred
// pass's final reachability, supported by atom k of fy: fx's entity is
// dark, and fy is stopped (k = stop), or fy is cut off (k = cutoff) and is
// a cut-off-mode seed (or joined to one) or lies in another dark entity.
func (q *impactQuery) cuts(ei int32, k int) bool {
	e := &q.g.edges[ei]
	x, y := q.g.facets[e.From].Entity, q.g.facets[e.To].Entity
	dark := q.dark[passInferred]
	if x == y || !dark[x] {
		return false
	}
	switch k {
	case thStop:
		return true
	case thCutoff:
		return dark[y] || q.seedcut[passInferred][e.To]
	}
	return false
}

// derive returns the fewest dependency steps of a derivation of each
// (facet, atom) on the inferred pass, -1 when there is none, indexed
// facet*numTh+atom. It is a 0-1 breadth-first search: joins cost 0, steps
// cost 1. An upstream is down once it has the stop or the cut-off atom;
// an any-of group's stop is derived one step after its last upstream is
// down, and a route's degrade one step after an upstream has the degrade
// or the cut-off atom. The flag is derived only for flagged facets: from a
// target with a run or reach atom through an unknown relation, or from a
// flagged one through any edge or join.
func (q *impactQuery) derive(flag []bool) []int32 {
	g := q.g
	nf := len(g.facets)
	dist := make([]int32, nf*numTh)
	for i := range dist {
		dist[i] = -1
	}
	done := make([]bool, nf*numTh)
	isDownAt := make([]bool, nf)
	downs := make([]int32, len(g.entities))
	var front, back []int32
	set := func(f int32, k int, d int32, zero bool) {
		n := f*numTh + int32(k)
		if dist[n] < 0 || d < dist[n] {
			dist[n] = d
			if zero {
				front = append(front, n)
			} else {
				back = append(back, n)
			}
		}
	}
	relax := func(f int32, k int, d int32, zero bool) {
		if q.seedF[f] {
			return
		}
		set(f, k, d, zero)
		if k == thStop {
			set(f, thDegrade, d, zero)
		}
	}
	for _, f := range q.seeds {
		v := q.st[passInferred][f]
		for k := thDegrade; k <= thStop; k++ {
			if thState[k].leq(v) {
				set(f, k, 0, true)
			}
		}
	}
	for len(front) > 0 || len(back) > 0 {
		if len(front) == 0 {
			front, back = back, front[:0]
			slices.Reverse(front)
		}
		n := front[len(front)-1]
		front = front[:len(front)-1]
		if done[n] {
			continue
		}
		done[n] = true
		t, k, d := n/numTh, int(n%numTh), dist[n]
		for _, ji := range g.JoinsOf(int(t)) {
			j := &g.joins[ji]
			if o := j.A ^ j.B ^ t; k != thFlag || flag[o] {
				relax(o, k, d, true)
			}
		}
		nowDown := false
		if (k == thStop || k == thCutoff) && !isDownAt[t] {
			isDownAt[t], nowDown = true, true
		}
		for _, ei := range g.In(int(t)) {
			e := &g.edges[ei]
			s := e.From
			switch {
			case k == thFlag:
				if flag[s] {
					relax(s, thFlag, d+1, false)
				}
			case q.unknownEdge(ei):
				if k != thStop && flag[s] {
					relax(s, thFlag, d+1, false)
				}
			case e.Rel == contract.RelProxiesTo:
				if k != thStop {
					relax(s, thDegrade, d+1, false)
				}
				if x := g.facets[s].Entity; nowDown {
					if downs[x]++; downs[x] == q.group[x] {
						for _, f := range q.anyFacets[x] {
							relax(f, thStop, d+1, false)
						}
					}
				}
			case e.Rel == contract.RelConnectedVia:
				if q.cuts(ei, k) {
					relax(s, thCutoff, d+1, false)
				}
			default:
				v := stepTable[q.cls[ei]][1][thState[k]]
				for a := thDegrade; a <= thStop; a++ {
					if thState[a].leq(v) {
						relax(s, a, d+1, false)
					}
				}
			}
		}
	}
	return dist
}

// downDepth is the depth at which facet t is first known down (it has the
// stop or the cut-off atom), or -1.
func downDepth(t int32, dist []int32) int32 {
	s, c := dist[t*numTh+thStop], dist[t*numTh+thCutoff]
	switch {
	case s < 0:
		return c
	case c < 0:
		return s
	}
	return min(s, c)
}

// andDepth is the depth of the last upstream of route facet s's entity to
// be known down, or -1 when one never is.
func (q *impactQuery) andDepth(s int32, dist []int32) int32 {
	var deepest int32 = -1
	for _, f := range q.anyFacets[q.g.facets[s].Entity] {
		for _, ei := range q.g.Out(int(f)) {
			e := &q.g.edges[ei]
			if e.Rel != contract.RelProxiesTo {
				continue
			}
			d := downDepth(e.To, dist)
			if d < 0 {
				return -1
			}
			deepest = max(deepest, d)
		}
	}
	return deepest
}

// kindRank ranks a kind in the item sort order of design 7.3: host,
// container, service, route, share, storage, network, device, then
// unknown kinds.
func kindRank(k contract.Kind) int {
	switch k {
	case contract.KindHost:
		return 0
	case contract.KindContainer:
		return 1
	case contract.KindService:
		return 2
	case contract.KindRoute:
		return 3
	case contract.KindShare:
		return 4
	case contract.KindStorage:
		return 5
	case contract.KindNetwork:
		return 6
	case contract.KindDevice:
		return 7
	}
	return 8
}

// result assembles the items, counts and loops from the five passes.
func (q *impactQuery) result(maxItems int) ImpactResult {
	g := q.g
	res := ImpactResult{Mode: q.mode, Incomplete: q.incomplete}
	for x := range g.entities {
		if q.seedE[x] {
			res.Seeds = append(res.Seeds, g.entities[x].ID)
		}
	}
	slices.Sort(res.Seeds)
	inf, fresh := q.st[passInferred], q.st[passFresh]
	flag, freshFlag := q.flags(passInferred), q.flags(passFresh)
	for i := range g.edges {
		e := &g.edges[i]
		if q.seedF[e.From] && !q.seedE[g.facets[e.To].Entity] && inf[e.To] != runOK {
			res.Loops++
		}
	}
	dist := q.derive(flag)
	q.stretch = g.anchorStretches()
	for x := range g.entities {
		if q.seedE[x] {
			continue
		}
		en := &g.entities[x]
		a := en.Anchor
		eff := inf[a].effect()
		th := thOf(eff)
		if eff == contract.EffectNone {
			if !flag[a] {
				continue
			}
			eff, th = contract.EffectUnknown, thFlag
		}
		it := ImpactItem{Entity: en.ID, Kind: en.Kind, Status: en.Status, Effect: eff,
			Confidence: contract.ConfidenceInferred, Depth: int(dist[a*numTh+int32(th)])}
		if eff == contract.EffectUnknown {
			it.Stale = !freshFlag[a]
		} else {
			switch {
			case q.st[passObserved][a].effect() == eff:
				it.Confidence = contract.ConfidenceObserved
			case q.st[passDeclared][a].effect() == eff:
				it.Confidence = contract.ConfidenceDeclared
			}
			if d := q.st[passDeclared][a].effect(); d > contract.EffectNone && d < eff {
				it.Firm = d
			}
			it.Holdable = q.st[passHold][a].effect() == eff
			it.Stale = fresh[a].effect() < eff
		}
		it.Via, it.ViaEffect = q.via(x, dist, flag)
		switch eff {
		case contract.EffectStop:
			res.Counts.Stop++
		case contract.EffectCutoff:
			res.Counts.Cutoff++
		case contract.EffectDegrade:
			res.Counts.Degrade++
		default:
			res.Counts.Unknown++
		}
		res.Items = append(res.Items, it)
	}
	slices.SortFunc(res.Items, compareItems)
	if len(res.Items) > maxItems {
		res.Items, res.Truncated = res.Items[:maxItems:maxItems], true
	}
	return res
}

// compareItems orders impact items: effect (worst first), depth, kind, ID.
func compareItems(a, b ImpactItem) int {
	switch {
	case a.Effect != b.Effect:
		return cmp.Compare(b.Effect, a.Effect)
	case a.Depth != b.Depth:
		return cmp.Compare(a.Depth, b.Depth)
	}
	if ra, rb := kindRank(a.Kind), kindRank(b.Kind); ra != rb {
		return cmp.Compare(ra, rb)
	}
	return strings.Compare(string(a.Entity), string(b.Entity))
}

// via picks entity x's first step toward the seeds on the inferred pass:
// among the steps out of any facet of x whose rule gives the atom of x's
// effect from an atom of the target derived one step before x's effect at
// its anchor, the fresh ones first (the edge and the identity stretch from
// its facet to the anchor), then the smallest (rel, to) bytes, then facet
// order. Of the target's atoms it takes the weakest that works (degrade,
// then cut off, then stop). It also returns the effect of the target atom
// the step used (EffectUnknown when it carried the flag).
func (q *impactQuery) via(x int, dist []int32, flag []bool) (Step, contract.Effect) {
	g := q.g
	en := &g.entities[x]
	eff := q.st[passInferred][en.Anchor].effect()
	th := thOf(eff)
	if th < 0 {
		th = thFlag
	}
	want := dist[en.Anchor*numTh+int32(th)] - 1
	if want < 0 {
		return Step{}, contract.EffectNone
	}
	at := func(f int32, k int) bool { return dist[f*numTh+int32(k)] == want }
	type cand struct {
		stale  bool
		rel    contract.Rel
		to     contract.ID
		s, t   int32
		edge   int32
		used   contract.Effect
		joined JoinStep
		hasJ   bool
	}
	var best *cand
	// andDepth reads only the route entity's upstream set, the same for
	// every facet of x: work it out once per via, not per proxies-to edge
	// (A1K-GRA-6), so a route with m upstreams costs O(m), not O(m^2).
	and, andDone := int32(-1), false
	andOf := func(s int32) int32 {
		if !andDone {
			and, andDone = q.andDepth(s, dist), true
		}
		return and
	}
	better := func(c *cand) bool {
		if best == nil {
			return true
		}
		if c.stale != best.stale {
			return !c.stale
		}
		return cmp.Or(strings.Compare(string(c.rel), string(best.rel)), strings.Compare(string(c.to), string(best.to)),
			cmp.Compare(c.s, best.s), cmp.Compare(c.t, best.t)) < 0
	}
	for _, s := range en.Facets {
		js, hasJ := q.stretch[s], s != en.Anchor
		for _, ei := range g.Out(int(s)) {
			e := &g.edges[ei]
			t := e.To
			used := contract.EffectNone
			switch {
			case th == thFlag:
				switch {
				case q.unknownEdge(ei) && at(t, thDegrade):
					used = contract.EffectDegrade
				case q.unknownEdge(ei) && at(t, thCutoff):
					used = contract.EffectCutoff
				case flag[t] && at(t, thFlag):
					used = contract.EffectUnknown
				}
			case q.unknownEdge(ei):
			case e.Rel == contract.RelProxiesTo:
				switch {
				case th == thDegrade && at(t, thDegrade):
					used = contract.EffectDegrade
				case th == thDegrade && at(t, thCutoff):
					used = contract.EffectCutoff
				case th == thStop && downDepth(t, dist) == want && andOf(s) == want:
					used = contract.EffectStop
					if at(t, thCutoff) {
						used = contract.EffectCutoff
					}
				}
			case e.Rel == contract.RelConnectedVia:
				switch {
				case th != thCutoff:
				case at(t, thCutoff) && q.cuts(ei, thCutoff):
					used = contract.EffectCutoff
				case at(t, thStop) && q.cuts(ei, thStop):
					used = contract.EffectStop
				}
			default:
				for k := thDegrade; k <= thStop; k++ {
					if stepTable[q.cls[ei]][1][thState[k]] == thState[th] && at(t, k) {
						used = thEffect[k]
						break
					}
				}
			}
			if used == contract.EffectNone {
				continue
			}
			c := &cand{stale: e.Stale || js.Stale, rel: e.Rel, to: g.entities[g.facets[t].Entity].ID, s: s, t: t,
				edge: ei, used: used, joined: js, hasJ: hasJ}
			if better(c) {
				best = c
			}
		}
	}
	if best == nil {
		return Step{}, contract.EffectNone
	}
	e := &g.edges[best.edge]
	return Step{From: en.ID, Rel: e.Rel, To: best.to, Confidence: e.Confidence, Stale: e.Stale, Join: best.joined, HasJoin: best.hasJ}, best.used
}

// anchorStretches returns, per facet, the identity stretch from it to its
// entity's anchor along the join tree, as joinStretch(f, anchor) gives it:
// the weakest join, the one nearest f on a tie, and whether a facet on the
// way is not Live. An anchor's own entry is zero. One walk from each
// anchor fills it, so it costs O(facets).
func (g *Graph) anchorStretches() []JoinStep {
	out := make([]JoinStep, len(g.facets))
	seen := make([]bool, len(g.facets))
	var queue []int32
	for x := range g.entities {
		a := g.entities[x].Anchor
		seen[a] = true
		queue = append(queue[:0], a)
		for len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			for _, ji := range g.JoinsOf(int(p)) {
				j := &g.joins[ji]
				f := j.A ^ j.B ^ p
				if seen[f] {
					continue
				}
				seen[f] = true
				js := JoinStep{Reason: j.Rule.Reason(), Confidence: j.Confidence,
					Stale: g.facets[f].State != StateLive || g.facets[p].State != StateLive}
				if p != a {
					rest := out[p]
					if rest.Confidence < js.Confidence {
						js.Reason, js.Confidence = rest.Reason, rest.Confidence
					}
					js.Stale = js.Stale || rest.Stale
				}
				out[f] = js
				queue = append(queue, f)
			}
		}
	}
	return out
}

// joinPath returns the joins on the tree path from facet a to facet b of
// one entity, in order from a; ok is false when they are not joined.
func (g *Graph) joinPath(a, b int32) (path []int32, ok bool) {
	if a == b {
		return nil, true
	}
	// A breadth-first walk over the tree from a records each facet's
	// parent join; the path is read back from b.
	prev := map[int32]int32{a: -1}
	for queue := []int32{a}; len(queue) > 0; {
		f := queue[0]
		queue = queue[1:]
		for _, ji := range g.JoinsOf(int(f)) {
			j := &g.joins[ji]
			o := j.A ^ j.B ^ f
			if _, seen := prev[o]; !seen {
				prev[o] = ji
				queue = append(queue, o)
			}
		}
	}
	if _, seen := prev[b]; !seen {
		return nil, false
	}
	for f := b; f != a; {
		ji := prev[f]
		path = append(path, ji)
		j := &g.joins[ji]
		f = j.A ^ j.B ^ f
	}
	slices.Reverse(path)
	return path, true
}

// joinStretch describes the identity stretch between facets a and b of one
// entity along its join tree: the weakest join (the first met from a, on a
// tie) and whether a facet on the stretch is not Live. It reports false
// when a == b or the two are not joined.
func (g *Graph) joinStretch(a, b int32) (JoinStep, bool) {
	path, ok := g.joinPath(a, b)
	if !ok || len(path) == 0 {
		return JoinStep{}, false
	}
	out := JoinStep{Confidence: contract.ConfidenceObserved}
	first := true
	for _, ji := range path {
		j := &g.joins[ji]
		if first || j.Confidence < out.Confidence {
			out.Confidence, out.Reason, first = j.Confidence, j.Rule.Reason(), false
		}
		if g.facets[j.A].State != StateLive || g.facets[j.B].State != StateLive {
			out.Stale = true
		}
	}
	return out, true
}
