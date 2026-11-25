package graph

import (
	"cmp"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Path and needs caps (design 7.4, documented defaults).
const (
	// MaxPaths is the most shortest paths a path query returns.
	MaxPaths = 3
	// MaxHops is the longest path, and the deepest needs closure, in
	// dependency edges.
	MaxHops = 32
	// MaxNeedsItems is the most items a needs result lists.
	MaxNeedsItems = 20000
)

// Direction says which way a path runs.
type Direction string

// Directions. A path query first looks for a forward path (from needs to);
// with none it looks for a reverse one (to needs from).
const (
	DirectionForward Direction = "forward"
	DirectionReverse Direction = "reverse"
)

// PathOptions bounds one path query; a zero field is the default and a
// value above the default is lowered to it.
type PathOptions struct {
	MaxPaths int
	MaxHops  int
}

// Chain is one shortest path between two entities: its hops, from the
// first entity's anchor to the last entity's anchor. Confidence is the
// weakest edge or identity join it uses (the best any facet route through
// these entities and relations reaches); Stale says no fresh route through
// them reaches that confidence (VG-3: relative to the chain's own level).
// A fresh route uses no stale edge, no join with a facet that is not Live,
// and no facet that is not Live outside the chain's cause end, its last
// entity (A1M-4, A1D-1): the last entity's facets are exempt, as an impact
// seed's are, but its joins keep their own filter.
type Chain struct {
	Confidence contract.Confidence
	Stale      bool
	// Start, when HasStart, is the identity stretch inside the first
	// entity, from its anchor to the facet the first edge leaves from.
	Start    JoinStep
	HasStart bool
	Hops     []Step
}

// PathResult answers "how does a depend on b" (design 7.4). From and To
// are the entities asked about (aliases resolved). With Direction reverse
// the hops run from To to From.
type PathResult struct {
	From, To  contract.ID
	Found     bool
	Direction Direction
	Paths     []Chain
}

// chainFilter selects the edges, joins and facets a path route may use:
// confidence at least level; with fresh, no stale edge, no join with a
// facet that is not Live (whatever entity it is in), and no facet that is
// not Live except the cause end's (the entity cause: A1M-4, A1D-1).
type chainFilter struct {
	level contract.Confidence
	fresh bool
	// cause is the entity index of the route's cause end, the far end of
	// the chain, whose facets are exempt from the fresh facet filter. It is
	// read only when fresh is set.
	cause int
}

var chainLevels = []contract.Confidence{contract.ConfidenceObserved, contract.ConfidenceDeclared, contract.ConfidenceInferred}

func (g *Graph) edgePasses(i int32, f chainFilter) bool {
	e := &g.edges[i]
	return e.Confidence >= f.level && (!f.fresh || !e.Stale)
}

func (g *Graph) joinPasses(j *Join, f chainFilter) bool {
	return j.Confidence >= f.level && (!f.fresh || g.facets[j.A].State == StateLive && g.facets[j.B].State == StateLive)
}

// facetPasses says facet x may lie on a route under f: always, unless f is
// fresh; then x is Live or a facet of the cause end.
func (g *Graph) facetPasses(x int32, f chainFilter) bool {
	return !f.fresh || g.facets[x].State == StateLive || int(g.facets[x].Entity) == f.cause
}

// closure returns the facets of one entity reachable from the given facets
// that pass f's facet filter through joins that pass f, in facet order. An
// entity holds a few dozen facets at most, so membership is a linear scan
// (no map).
func (g *Graph) closure(from []int32, f chainFilter) []int32 {
	return g.closureInto(make([]int32, 0, len(from)+2), from, f)
}

// closureInto is closure appending to dst[:0] (dst must not share memory
// with from), for loops that reuse one buffer.
func (g *Graph) closureInto(dst, from []int32, f chainFilter) []int32 {
	out := dst[:0]
	for _, x := range from {
		if !slices.Contains(out, x) && g.facetPasses(x, f) {
			out = append(out, x)
		}
	}
	for i := 0; i < len(out); i++ {
		x := out[i]
		for _, ji := range g.JoinsOf(int(x)) {
			j := &g.joins[ji]
			if o := j.A ^ j.B ^ x; !slices.Contains(out, o) && g.joinPasses(j, f) {
				out = append(out, o)
			}
		}
	}
	slices.Sort(out)
	return out
}

// walker reads the graph forward (from dependents to what they need) or
// in reverse.
type walker struct {
	g   *Graph
	rev bool
}

func (w walker) adj(f int32) []int32 {
	if w.rev {
		return w.g.In(int(f))
	}
	return w.g.Out(int(f))
}

func (w walker) next(ei int32) int32 {
	if w.rev {
		return w.g.edges[ei].From
	}
	return w.g.edges[ei].To
}

// distances is a breadth-first search over entity edges from entity src,
// at most max edges deep; -1 marks an entity not reached.
func (w walker) distances(src, max int) []int32 {
	g := w.g
	dist := make([]int32, len(g.entities))
	for i := range dist {
		dist[i] = -1
	}
	dist[src] = 0
	queue := []int{src}
	for len(queue) > 0 {
		x := queue[0]
		queue = queue[1:]
		if int(dist[x]) == max {
			continue
		}
		adj := g.EntityOut(x)
		if w.rev {
			adj = g.EntityIn(x)
		}
		for _, i := range adj {
			y := int(g.eedges[i].To)
			if w.rev {
				y = int(g.eedges[i].From)
			}
			if dist[y] < 0 {
				dist[y] = dist[x] + 1
				queue = append(queue, y)
			}
		}
	}
	return dist
}

// Path returns up to MaxPaths shortest paths from entity a to entity b
// (design 7.4): a breadth-first search over dependency edges (every
// relation, member-of included) where identity joins cost nothing, at most
// MaxHops edges. Paths are ordered by confidence (best first), then by the
// sequence of (from, rel, to) per hop; a path's confidence counts the
// identity stretches inside every entity it passes, from a's anchor to b's
// anchor, so a facet that only probably belongs never makes a path look
// surer. With no forward path it looks for one from b to a (Direction
// reverse); with neither, Found is false. There is no undirected search.
func Path(g *Graph, a, b contract.ID, o PathOptions) (PathResult, error) {
	if g == nil {
		return PathResult{}, ErrBadQuery
	}
	ea, err := g.resolveEntity(a)
	if err != nil {
		return PathResult{}, err
	}
	eb, err := g.resolveEntity(b)
	if err != nil {
		return PathResult{}, err
	}
	maxPaths, maxHops := capOption(o.MaxPaths, MaxPaths), capOption(o.MaxHops, MaxHops)
	res := PathResult{From: g.entities[ea].ID, To: g.entities[eb].ID}
	if paths := g.paths(ea, eb, maxPaths, maxHops); paths != nil {
		res.Found, res.Direction, res.Paths = true, DirectionForward, paths
	} else if paths := g.paths(eb, ea, maxPaths, maxHops); paths != nil {
		res.Found, res.Direction, res.Paths = true, DirectionReverse, paths
	}
	return res, nil
}

// pathDAG is the shortest-path structure from src to dst.
type pathDAG struct {
	g        *Graph
	src, dst int
	dist     []int32
	on       []bool // entity lies on a shortest path
	good     map[contract.Confidence][]bool
}

// next reports whether facet edge ei steps forward along the DAG.
func (d *pathDAG) next(ei int32) bool {
	e := &d.g.edges[ei]
	x, y := d.g.facets[e.From].Entity, d.g.facets[e.To].Entity
	return d.on[x] && d.on[y] && d.dist[y] == d.dist[x]+1
}

// paths returns the shortest paths from src to dst, or nil with none
// within maxHops.
func (g *Graph) paths(src, dst, maxPaths, maxHops int) []Chain {
	if src == dst {
		return []Chain{{Confidence: contract.ConfidenceObserved, Hops: []Step{}}}
	}
	fw := walker{g: g}
	dist := fw.distances(src, maxHops)
	if dist[dst] < 0 {
		return nil
	}
	back := walker{g: g, rev: true}.distances(dst, int(dist[dst]))
	d := &pathDAG{g: g, src: src, dst: dst, dist: dist, on: make([]bool, len(g.entities)),
		good: map[contract.Confidence][]bool{}}
	var layers [][]int
	for x := range g.entities {
		if dist[x] >= 0 && back[x] >= 0 && dist[x]+back[x] == dist[dst] {
			d.on[x] = true
			for len(layers) <= int(dist[x]) {
				layers = append(layers, nil)
			}
			layers[dist[x]] = append(layers[dist[x]], x)
		}
	}
	for _, c := range chainLevels {
		d.good[c] = d.goodFacets(layers, chainFilter{level: c})
	}
	// Enumerate entity sequences level by level, each in byte order, until
	// maxPaths distinct ones are found.
	type found struct {
		seq   []seqHop
		level contract.Confidence
	}
	var out []found
	listed := map[string]bool{}
	for _, c := range chainLevels {
		if len(out) == maxPaths {
			break
		}
		start := g.entities[src].Anchor
		if !d.good[c][start] {
			continue
		}
		d.enumerate(src, []int32{start}, nil, chainFilter{level: c}, func(seq []seqHop) bool {
			k := seqKey(g, seq)
			if !listed[k] {
				listed[k] = true
				out = append(out, found{seq: slices.Clone(seq), level: c})
			}
			return len(out) < maxPaths
		})
	}
	chains := make([]Chain, len(out))
	for i, f := range out {
		chains[i] = d.realize(f.seq, f.level)
	}
	return chains
}

// goodFacets marks, per facet of an entity on the DAG, whether a chain
// landing there can reach dst's anchor along the DAG with every edge and
// join passing f.
func (d *pathDAG) goodFacets(layers [][]int, f chainFilter) []bool {
	g := d.g
	good := make([]bool, len(g.facets))
	anchorDst := g.entities[d.dst].Anchor
	for k := len(layers) - 1; k >= 0; k-- {
		for _, y := range layers[k] {
			en := &g.entities[y]
			var targets []int32
			if y == d.dst {
				targets = []int32{anchorDst}
			} else {
				for _, fx := range en.Facets {
					for _, ei := range g.Out(int(fx)) {
						if d.next(ei) && g.edgePasses(ei, f) && good[g.edges[ei].To] {
							targets = append(targets, fx)
							break
						}
					}
				}
			}
			// A facet is good when its join closure holds a target.
			for _, fx := range g.closure(targets, f) {
				good[fx] = true
			}
		}
	}
	return good
}

// seqHop is one hop of an entity sequence.
type seqHop struct {
	rel contract.Rel
	to  int
}

func seqKey(g *Graph, seq []seqHop) string {
	var b strings.Builder
	for _, h := range seq {
		b.WriteString(string(h.rel))
		b.WriteByte(' ')
		b.WriteString(string(g.entities[h.to].ID))
		b.WriteByte(' ')
	}
	return b.String()
}

// enumerate walks the entity sequences from entity y (reached at the
// landing facets) to dst in byte order of (rel, to) per hop, following only
// good facets, and calls yield for each; yield returns false to stop.
func (d *pathDAG) enumerate(y int, landing []int32, seq []seqHop, f chainFilter, yield func([]seqHop) bool) bool {
	g := d.g
	if y == d.dst {
		return yield(seq)
	}
	type group struct {
		rel contract.Rel
		to  int
		at  []int32
	}
	byKey := map[seqHop]*group{}
	for _, fx := range g.closure(landing, f) {
		for _, ei := range g.Out(int(fx)) {
			e := &g.edges[ei]
			if !d.next(ei) || !g.edgePasses(ei, f) || !d.good[f.level][e.To] {
				continue
			}
			k := seqHop{rel: e.Rel, to: int(g.facets[e.To].Entity)}
			gr := byKey[k]
			if gr == nil {
				gr = &group{rel: k.rel, to: k.to}
				byKey[k] = gr
			}
			if !slices.Contains(gr.at, e.To) {
				gr.at = append(gr.at, e.To)
			}
		}
	}
	groups := make([]*group, 0, len(byKey))
	for _, gr := range byKey {
		groups = append(groups, gr)
	}
	slices.SortFunc(groups, func(a, b *group) int {
		return cmp.Or(strings.Compare(string(a.rel), string(b.rel)),
			strings.Compare(string(g.entities[a.to].ID), string(g.entities[b.to].ID)))
	})
	for _, gr := range groups {
		slices.Sort(gr.at)
		if !d.enumerate(gr.to, gr.at, append(seq, seqHop{rel: gr.rel, to: gr.to}), f, yield) {
			return false
		}
	}
	return true
}

// realize picks the facet route a chain reports for an entity sequence
// found at level c: a fresh route when one exists at c, else any route at
// c; among those the smallest sequence of facets (departure, landing, ...).
// The fresh route's cause end is dst, the chain's far end.
func (d *pathDAG) realize(seq []seqHop, c contract.Confidence) Chain {
	ch, ok := d.route(seq, chainFilter{level: c, fresh: true, cause: d.dst})
	if !ok {
		ch, _ = d.route(seq, chainFilter{level: c})
		ch.Stale = true
	}
	ch.Confidence = c
	return ch
}

// route builds the smallest facet route for seq under filter f.
func (d *pathDAG) route(seq []seqHop, f chainFilter) (Chain, bool) {
	g := d.g
	n := len(seq)
	ents := make([]int, n+1)
	ents[0] = d.src
	for i, h := range seq {
		ents[i+1] = h.to
	}
	anchorDst := g.entities[d.dst].Anchor
	// feas[k] marks the landing facets in ents[k] from which the rest of
	// the sequence can be completed.
	feas := make([]map[int32]bool, n+1)
	feas[n] = map[int32]bool{}
	for _, fx := range g.closure([]int32{anchorDst}, f) {
		feas[n][fx] = true
	}
	for k := n - 1; k >= 1; k-- {
		var dep []int32
		for _, fx := range g.entities[ents[k]].Facets {
			if d.hopTarget(fx, seq[k], f, feas[k+1]) >= 0 {
				dep = append(dep, fx)
			}
		}
		feas[k] = map[int32]bool{}
		for _, fx := range g.closure(dep, f) {
			feas[k][fx] = true
		}
	}
	var ch Chain
	at := g.entities[d.src].Anchor
	for k := 0; k < n; k++ {
		// The smallest departure facet in the closure of the landing facet
		// with an edge to a feasible landing facet of the next entity.
		var dep, land int32 = -1, -1
		for _, fx := range g.closure([]int32{at}, f) {
			if t := d.hopTarget(fx, seq[k], f, feas[k+1]); t >= 0 {
				dep, land = fx, t
				break
			}
		}
		if dep < 0 {
			return Chain{}, false
		}
		js, has := g.joinStretch(at, dep)
		if k == 0 {
			ch.Start, ch.HasStart = js, has
		} else {
			ch.Hops[k-1].Join, ch.Hops[k-1].HasJoin = js, has
		}
		ei := d.edgeBetween(dep, land, seq[k].rel)
		e := &g.edges[ei]
		ch.Hops = append(ch.Hops, Step{From: g.entities[ents[k]].ID, Rel: e.Rel, To: g.entities[ents[k+1]].ID,
			Confidence: e.Confidence, Stale: e.Stale})
		at = land
	}
	js, has := g.joinStretch(at, anchorDst)
	ch.Hops[n-1].Join, ch.Hops[n-1].HasJoin = js, has
	return ch, true
}

// hopTarget returns the smallest facet in feas that facet fx reaches by an
// edge of the hop's relation into the hop's entity passing f, or -1.
func (d *pathDAG) hopTarget(fx int32, h seqHop, f chainFilter, feas map[int32]bool) int32 {
	g := d.g
	best := int32(-1)
	for _, ei := range g.Out(int(fx)) {
		e := &g.edges[ei]
		if e.Rel == h.rel && int(g.facets[e.To].Entity) == h.to && g.edgePasses(ei, f) && feas[e.To] &&
			(best < 0 || e.To < best) {
			best = e.To
		}
	}
	return best
}

// edgeBetween returns the facet edge from -> to of relation rel.
func (d *pathDAG) edgeBetween(from, to int32, rel contract.Rel) int32 {
	for _, ei := range d.g.Out(int(from)) {
		e := &d.g.edges[ei]
		if e.To == to && e.Rel == rel {
			return ei
		}
	}
	return -1
}

// NeedsOptions bounds one needs query: Dir is contract.DirNeeds (the
// default: what the subject needs) or contract.DirNeededBy (what needs
// the subject). A zero bound is the default; a larger one is lowered.
type NeedsOptions struct {
	Dir      contract.Dir
	MaxDepth int
	MaxItems int
}

// NeedsItem is one entity in a needs closure.
type NeedsItem struct {
	Entity contract.ID
	Kind   contract.Kind
	Status contract.Status
	Seen   contract.Time
	// Confidence is the best chain's confidence (A1Q-16): the highest level
	// c at which a chain of at most MaxDepth edges reaches the entity's
	// anchor from the subject's, every edge and identity join on it at
	// least c (as impact's "highest level whose pass gives that effect").
	// It can be higher than the shortest chain's, when a longer chain is
	// surer.
	Confidence contract.Confidence
	// Depth and Rel come from the reported level's search (A1Q-16): Depth
	// is the fewest dependency edges of a chain at level Confidence from
	// the subject's anchor to the entity's (identity joins cost nothing; an
	// edge between two facets of one entity is a step), from 1. Rel is the
	// relation of the hop next to the subject on such a chain of that
	// length, the smallest (rel, entity) bytes for that hop. Every edge and
	// join of that chain is at least Confidence, so Rel never names a hop
	// weaker than the item's confidence.
	Depth int
	Rel   contract.Rel
	// Stale says no fresh chain reaches the entity at any level (as
	// impact's "the fresh pass gives less"). A fresh chain of at most
	// MaxDepth edges uses no stale edge, no join with a facet that is not
	// Live, and no facet that is not Live except the cause end's (A1M-4,
	// A1M-5, A1D-1). The cause end is the thing whose failure is asked
	// about: the item with DirNeeds, the subject with DirNeededBy. Its
	// facets (every facet of that entity) are exempt from the facet filter,
	// as an impact seed's are; its joins are not, and the dependent end's
	// facets must pass. So Needs(x, DirNeededBy) and Impact seeded with x
	// agree, and so does Needs(s, DirNeeds) on its item x. A holdable item
	// is never stale.
	Stale bool
	// Holdable is the hold predicate of design 7.3 over a whole chain of at
	// most MaxHops edges, identity joins included: every edge has fresh,
	// trusted evidence of confidence observed or declared, every join is
	// observed or declared between Live, trusted facets (the cause end's
	// joins included), and every facet on it but the cause end's is Live
	// and trusted. Such a chain is a fresh, declared-level chain, so
	// Holdable implies Confidence observed or declared and not Stale.
	Holdable bool
}

// NeedsResult is a needs closure (design 7.4; the deps view's source).
type NeedsResult struct {
	Subject contract.ID
	Dir     contract.Dir
	// Items are sorted by depth, kind, then ID.
	Items     []NeedsItem
	Truncated bool
}

// Needs returns the closure of what entity x needs ("where does X run, and
// what does it need"), or with DirNeededBy of what needs x, at most
// MaxHops deep, with the confidence, depth, rel and stale rules of A1Q-16,
// the hold predicate of impact and the cause-end rule of NeedsItem.Stale;
// no effects.
func Needs(g *Graph, x contract.ID, o NeedsOptions) (NeedsResult, error) {
	if g == nil {
		return NeedsResult{}, ErrBadQuery
	}
	dir := o.Dir
	if dir == "" {
		dir = contract.DirNeeds
	}
	if dir != contract.DirNeeds && dir != contract.DirNeededBy {
		return NeedsResult{}, ErrBadQuery
	}
	ex, err := g.resolveEntity(x)
	if err != nil {
		return NeedsResult{}, err
	}
	w := walker{g: g, rev: dir == contract.DirNeededBy}
	maxDepth, maxItems := capOption(o.MaxDepth, MaxHops), capOption(o.MaxItems, MaxNeedsItems)
	// One search per level: an entity is listed when the inferred level's
	// search (every edge and join) reaches its anchor, which is when it
	// lies at most maxDepth entity edges away.
	var lv [3]levelSearch
	for i, c := range chainLevels {
		lv[i] = w.levelChains(ex, maxDepth, chainFilter{level: c})
	}
	fresh := w.causeReach(ex, maxDepth, dir == contract.DirNeededBy, liveFacet(g),
		func(ei int32) bool { return !g.edges[ei].Stale },
		func(j *Join) bool { return g.facets[j.A].State == StateLive && g.facets[j.B].State == StateLive })
	hold := w.causeReach(ex, maxDepth, dir == contract.DirNeededBy, holdFacet(g),
		func(ei int32) bool { return g.EdgeTrusted(int(ei)) },
		func(j *Join) bool {
			return j.Confidence >= contract.ConfidenceDeclared && holdFacet(g)(j.A) && holdFacet(g)(j.B)
		})
	res := NeedsResult{Subject: g.entities[ex].ID, Dir: dir}
	for y := range g.entities {
		a := g.entities[y].Anchor
		if y == ex || lv[len(lv)-1].depth[a] < 0 {
			continue
		}
		en := &g.entities[y]
		it := NeedsItem{Entity: en.ID, Kind: en.Kind, Status: en.Status, Seen: en.Seen, Stale: !fresh[y], Holdable: hold[y]}
		for i, c := range chainLevels {
			if s := &lv[i]; s.depth[a] >= 0 {
				it.Confidence, it.Depth, it.Rel = c, int(s.depth[a]), s.keys[s.label[a]].rel
				break
			}
		}
		res.Items = append(res.Items, it)
	}
	slices.SortFunc(res.Items, func(a, b NeedsItem) int {
		if a.Depth != b.Depth {
			return cmp.Compare(a.Depth, b.Depth)
		}
		if ra, rb := kindRank(a.Kind), kindRank(b.Kind); ra != rb {
			return cmp.Compare(ra, rb)
		}
		return strings.Compare(string(a.Entity), string(b.Entity))
	})
	if len(res.Items) > maxItems {
		res.Items, res.Truncated = res.Items[:maxItems:maxItems], true
	}
	return res, nil
}

// noLabel marks a facet no chain lands on.
const noLabel int32 = 1<<31 - 1

// levelSearch is one level's chains from the subject's anchor: per facet
// the fewest edges (-1 when no chain reaches it) and the smallest first-hop
// label among the chains of that length, an index into keys.
type levelSearch struct {
	depth, label []int32
	keys         []seqHop
}

// levelChains is the 0-1 breadth-first search of the chains whose every
// edge and join passes f, from the subject's anchor, at most maxDepth
// edges (A1Q-16: depth and via come from the reported level's search).
// Joins cost nothing and edges one; an edge between two facets of one
// entity is a step, as in the hold search. keys lists the distinct
// (rel, entity) pairs of the first edges, in byte order. Each layer takes,
// per facet, the smallest label of the edges landing on it, then spreads
// labels through the joins in label order, so a facet's label is the
// smallest first hop among its shortest chains.
func (w walker) levelChains(ex, maxDepth int, f chainFilter) levelSearch {
	g := w.g
	nf := len(g.facets)
	s := levelSearch{depth: make([]int32, nf), label: make([]int32, nf)}
	for i := range s.depth {
		s.depth[i], s.label[i] = -1, noLabel
	}
	// spread assigns depth d and the landing labels to the facets the
	// landing facets reach through joins passing f, smallest label first.
	var queue []int32
	spread := func(landing []int32, land []int32, d int32) []int32 {
		slices.SortFunc(landing, func(a, b int32) int { return cmp.Or(cmp.Compare(land[a], land[b]), cmp.Compare(a, b)) })
		var layer []int32
		for _, l := range landing {
			if s.depth[l] >= 0 {
				continue
			}
			s.depth[l], s.label[l] = d, land[l]
			queue = append(queue[:0], l)
			for len(queue) > 0 {
				x := queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				layer = append(layer, x)
				for _, ji := range g.JoinsOf(int(x)) {
					j := &g.joins[ji]
					if o := j.A ^ j.B ^ x; s.depth[o] < 0 && g.joinPasses(j, f) {
						s.depth[o], s.label[o] = d, land[l]
						queue = append(queue, o)
					}
				}
			}
		}
		return layer
	}
	land := make([]int32, nf)
	for i := range land {
		land[i] = noLabel
	}
	start := g.entities[ex].Anchor
	land[start] = -1
	layer := spread([]int32{start}, land, 0)
	// The first hops: every edge out of layer 0 passing f.
	seen := map[seqHop]bool{}
	for _, u := range layer {
		for _, ei := range w.adj(u) {
			if !g.edgePasses(ei, f) {
				continue
			}
			k := seqHop{rel: g.edges[ei].Rel, to: int(g.facets[w.next(ei)].Entity)}
			if !seen[k] {
				seen[k] = true
				s.keys = append(s.keys, k)
			}
		}
	}
	slices.SortFunc(s.keys, func(a, b seqHop) int {
		return cmp.Or(strings.Compare(string(a.rel), string(b.rel)),
			strings.Compare(string(g.entities[a.to].ID), string(g.entities[b.to].ID)))
	})
	keyIdx := make(map[seqHop]int32, len(s.keys))
	for i, k := range s.keys {
		keyIdx[k] = int32(i)
	}
	var landing []int32
	for d := int32(0); d < int32(maxDepth) && len(layer) > 0; d++ {
		landing = landing[:0]
		for _, u := range layer {
			for _, ei := range w.adj(u) {
				v := w.next(ei)
				if s.depth[v] >= 0 || !g.edgePasses(ei, f) {
					continue
				}
				l := s.label[u]
				if d == 0 {
					l = keyIdx[seqHop{rel: g.edges[ei].Rel, to: int(g.facets[v].Entity)}]
				}
				if land[v] == noLabel {
					landing = append(landing, v)
				}
				land[v] = min(land[v], l)
			}
		}
		layer = spread(landing, land, d+1)
	}
	return s
}

// liveFacet is the fresh chain's facet filter: Live.
func liveFacet(g *Graph) func(int32) bool {
	return func(f int32) bool { return g.facets[f].State == StateLive }
}

// holdFacet is the hold chain's facet filter: Live and trusted.
func holdFacet(g *Graph) func(int32) bool {
	return func(f int32) bool { return g.facets[f].State == StateLive && g.facets[f].Trusted }
}

// causeReach marks, per entity, whether a chain of at most maxDepth edges
// reaches its anchor from the subject's, every edge passing edgeOK, every
// join passing joinOK (joins test their own facets) and every facet
// passing facetOK except the cause end's (A1M-4, A1M-5, A1D-1). With
// subjectCause (DirNeededBy) the subject is the cause end: one search in
// which the subject's facets are exempt. Otherwise (DirNeeds) each item is
// its own cause end, and the subject, the dependent end, must pass: a
// search with no exemption gives the items it reaches, and for each other
// item y with a facet that fails facetOK, a second search admits y's
// facets too. Since a join tests its own facets, a failing facet of y can
// only be entered by an edge; so that search starts from the edges into
// y's failing facets out of the first search's facets, and enters a facet
// only at a depth below the first search's (where the first search was as
// early, it continues with no exemption needed). It costs the part of the
// closure that only y's facets open, per such item.
func (w walker) causeReach(ex, maxDepth int, subjectCause bool, facetOK, edgeOK func(int32) bool, joinOK func(*Join) bool) []bool {
	g := w.g
	out := make([]bool, len(g.entities))
	s := newChainSearch(g)
	start := g.entities[ex].Anchor
	if subjectCause {
		ok := func(f int32) bool { return facetOK(f) || int(g.facets[f].Entity) == ex }
		s.run(w, []facetDepth{{start, 0}}, maxDepth, ok, edgeOK, joinOK, nil, -1)
		for y := range g.entities {
			out[y] = s.depth[g.entities[y].Anchor] >= 0
		}
		return out
	}
	if facetOK(start) {
		s.run(w, []facetDepth{{start, 0}}, maxDepth, facetOK, edgeOK, joinOK, nil, -1)
	}
	clean := s.depth
	for y := range g.entities {
		out[y] = clean[g.entities[y].Anchor] >= 0
	}
	// The edges into failing facets of items the first search missed.
	entries := map[int32][]facetDepth{}
	var items []int32
	for u := range clean {
		if clean[u] < 0 || int(clean[u]) >= maxDepth {
			continue
		}
		for _, ei := range w.adj(int32(u)) {
			v := w.next(ei)
			y := g.facets[v].Entity
			if int(y) == ex || out[y] || facetOK(v) || !edgeOK(ei) {
				continue
			}
			if _, ok := entries[y]; !ok {
				items = append(items, y)
			}
			entries[y] = append(entries[y], facetDepth{v, clean[u] + 1})
		}
	}
	slices.Sort(items)
	d := newChainSearch(g)
	for _, y := range items {
		ok := func(f int32) bool { return facetOK(f) || g.facets[f].Entity == y }
		d.run(w, entries[y], maxDepth, ok, edgeOK, joinOK, clean, g.entities[y].Anchor)
		out[y] = d.depth[g.entities[y].Anchor] >= 0
		d.reset()
	}
	return out
}

// facetDepth is a search seed: a facet reached at a depth.
type facetDepth struct {
	f int32
	d int32
}

// chainSearch is a 0-1 breadth-first search over facets (joins cost
// nothing, edges one), by depth buckets. reset clears only what a run
// touched, so one search serves many runs.
type chainSearch struct {
	g       *Graph
	depth   []int32
	done    []bool
	touched []int32
	buckets [][]int32
}

func newChainSearch(g *Graph) *chainSearch {
	s := &chainSearch{g: g, depth: make([]int32, len(g.facets)), done: make([]bool, len(g.facets))}
	for i := range s.depth {
		s.depth[i] = -1
	}
	return s
}

func (s *chainSearch) reset() {
	for _, f := range s.touched {
		s.depth[f], s.done[f] = -1, false
	}
	s.touched = s.touched[:0]
}

// run searches from the seeds through facets passing facetOK, edges passing
// edgeOK (in the walker's direction) and joins passing joinOK, at most
// maxDepth edges deep. With bound, it enters a facet only at a depth below
// bound's (or where bound is -1). A search seed is entered whatever facetOK
// says of it. With goal at least 0, it stops once it enters facet goal (its
// depth then may not be the least; only whether it is reached counts).
func (s *chainSearch) run(w walker, seeds []facetDepth, maxDepth int, facetOK, edgeOK func(int32) bool, joinOK func(*Join) bool,
	bound []int32, goal int32) {
	g := s.g
	if cap(s.buckets) < maxDepth+1 {
		s.buckets = make([][]int32, maxDepth+1)
	}
	b := s.buckets[:maxDepth+1]
	found := false
	enter := func(f, d int32) {
		if (s.depth[f] >= 0 && s.depth[f] <= d) || (bound != nil && bound[f] >= 0 && d >= bound[f]) {
			return
		}
		if s.depth[f] < 0 {
			s.touched = append(s.touched, f)
		}
		s.depth[f] = d
		b[d] = append(b[d], f)
		found = found || f == goal
	}
	for _, sd := range seeds {
		if int(sd.d) <= maxDepth {
			enter(sd.f, sd.d)
		}
	}
	for d := int32(0); int(d) <= maxDepth; d++ {
		for len(b[d]) > 0 && !found {
			u := b[d][len(b[d])-1]
			b[d] = b[d][:len(b[d])-1]
			if s.done[u] || s.depth[u] != d {
				continue
			}
			s.done[u] = true
			for _, ji := range g.JoinsOf(int(u)) {
				j := &g.joins[ji]
				if v := j.A ^ j.B ^ u; facetOK(v) && joinOK(j) {
					enter(v, d)
				}
			}
			if int(d) == maxDepth {
				continue
			}
			for _, ei := range w.adj(u) {
				if v := w.next(ei); facetOK(v) && edgeOK(ei) {
					enter(v, d+1)
				}
			}
		}
		b[d] = b[d][:0]
	}
}
