package graph

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Assignment is the persisted map of entity IDs (design 2.4, in state.json
// with deltas in the journal): each live ID's founder and members, aliases
// left by merges and splits, and entity tombstones. Every list is sorted by
// ID.
type Assignment struct {
	Live    []AssignRec
	Aliases []AliasRec
	Tombs   []TombRec
}

// AssignRec is one live entity ID.
type AssignRec struct {
	ID contract.ID
	// Founder and N derived the ID; the founder stays recorded when it
	// leaves (the ID is pinned).
	Founder FacetKey
	N       int
	// Class is the founder's class (classTrusted, classRef, classPeer):
	// the ID stays with entities anchored in that class (A1G-3).
	Class uint8
	// Members are the entity's facets at the last build, sorted.
	Members []FacetKey
	Created contract.Time
}

// AliasRec is an ID absorbed by a merge, or left by a split, pointing at the
// entity holding most of its members.
type AliasRec struct {
	ID      contract.ID
	Target  contract.ID
	Founder FacetKey
	N       int
	Until   contract.Time
}

// TombRec is an ID whose members all left; kept 7 days, and at most its
// founding scope's facet cap of them per founding scope (R1112-I-1), and
// MaxEntities of them with an own or declared founder and MaxPeerEntities
// with a peer founder, the oldest purged first (A1K-GRA-1, R11R-5).
type TombRec struct {
	ID      contract.ID
	Founder FacetKey
	N       int
	Gone    contract.Time
}

// Delta is the change from one assignment to the next, as journaled in an
// `assign` record. Every list is sorted by ID.
type Delta struct {
	Set     []AssignRec
	Unset   []contract.ID
	Alias   []AliasRec
	Unalias []contract.ID
	Tomb    []TombRec
	Untomb  []contract.ID
}

// Empty reports whether the delta changes nothing.
func (d Delta) Empty() bool {
	return len(d.Set)+len(d.Unset)+len(d.Alias)+len(d.Unalias)+len(d.Tomb)+len(d.Untomb) == 0
}

// Assignment defaults (design 2.4, D15).
const (
	// AliasKeep is how long an alias resolves (documented default).
	AliasKeep = 180 * 24 * 3600
	// AliasFactor caps aliases at this many times the entity count.
	AliasFactor = 4
	// EntityTombKeep is how long an entity tombstone stays (contract value).
	EntityTombKeep = 7 * 24 * 3600
	// MaxIDSteps is the highest n tried; one more collision is an error.
	MaxIDSteps = 7
)

// ErrIDCollision is an eighth derivation collision: a bug or a misused key.
var ErrIDCollision = errors.New("graph: id-collision")

// Apply returns the assignment a delta produces from a.
func (a *Assignment) Apply(d Delta) *Assignment {
	out := &Assignment{}
	if a == nil {
		a = &Assignment{}
	}
	out.Live = applyRecs(a.Live, d.Set, d.Unset, func(r AssignRec) contract.ID { return r.ID })
	out.Aliases = applyRecs(a.Aliases, d.Alias, d.Unalias, func(r AliasRec) contract.ID { return r.ID })
	out.Tombs = applyRecs(a.Tombs, d.Tomb, d.Untomb, func(r TombRec) contract.ID { return r.ID })
	return out
}

func applyRecs[T any](prev, set []T, unset []contract.ID, id func(T) contract.ID) []T {
	m := map[contract.ID]T{}
	for _, r := range prev {
		m[id(r)] = r
	}
	for _, u := range unset {
		delete(m, u)
	}
	for _, r := range set {
		m[id(r)] = r
	}
	var out []T // nil when empty, as a decoded assignment is
	for _, r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, func(x, y T) int { return strings.Compare(string(id(x)), string(id(y))) })
	return out
}

// diffAssignment returns the delta from prev to next.
func diffAssignment(prev, next *Assignment) Delta {
	var d Delta
	d.Set, d.Unset = diffRecs(prev.Live, next.Live, func(r AssignRec) contract.ID { return r.ID }, equalAssign)
	d.Alias, d.Unalias = diffRecs(prev.Aliases, next.Aliases, func(r AliasRec) contract.ID { return r.ID },
		func(x, y AliasRec) bool { return x == y })
	d.Tomb, d.Untomb = diffRecs(prev.Tombs, next.Tombs, func(r TombRec) contract.ID { return r.ID },
		func(x, y TombRec) bool { return x == y })
	return d
}

func equalAssign(x, y AssignRec) bool {
	return x.ID == y.ID && x.Founder == y.Founder && x.N == y.N && x.Class == y.Class && x.Created == y.Created &&
		slices.Equal(x.Members, y.Members)
}

func diffRecs[T any](prev, next []T, id func(T) contract.ID, eq func(T, T) bool) ([]T, []contract.ID) {
	pm := map[contract.ID]T{}
	for _, r := range prev {
		pm[id(r)] = r
	}
	nm := map[contract.ID]bool{}
	var set []T
	for _, r := range next {
		nm[id(r)] = true
		if p, ok := pm[id(r)]; !ok || !eq(p, r) {
			set = append(set, r)
		}
	}
	var unset []contract.ID
	for _, r := range prev {
		if !nm[id(r)] {
			unset = append(unset, id(r))
		}
	}
	return set, unset
}

// cluster is one entity-to-be: its sorted members, its anchor, and each
// member's class (rank, parallel to members; nil reads as all trusted).
// noTomb says the anchor's facet key is a stub's whose strong uids disagree
// with the anchor's (R1112-N-2): the cluster is another thing than the one
// the stub remembers, and takes no entity tombstone's ID, by founder or by
// derivation.
//
// uids holds each member's strong uid values (uidValues), for the members
// that have any: the anchor's derive a new ID (ID v2), and an alias or
// tombstone is reclaimed by its founder only when the founder's uids
// derive the record's ID again, so a reused native key with another strong
// uid never takes its predecessor's ID, whatever records are left (C-015).
type cluster struct {
	members []FacetKey
	anchor  FacetKey
	rank    []uint8
	noTomb  bool
	uids    map[FacetKey][]string
}

// Facet classes for ID inheritance (design 4.5's anchor precedence): a
// trusted non-ref facet, a ref facet, a peer facet.
const (
	classTrusted uint8 = iota
	classRef
	classPeer
	numClasses
)

// assign gives every cluster an ID (design 2.4 with CONS-8). An ID belongs
// to its founder's class (A1G-3: trusted non-ref, ref, peer; design 4.1:
// refs lose every founder tie-break, and peers are below refs): a cluster
// whose anchor is of class k takes, keeps or reclaims only IDs whose
// founder is of class k, counting only its class-k members, so an older
// proxy ref or peer facet never lends its ID to an own thing, and an own
// thing's ID never follows a ref or peer facet away.
//  1. Inherit by overlap: pairs (cluster, previous ID of the cluster's
//     class) sharing a member of that class are sorted by (the cluster
//     holds the ID's recorded founder first, share desc, created asc, ID
//     asc) and assigned greedily.
//  2. A cluster left without one reclaims the alias or tombstone whose
//     recorded founder it holds as a member of its class, and whose ID that
//     founder's strong uids derive again (smallest founder first), else
//     derives Entity(anchor, uids, n) with the smallest n whose ID no other
//     cluster holds. A derived ID found among aliases or tombstones is
//     reclaimed. A cluster.noTomb takes a tombstone's ID never, by founder
//     or by derivation: it reclaims only an alias, and its derivation
//     passes over a tombstoned ID as over a held one (R1112-N-2).
//  3. A previous ID whose class-mates among its members partly survive
//     becomes an alias to the cluster holding most of them; one with none
//     becomes a tombstone.
//
// Each live record keeps its founder's class, so the rule holds after the
// founder left. IDs are re-derived from the anchor, so after the loss of state.json, or a return
// after the tombstone expired, an ID is unchanged when the entity's anchor
// is its founder and the strong uid set still matches the founding set.
// UID drift can change the re-derived ID even with the same anchor.
// Clusters without an ID are handled in anchor-key
// order, so the result is deterministic.
//
// Entity tombstones have two bounds (capEntityTombs), the oldest (by
// tombstone time, then ID) purged first: per founding scope, at most that
// scope's facet cap of them (R1112-I-1), so one scope's churn never purges
// another scope's tombstone while its class is under its cap; and per class,
// at most MaxEntities with an own or declared founder and MaxPeerEntities
// with a peer founder (A1K-GRA-1, R11R-5), so a peer's churn never purges
// an own one. Losing one early loses what its expiry loses: its ID answers
// not-found rather than gone, and only an entity whose anchor founded it
// gets it back (by deriving it again). A cluster whose anchor is a stub's
// key while the stub's strong uids disagree takes no tombstoned ID
// (R1112-N-2, cluster.noTomb).
//
// It runs in time near linear in the clusters' members and the previous
// records (A1K-GRA-2): step 2 looks up, through an index by recorded
// founder, only the aliases and tombstones founded by the cluster's own
// class-mates, and step 3 counts a vanished record's shares through an
// index from member to cluster. Both pick what a scan of every record and
// every cluster would.
func assign(cs []cluster, prev *Assignment, key IDKey, t contract.Time) ([]contract.ID, *Assignment, error) {
	if prev == nil {
		prev = &Assignment{}
	}
	ids := make([]contract.ID, len(cs))
	taken := map[contract.ID]int{}
	owner := map[FacetKey]int{} // facet -> previous live record index
	for i, r := range prev.Live {
		for _, m := range r.Members {
			owner[m] = i
		}
	}
	present := map[FacetKey]uint8{} // every member's class
	for _, c := range cs {
		for i, m := range c.members {
			if c.rank != nil {
				present[m] = c.rank[i]
			} else {
				present[m] = classTrusted
			}
		}
	}
	classOf := func(k FacetKey) uint8 { return present[k] } // members only
	member := make([]map[FacetKey]bool, len(cs))
	kc := make([]uint8, len(cs)) // each cluster's class: its anchor's
	type pair struct {
		c, p, share int
		founder     bool
	}
	var pairs []pair
	for ci, c := range cs {
		member[ci] = make(map[FacetKey]bool, len(c.members))
		kc[ci] = classOf(c.anchor)
		shares := map[int]int{}
		for _, m := range c.members {
			member[ci][m] = true
			if classOf(m) != kc[ci] {
				continue
			}
			if p, ok := owner[m]; ok && prev.Live[p].Class == kc[ci] {
				shares[p]++
			}
		}
		for p, s := range shares {
			pairs = append(pairs, pair{c: ci, p: p, share: s})
		}
	}
	for i := range pairs {
		pairs[i].founder = member[pairs[i].c][prev.Live[pairs[i].p].Founder]
	}
	slices.SortFunc(pairs, func(x, y pair) int {
		if x.founder != y.founder {
			if x.founder {
				return -1
			}
			return 1
		}
		px, py := prev.Live[x.p], prev.Live[y.p]
		return cmp.Or(cmp.Compare(y.share, x.share), cmp.Compare(px.Created.Unix(), py.Created.Unix()),
			strings.Compare(string(px.ID), string(py.ID)), cmp.Compare(x.c, y.c))
	})
	used := map[int]bool{}
	recOf := make([]AssignRec, len(cs))
	for _, pr := range pairs {
		if ids[pr.c] != "" || used[pr.p] {
			continue
		}
		used[pr.p] = true
		r := prev.Live[pr.p]
		ids[pr.c] = r.ID
		taken[r.ID] = pr.c
		recOf[pr.c] = AssignRec{ID: r.ID, Founder: r.Founder, N: r.N, Class: r.Class, Created: r.Created}
	}
	aliases := map[contract.ID]AliasRec{}
	for _, a := range prev.Aliases {
		aliases[a.ID] = a
	}
	tombs := map[contract.ID]TombRec{}
	for _, tb := range prev.Tombs {
		tombs[tb.ID] = tb
	}
	order := make([]int, 0, len(cs))
	for ci := range cs {
		if ids[ci] == "" {
			order = append(order, ci)
		}
	}
	slices.SortFunc(order, func(x, y int) int { return cmp.Or(compareFacetKey(cs[x].anchor, cs[y].anchor), cmp.Compare(x, y)) })
	// The aliases, then the tombstones, by recorded founder, each list in
	// record order: a cluster considers only those its class-mates founded.
	type founded struct {
		id   contract.ID
		n    int
		tomb bool
	}
	byFounder := map[FacetKey][]founded{}
	for _, a := range prev.Aliases {
		byFounder[a.Founder] = append(byFounder[a.Founder], founded{a.ID, a.N, false})
	}
	for _, tb := range prev.Tombs {
		byFounder[tb.Founder] = append(byFounder[tb.Founder], founded{tb.ID, tb.N, true})
	}
	for _, ci := range order {
		// Reclaim the alias or tombstone whose recorded founder is here.
		var best *FacetKey
		var bestID contract.ID
		var bestN int
		consider := func(id contract.ID, f FacetKey, n int) {
			if _, tk := taken[id]; tk || !member[ci][f] || classOf(f) != kc[ci] {
				return
			}
			// The founder's uids must derive the record's ID again: the
			// same founder key with other strong uids is another thing.
			if key.Entity(f, cs[ci].uids[f], n) != id {
				return
			}
			if best == nil || compareFacetKey(f, *best) < 0 || f == *best && id < bestID {
				fc := f
				best, bestID, bestN = &fc, id, n
			}
		}
		for _, m := range cs[ci].members {
			if classOf(m) != kc[ci] {
				continue
			}
			for _, r := range byFounder[m] {
				if !r.tomb || !cs[ci].noTomb {
					consider(r.id, m, r.n)
				}
			}
		}
		if best != nil {
			ids[ci] = bestID
			taken[bestID] = ci
			recOf[ci] = AssignRec{ID: bestID, Founder: *best, N: bestN, Class: kc[ci], Created: t}
			delete(aliases, bestID)
			delete(tombs, bestID)
			continue
		}
		found := false
		for n := 0; n <= MaxIDSteps; n++ {
			id := key.Entity(cs[ci].anchor, cs[ci].uids[cs[ci].anchor], n)
			if _, tk := taken[id]; tk {
				continue
			}
			if _, tb := tombs[id]; tb && cs[ci].noTomb {
				continue
			}
			ids[ci] = id
			taken[id] = ci
			recOf[ci] = AssignRec{ID: id, Founder: cs[ci].anchor, N: n, Class: kc[ci], Created: t}
			delete(aliases, id)
			delete(tombs, id)
			found = true
			break
		}
		if !found {
			return nil, nil, ErrIDCollision
		}
	}
	next := &Assignment{}
	for ci := range cs {
		r := recOf[ci]
		r.Members = slices.Clone(cs[ci].members)
		next.Live = append(next.Live, r)
	}
	// Leftovers: aliases or tombstones. A record's share of a cluster is
	// counted from its own members, through the cluster each belongs to;
	// clusters it shares nothing with never win.
	clusterOf := make(map[FacetKey]int, len(present))
	for ci, c := range cs {
		for _, m := range c.members {
			clusterOf[m] = ci
		}
	}
	share := map[int]int{}
	var touched []int
	for pi, r := range prev.Live {
		if _, tk := taken[r.ID]; tk || used[pi] {
			continue
		}
		bestC, bestShare := -1, 0
		rk := r.Class
		touched = touched[:0]
		for _, m := range r.Members {
			if ci, ok := clusterOf[m]; ok && classOf(m) == rk {
				if share[ci] == 0 {
					touched = append(touched, ci)
				}
				share[ci]++
			}
		}
		slices.Sort(touched)
		for _, ci := range touched {
			s := share[ci]
			delete(share, ci)
			if s > bestShare || s == bestShare && s > 0 && ids[ci] < ids[bestC] {
				bestC, bestShare = ci, s
			}
		}
		if bestC >= 0 {
			aliases[r.ID] = AliasRec{ID: r.ID, Target: ids[bestC], Founder: r.Founder, N: r.N, Until: t.Add(AliasKeep)}
		} else {
			tombs[r.ID] = TombRec{ID: r.ID, Founder: r.Founder, N: r.N, Gone: t}
		}
	}
	// Aliases follow their target when it became an alias itself; expired
	// ones go; the cap keeps the newest.
	live := map[contract.ID]bool{}
	for _, id := range ids {
		live[id] = true
	}
	for id, a := range aliases {
		if live[id] || !t.Before(a.Until) {
			delete(aliases, id)
			continue
		}
		for hops := 0; hops < 8 && !live[a.Target]; hops++ {
			nx, ok := aliases[a.Target]
			if !ok {
				break
			}
			a.Target = nx.Target
		}
		aliases[id] = a
	}
	for id, tb := range tombs {
		if live[id] || t.Unix() >= tb.Gone.Unix()+EntityTombKeep {
			delete(tombs, id)
		}
	}
	for _, a := range aliases {
		next.Aliases = append(next.Aliases, a)
	}
	if limit := AliasFactor * len(cs); len(next.Aliases) > limit {
		slices.SortFunc(next.Aliases, func(x, y AliasRec) int {
			return cmp.Or(cmp.Compare(y.Until.Unix(), x.Until.Unix()), strings.Compare(string(x.ID), string(y.ID)))
		})
		next.Aliases = next.Aliases[:limit]
	}
	for _, tb := range tombs {
		next.Tombs = append(next.Tombs, tb)
	}
	next.Tombs = capEntityTombs(next.Tombs)
	slices.SortFunc(next.Live, func(x, y AssignRec) int { return strings.Compare(string(x.ID), string(y.ID)) })
	slices.SortFunc(next.Aliases, func(x, y AliasRec) int { return strings.Compare(string(x.ID), string(y.ID)) })
	slices.SortFunc(next.Tombs, func(x, y TombRec) int { return strings.Compare(string(x.ID), string(y.ID)) })
	return ids, next, nil
}

// capEntityTombs bounds the entity tombstones twice, purging the oldest
// (by tombstone time, then ID) first. Per founding scope it keeps at most
// that scope's facet cap of them (founderTombCap, R1112-I-1), as capTombs
// keeps a scope's item tombstones: a scope's churn then purges only its own
// tombstones early. Above that, per class, it keeps at most MaxEntities
// whose founder is an own or declared facet and MaxPeerEntities whose
// founder is a peer facet (A1K-GRA-1); the two class caps are apart as the
// budgets are (A1G-6), so a peer's churn never purges an own ID's tombstone
// early (R11R-5). Residual: the class cap can still purge one scope's
// tombstone for other scopes' churn, but only once the scopes of that class
// hold more tombstones together than the class cap. The order of what it
// keeps is the caller's to set. When no cap can bind (tombCapsMayBind) it
// returns tombs at once, as round 12's single count did (R13C-P-2).
func capEntityTombs(tombs []TombRec) []TombRec {
	if !tombCapsMayBind(tombs) {
		return tombs
	}
	perScope := map[string]int{}
	for _, tb := range tombs {
		perScope[tb.Founder.Scope]++
	}
	drop := map[string]int{}
	ownKept, peerKept := 0, 0
	for sc, n := range perScope {
		k := min(n, founderTombCap(sc))
		if k < n {
			drop[sc] = n - k
		}
		if (FacetKey{Scope: sc}).peer() {
			peerKept += k
		} else {
			ownKept += k
		}
	}
	dropOwn, dropPeer := max(0, ownKept-MaxEntities), max(0, peerKept-MaxPeerEntities)
	if len(drop) == 0 && dropOwn == 0 && dropPeer == 0 {
		return tombs
	}
	slices.SortFunc(tombs, func(x, y TombRec) int {
		return cmp.Or(cmp.Compare(x.Gone.Unix(), y.Gone.Unix()), strings.Compare(string(x.ID), string(y.ID)))
	})
	// One pass, oldest first: a scope's oldest go first while it is over its
	// cap, then a class's oldest of what the scopes keep.
	kept := tombs[:0]
	for _, tb := range tombs {
		switch sc := tb.Founder.Scope; {
		case drop[sc] > 0:
			drop[sc]--
		case tb.Founder.peer() && dropPeer > 0:
			dropPeer--
		case !tb.Founder.peer() && dropOwn > 0:
			dropOwn--
		default:
			kept = append(kept, tb)
		}
	}
	return kept
}

// founderTombCap is the facet cap of an entity tombstone's founding scope
// (R1112-I-1): an own scope's (its source type's cap, DefaultMaxBatchFacets
// for a type no longer registered), the largest peer policy's for a peer
// scope (the scope string does not name its view; only graph v1 has
// facets), and MaxDecisions for the declared scope, whose facets are
// decisions.
func founderTombCap(scope string) int {
	switch {
	case scope == declaredName:
		return MaxDecisions
	case (FacetKey{Scope: scope}).peer():
		return peerTombCap()
	}
	if s, err := ParseScope(scope, "", 0); err == nil && s.class == ClassOwn {
		return s.maxFacets()
	}
	return DefaultMaxBatchFacets
}

// peerTombCap is every peer scope's founderTombCap: the largest peer
// policy's facet cap.
func peerTombCap() int {
	n := 0
	for _, p := range peerPolicies {
		n = max(n, p.maxFacets)
	}
	return n
}

// tombGroups bounds the groups tombCapsMayBind counts in; past it, it
// answers true and capEntityTombs counts by scope.
const tombGroups = 16

// tombCapsMayBind reports whether a cap of capEntityTombs may bind on tombs
// (R13C-P-2). It is the whole cost of the common case, where none binds:
// one pass with no map and no allocation, counting together the tombstones
// of one source type's scopes (founder scope "atlas.<type>.<n>", up to
// tombGroups types), of the peer scopes, and of the other scopes (the
// declared one, and scope strings no table reads). No scope holds more of
// them than its group, and no scope's founderTombCap is below its group's
// cap: the type's facet cap (a scope string of the type that does not parse
// has DefaultMaxBatchFacets, which no type's cap exceeds), peerTombCap, and
// MaxDecisions for the others. So when no group is over its cap and
// neither class over its own, no scope cap and no class cap binds. Only
// when the peers together exceed peerTombCap does it count the peer
// tombstones by scope, in a second pass, with no map either. Past
// tombGroups types or peer scopes it answers true.
func tombCapsMayBind(tombs []TombRec) bool {
	type group struct {
		prefix string // "atlas.<type>."
		n, cap int
	}
	var gs [tombGroups]group
	ng, last := 0, -1
	peer, other := 0, 0
	for i := range tombs {
		sc := tombs[i].Founder.Scope
		if last >= 0 && strings.HasPrefix(sc, gs[last].prefix) {
			gs[last].n++
			continue
		}
		if strings.HasPrefix(sc, "peer.") {
			peer++
			continue
		}
		j := -1
		if strings.HasPrefix(sc, "atlas.") {
			j = strings.IndexByte(sc[len("atlas."):], '.')
		}
		if j <= 0 {
			other++
			continue
		}
		prefix := sc[:len("atlas.")+j+1]
		last = -1
		for k := range gs[:ng] {
			if gs[k].prefix == prefix {
				last = k
				break
			}
		}
		if last < 0 {
			if ng == tombGroups {
				return true
			}
			c := DefaultMaxBatchFacets
			if t := lookupSourceType(prefix[len("atlas.") : len(prefix)-1]); t != nil {
				c = Scope{class: ClassOwn, typ: t}.maxFacets()
			}
			last, ng = ng, ng+1
			gs[last] = group{prefix: prefix, cap: c}
		}
		gs[last].n++
	}
	own := other
	for _, g := range gs[:ng] {
		if g.n > g.cap {
			return true
		}
		own += g.n
	}
	if other > MaxDecisions || own > MaxEntities || peer > MaxPeerEntities {
		return true
	}
	if c := peerTombCap(); peer > c {
		// The peers together hold more than one peer scope may: count
		// them by scope, keyed by the scope string's last 8 bytes (its
		// pair ID's). Every peer scope has the same cap, so two scopes
		// counted together (their keys agree) can only make the answer
		// true more often.
		var ps [tombGroups]struct {
			key uint64
			n   int
		}
		np := 0
		for i := range tombs {
			sc := tombs[i].Founder.Scope
			if !strings.HasPrefix(sc, "peer.") {
				continue
			}
			var key uint64
			for j := max(0, len(sc)-8); j < len(sc); j++ {
				key = key<<8 | uint64(sc[j])
			}
			k := 0
			for k < np && ps[k].key != key {
				k++
			}
			if k == np {
				if np == tombGroups {
					return true
				}
				ps[k].key, np = key, np+1
			}
			if ps[k].n++; ps[k].n > c {
				return true
			}
		}
	}
	return false
}
