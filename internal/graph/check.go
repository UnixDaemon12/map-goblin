package graph

import (
	"errors"
	"slices"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// ErrConfinement is a failed confinement check: the commit is refused,
// nothing is written and the previous graph stays published (Needs you:
// "internal check failed"). It names no facet.
var ErrConfinement = errors.New("graph: internal check failed")

// confinementPanics makes a failed check panic (a test hook, so a test that
// builds a broken graph on purpose can see exactly where).
var confinementPanics = false

// checkConfinement is the after-build check of design 3.5 (4), O(E): no peer
// facet merged without a matching confirm; no peer or ref facet core; no
// peer evidence above inferred; every edge intra-scope except declared
// ones; every union backed by a rule or decision (each entity's join tree
// spans it); no entity with two non-ref facets of one scope; one kind per
// entity except a confirmed peer service with an own container; no split or
// reject pair in one entity (a split always wins). It fails closed: on any
// fault the build gives no graph.
func checkConfinement(g *Graph, decisions []Decision) error {
	err := confinement(g, decisions)
	if err != nil && confinementPanics {
		panic(err)
	}
	return err
}

func confinement(g *Graph, decisions []Decision) error {
	// Every claim confirmed for a (peer, target) pair: a re-confirm after a
	// claim change leaves two (A1Q-2), and the join is backed while either
	// matches.
	confirms := map[[2]FacetKey][][32]byte{}
	merges := map[[2]FacetKey]bool{}
	for _, d := range decisions {
		switch d.Kind {
		case DecideConfirm:
			k := [2]FacetKey{d.Peer, d.Target}
			confirms[k] = append(confirms[k], d.Claim)
		case DecideMerge:
			for _, a := range d.Facets {
				for _, c := range d.Facets {
					merges[[2]FacetKey{a, c}] = true
				}
			}
		}
	}
	for ei := range g.entities {
		e := &g.entities[ei]
		scopes := map[string]bool{}
		kinds := map[contract.Kind]bool{}
		peerFacets := 0
		for _, fi := range e.Facets {
			f := &g.facets[fi]
			if f.Entity != int32(ei) {
				return ErrConfinement
			}
			kinds[f.Kind] = true
			if f.Class == ClassPeer {
				peerFacets++
			}
			if !f.Ref {
				if scopes[f.Key.Scope] {
					return ErrConfinement
				}
				scopes[f.Key.Scope] = true
			}
			if f.Core && (f.Class == ClassPeer || f.Ref || !f.Trusted) {
				return ErrConfinement
			}
		}
		if len(kinds) > 1 && !(len(kinds) == 2 && kinds[contract.KindService] && kinds[contract.KindContainer] && peerFacets > 0) {
			return ErrConfinement
		}
		if len(e.Joins) != len(e.Facets)-1 || !spans(e) {
			return ErrConfinement
		}
		confirmedPeer := map[int32]bool{}
		for _, j := range e.Joins {
			a, c := &g.facets[j.A], &g.facets[j.B]
			switch j.Rule {
			case RuleConfirm:
				p, t := a, c
				if t.Class == ClassPeer {
					p, t = t, p
				}
				claims := confirms[[2]FacetKey{p.Key, t.Key}]
				if p.Class != ClassPeer || t.Class == ClassPeer || j.Confidence != contract.ConfidenceInferred ||
					!slices.Contains(claims, ClaimFingerprint(p.Kind, p.Claims)) {
					return ErrConfinement
				}
				if a.Class == ClassPeer {
					confirmedPeer[j.A] = true
				} else {
					confirmedPeer[j.B] = true
				}
			case RuleMerge:
				if !merges[[2]FacetKey{a.Key, c.Key}] || j.Confidence != contract.ConfidenceDeclared ||
					a.Class == ClassPeer || c.Class == ClassPeer {
					return ErrConfinement
				}
			case RuleUID, RuleMAC, RuleMACIP, RuleIPName, RuleRef:
				if a.Class == ClassPeer || c.Class == ClassPeer {
					return ErrConfinement
				}
				if j.Rule == RuleRef && !a.Ref && !c.Ref {
					return ErrConfinement
				}
				if j.Rule != RuleUID && j.Rule != RuleMAC && j.Confidence != contract.ConfidenceInferred {
					return ErrConfinement
				}
			default:
				return ErrConfinement
			}
		}
		if len(e.Facets) > 1 {
			for _, fi := range e.Facets {
				if g.facets[fi].Class == ClassPeer && !confirmedPeer[fi] {
					return ErrConfinement
				}
			}
		}
	}
	for _, e := range g.edges {
		from, to := &g.facets[e.From], &g.facets[e.To]
		declaredOnly := true
		for _, ev := range e.Evidence {
			if ev.Scope != declaredName {
				declaredOnly = false
				if ev.Scope != from.Key.Scope {
					return ErrConfinement
				}
			} else if ev.Confidence != contract.ConfidenceDeclared {
				return ErrConfinement
			}
			if isPeerScope(ev.Scope) && ev.Confidence != contract.ConfidenceInferred {
				return ErrConfinement
			}
		}
		if !declaredOnly && from.Key.Scope != to.Key.Scope {
			return ErrConfinement
		}
		if from.Class == ClassPeer && e.Confidence != contract.ConfidenceInferred {
			return ErrConfinement
		}
	}
	return cannotLinksHold(g, decisions)
}

// cannotLinksHold checks that no split or reject pair shares an entity
// (A1G-2): for each split, the entities of its present left facets and of
// its present right facets are disjoint; a reject's two facets, when both
// are present, are in different entities.
func cannotLinksHold(g *Graph, decisions []Decision) error {
	ent := func(k FacetKey) (int32, bool) {
		i, ok := g.byKey[k]
		if !ok {
			return 0, false
		}
		return g.facets[i].Entity, true
	}
	for _, d := range decisions {
		switch d.Kind {
		case DecideSplit:
			left := map[int32]bool{}
			for _, k := range d.Left {
				if e, ok := ent(k); ok {
					left[e] = true
				}
			}
			for _, k := range d.Right {
				if e, ok := ent(k); ok && left[e] {
					return ErrConfinement
				}
			}
		case DecideReject:
			a, ok1 := ent(d.Peer)
			c, ok2 := ent(d.Target)
			if ok1 && ok2 && a == c {
				return ErrConfinement
			}
		}
	}
	return nil
}

// spans reports whether an entity's join tree connects all its facets.
func spans(e *Entity) bool {
	if len(e.Facets) <= 1 {
		return true
	}
	adj := map[int32][]int32{}
	for _, j := range e.Joins {
		adj[j.A] = append(adj[j.A], j.B)
		adj[j.B] = append(adj[j.B], j.A)
	}
	seen := map[int32]bool{e.Facets[0]: true}
	stack := []int32{e.Facets[0]}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, y := range adj[x] {
			if !seen[y] {
				if !slices.Contains(e.Facets, y) {
					return false
				}
				seen[y] = true
				stack = append(stack, y)
			}
		}
	}
	return len(seen) == len(e.Facets)
}
