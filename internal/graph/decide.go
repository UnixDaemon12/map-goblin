package graph

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// FacetKey identifies a facet: its scope string and its native key. Facet
// keys are fixed functions of the source, so decisions keyed by them survive
// rescans, restarts, the loss of state.json and long absences (design 4.4).
// A facet key can hold names and MACs: it never appears in a log line, an
// error or a contract shape.
type FacetKey struct {
	Scope  string
	Native string
}

func compareFacetKey(a, b FacetKey) int {
	return cmp.Or(strings.Compare(a.Scope, b.Scope), strings.Compare(a.Native, b.Native))
}

func (f FacetKey) valid() bool { return f.Scope != "" && f.Native != "" && len(f.Native) <= 300 }

func (f FacetKey) peer() bool { return strings.HasPrefix(f.Scope, "peer.") }

// DecisionKind names a manual decision (design 4.4).
type DecisionKind string

// Decision kinds.
const (
	// DecideSplit: cannot-link every left/right pair; always wins.
	DecideSplit DecisionKind = "split"
	// DecideReject: a peer facet and a target never join; the suggestion
	// never returns.
	DecideReject DecisionKind = "reject"
	// DecideMerge: must-link, join confidence declared.
	DecideMerge DecisionKind = "merge"
	// DecideConfirm: a cross-tool join bound to the peer's claim
	// fingerprint (design 3.4).
	DecideConfirm DecisionKind = "confirm"
	// DecideIgnoreKey: that claim value is never a key.
	DecideIgnoreKey DecisionKind = "ignore-key"
	// DecideAcceptConflict: silences one conflict ID.
	DecideAcceptConflict DecisionKind = "accept-conflict"
	// DecideAcceptDrop: single use; the scope's next complete fetch passes
	// the mass-disappearance guard.
	DecideAcceptDrop DecisionKind = "accept-drop"
	// DecideDeclareEntity: a facet in atlas.declared whose native key is the
	// decision ID.
	DecideDeclareEntity DecisionKind = "declare-entity"
	// DecideDeclareEdge: a declared edge between two facets.
	DecideDeclareEdge DecisionKind = "declare-edge"
)

var decisionKinds = []DecisionKind{DecideSplit, DecideReject, DecideMerge, DecideConfirm, DecideIgnoreKey,
	DecideAcceptConflict, DecideAcceptDrop, DecideDeclareEntity, DecideDeclareEdge}

// Decision is one manual decision. Only the members of its kind are used.
type Decision struct {
	ID   contract.ID
	Kind DecisionKind
	// Left and Right are a split's two sides.
	Left, Right []FacetKey
	// Facets are a merge's facets.
	Facets []FacetKey
	// Peer and Target are a reject's or confirm's facets.
	Peer, Target FacetKey
	// Claim is a confirm's claim fingerprint (ClaimFingerprint).
	Claim [32]byte
	// Class, Value and KeyScope name an ignored key; an empty KeyScope
	// matches the value in every network scope.
	Class    ClaimClass
	Value    string
	KeyScope string
	// Conflict is an accepted conflict's ID.
	Conflict contract.ID
	// Scope is an accept-drop's scope string.
	Scope string
	// Entity is a declared entity.
	Entity DeclaredEntity
	// Edge is a declared edge.
	Edge DeclaredEdge
	// Created is when the decision was made.
	Created contract.Time
}

// DeclaredEntity is what declare-entity says about a thing.
type DeclaredEntity struct {
	Kind  contract.Kind
	Form  string
	Label string
	Attrs map[string]string
}

// DeclaredEdge is a declared edge between two facets.
type DeclaredEdge struct {
	From FacetKey
	Rel  contract.Rel
	Need contract.Need
	To   FacetKey
}

// MaxDecisions is the cap on stored decisions (design 4.4).
const MaxDecisions = 10000

// Decision errors; they carry no input.
var (
	ErrDecision          = errors.New("graph: bad decision")
	ErrDecisionDuplicate = errors.New("graph: duplicate decision")
	ErrDecisionConflict  = errors.New("graph: decision contradicts a split")
	ErrDecisionMissing   = errors.New("graph: no such decision")
	ErrDecisionCap       = errors.New("graph: too many decisions")
)

// Decisions is the set of decisions, kept sorted by ID.
type Decisions struct{ list []Decision }

// NewDecisions builds a set from a loaded list. It refuses an invalid
// decision, a duplicate ID or more than MaxDecisions. A hand-edited list
// whose merges contradict its splits loads anyway: at build, splits win and
// the merge raises conflict.decision.
func NewDecisions(ds []Decision) (*Decisions, error) {
	if len(ds) > MaxDecisions {
		return nil, ErrDecisionCap
	}
	out := &Decisions{}
	for _, d := range ds {
		if err := validDecision(d); err != nil {
			return nil, err
		}
		out.list = append(out.list, cloneDecision(d))
	}
	slices.SortFunc(out.list, func(a, b Decision) int { return strings.Compare(string(a.ID), string(b.ID)) })
	for i := 1; i < len(out.list); i++ {
		if out.list[i].ID == out.list[i-1].ID {
			return nil, ErrDecisionDuplicate
		}
	}
	return out, nil
}

// List returns a copy of the decisions, sorted by ID.
func (d *Decisions) List() []Decision {
	if d == nil {
		return nil
	}
	out := make([]Decision, len(d.list))
	for i, x := range d.list {
		out[i] = cloneDecision(x)
	}
	return out
}

// Len returns the number of decisions.
func (d *Decisions) Len() int {
	if d == nil {
		return 0
	}
	return len(d.list)
}

// Clone returns an independent copy.
func (d *Decisions) Clone() *Decisions {
	if d == nil {
		return &Decisions{}
	}
	return &Decisions{list: d.List()}
}

// DecisionChange is what Add changed beyond adding the decision: merges a
// new split narrowed (journaled as decision.removed of the old one and
// decision.added of the new one) or removed.
type DecisionChange struct {
	Removed []Decision
	Added   []Decision
}

// Add adds x. It refuses an invalid or duplicate decision, a merge that
// contradicts a split (naming nothing: the caller shows the split), a second
// pending accept-drop for one scope, and, when g is given, a merge across
// kinds or of two non-ref facets of one scope, and a confirm whose facets
// cannot join. A confirm replaces every earlier confirm of the same (peer,
// target) pair (the "claim changed, confirm again" flow, A1Q-2): the old
// ones are returned in Removed. A split that crosses a manual merge narrows
// that merge to the facets outside the split's right side, or removes it
// when fewer than two remain; nextID mints the narrowed merge's ID (the
// store derives it from the commit and index).
func (d *Decisions) Add(x Decision, g *Graph, nextID func() contract.ID) (DecisionChange, error) {
	var ch DecisionChange
	if err := validDecision(x); err != nil {
		return ch, err
	}
	if len(d.list) >= MaxDecisions {
		return ch, ErrDecisionCap
	}
	for _, y := range d.list {
		if y.ID == x.ID {
			return ch, ErrDecisionDuplicate
		}
		if x.Kind == DecideAcceptDrop && y.Kind == DecideAcceptDrop && y.Scope == x.Scope {
			return ch, ErrDecisionDuplicate
		}
	}
	switch x.Kind {
	case DecideMerge:
		for _, y := range d.list {
			if y.Kind == DecideSplit && crosses(y, x.Facets) {
				return ch, ErrDecisionConflict
			}
		}
		if g != nil && !g.mergeable(x.Facets) {
			return ch, ErrDecision
		}
	case DecideConfirm:
		if g != nil && !g.confirmable(x.Peer, x.Target) {
			return ch, ErrDecision
		}
		keep := d.list[:0:0]
		for _, y := range d.list {
			if y.Kind == DecideConfirm && y.Peer == x.Peer && y.Target == x.Target {
				ch.Removed = append(ch.Removed, cloneDecision(y))
				continue
			}
			keep = append(keep, y)
		}
		d.list = keep
	case DecideSplit:
		keep := d.list[:0:0]
		for _, y := range d.list {
			if y.Kind != DecideMerge || !crosses(x, y.Facets) {
				keep = append(keep, y)
				continue
			}
			ch.Removed = append(ch.Removed, cloneDecision(y))
			var rest []FacetKey
			for _, f := range y.Facets {
				if !slices.Contains(x.Right, f) {
					rest = append(rest, f)
				}
			}
			if len(rest) >= 2 && nextID != nil {
				n := cloneDecision(y)
				n.ID, n.Facets, n.Created = nextID(), rest, x.Created
				if err := validDecision(n); err != nil {
					return DecisionChange{}, err
				}
				keep = append(keep, n)
				ch.Added = append(ch.Added, cloneDecision(n))
			}
		}
		d.list = keep
	}
	d.list = append(d.list, cloneDecision(x))
	slices.SortFunc(d.list, func(a, b Decision) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return ch, nil
}

// Remove removes the decision with ID id.
func (d *Decisions) Remove(id contract.ID) error {
	for i, y := range d.list {
		if y.ID == id {
			d.list = slices.Delete(d.list, i, i+1)
			return nil
		}
	}
	return ErrDecisionMissing
}

// AcceptDrop returns the pending accept-drop decision of a scope, if any.
func (d *Decisions) AcceptDrop(scope string) (Decision, bool) {
	if d == nil {
		return Decision{}, false
	}
	for _, y := range d.list {
		if y.Kind == DecideAcceptDrop && y.Scope == scope {
			return cloneDecision(y), true
		}
	}
	return Decision{}, false
}

// crosses reports whether a set of facets has members on both sides of a
// split.
func crosses(split Decision, fs []FacetKey) bool {
	l, r := false, false
	for _, f := range fs {
		l = l || slices.Contains(split.Left, f)
		r = r || slices.Contains(split.Right, f)
	}
	return l && r
}

func validDecision(d Decision) error {
	if _, err := contract.ParseID(string(d.ID), contract.PrefixDecision); err != nil {
		return ErrDecision
	}
	keys := func(fs []FacetKey, minN int) bool {
		if len(fs) < minN || len(fs) > 1000 {
			return false
		}
		for i, f := range fs {
			if !f.valid() || slices.Contains(fs[:i], f) {
				return false
			}
		}
		return true
	}
	switch d.Kind {
	case DecideSplit:
		if !keys(d.Left, 1) || !keys(d.Right, 1) {
			return ErrDecision
		}
		for _, f := range d.Left {
			if slices.Contains(d.Right, f) {
				return ErrDecision
			}
		}
	case DecideMerge:
		if !keys(d.Facets, 2) {
			return ErrDecision
		}
		for _, f := range d.Facets {
			if f.peer() {
				return ErrDecision
			}
		}
	case DecideReject, DecideConfirm:
		if !d.Peer.valid() || !d.Target.valid() || !d.Peer.peer() || d.Target.peer() {
			return ErrDecision
		}
		if d.Kind == DecideConfirm && d.Claim == ([32]byte{}) {
			return ErrDecision
		}
	case DecideIgnoreKey:
		if !d.Class.valid() || d.Value == "" || len(d.Value) > 512 || len(d.KeyScope) > 600 {
			return ErrDecision
		}
	case DecideAcceptConflict:
		if _, err := contract.ParseID(string(d.Conflict), contract.PrefixConflict); err != nil {
			return ErrDecision
		}
	case DecideAcceptDrop:
		if !strings.HasPrefix(d.Scope, "atlas.") && !strings.HasPrefix(d.Scope, "peer.") || len(d.Scope) > 64 {
			return ErrDecision
		}
	case DecideDeclareEntity:
		e := d.Entity
		if !slices.Contains(contract.Kinds(), e.Kind) || len(e.Attrs) > contract.MaxAttrs {
			return ErrDecision
		}
		if c, _ := contract.Clean(e.Label); c != e.Label {
			return ErrDecision
		}
		if e.Form != "" && !contract.ValidAttr(e.Kind, "form", e.Form) {
			return ErrDecision
		}
		for k, v := range e.Attrs {
			if k == "form" || !contract.ValidAttr(e.Kind, k, v) {
				return ErrDecision
			}
		}
	case DecideDeclareEdge:
		// A declared edge joins own and declared facets only: an edge from
		// a peer facet would be declared evidence on a peer facet, which
		// confinement refuses (A1G-7), and one to a peer facet would let
		// the admin's word carry impact onto untrusted data.
		e := d.Edge
		if e.From.peer() || e.To.peer() {
			return ErrDecision
		}
		if !e.From.valid() || !e.To.valid() || e.From == e.To || !slices.Contains(contract.Rels(), e.Rel) ||
			(e.Need != contract.NeedNone && e.Need != contract.NeedHard && e.Need != contract.NeedSoft) {
			return ErrDecision
		}
	default:
		return ErrDecision
	}
	return nil
}

func cloneDecision(d Decision) Decision {
	c := d
	c.Left, c.Right, c.Facets = slices.Clone(d.Left), slices.Clone(d.Right), slices.Clone(d.Facets)
	if d.Entity.Attrs != nil {
		c.Entity.Attrs = make(map[string]string, len(d.Entity.Attrs))
		for k, v := range d.Entity.Attrs {
			c.Entity.Attrs[k] = v
		}
	}
	return c
}

// declaredKey returns the facet key of a declare-entity decision.
func declaredKey(id contract.ID) FacetKey { return FacetKey{Scope: declaredName, Native: string(id)} }
