// Package linkevidence projects scoped port adjacency without app or collector state.
package linkevidence

import (
	"cmp"
	"errors"
	"slices"

	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Scope binds site inventory to a registered Atlas owned source instance.
// Site is an opaque caller-resolved key, not a display label.
type Scope struct {
	Source graph.Scope
	Site   string
}

// Endpoint refers to one explicitly inventoried port of a scoped device facet.
type Endpoint struct {
	Device string
	Port   uint16
}

// Ref includes the complete scope of an observation endpoint.
type Ref struct {
	Scope    Scope
	Endpoint Endpoint
}

// Claim records one directional port-neighbor assertion in trusted clock units.
type Claim struct {
	From, To Ref
	At       uint64
}

type Coverage string

const (
	Complete    Coverage = "complete"
	Partial     Coverage = "partial"
	Unsupported Coverage = "unsupported"
)

// Snapshot is bounded, authorized inventory and evidence from one source/site.
type Snapshot struct {
	Scope     Scope
	Coverage  Coverage
	Inventory []Endpoint
	Claims    []Claim
}

// Clock must share a receipt-time domain with claims. Now must be nonzero.
// Zero MaxAge means exact-now; a claim At of zero has unknown time.
type Clock struct{ Now, MaxAge uint64 }
type VisibleEndpoint struct {
	Device uint16 `json:"device"`
	Port   uint16 `json:"port"`
}

// LinkState indicates evidence certainty, not operational link health.
type LinkState string

const (
	Confirmed LinkState = "confirmed"
	Uncertain LinkState = "uncertain"
)

// Uncertainty describes why a pair is not confirmed.
type Uncertainty string

const (
	Conflict    Uncertainty = "conflict"
	Incomplete  Uncertainty = "partial"
	Expired     Uncertainty = "stale"
	TimeAhead   Uncertainty = "future"
	OneSided    Uncertainty = "one-sided"
	UnknownTime Uncertainty = "unknown-time"
)

type Link struct {
	A      VisibleEndpoint `json:"a"`
	B      VisibleEndpoint `json:"b"`
	State  LinkState       `json:"state"`
	Reason Uncertainty     `json:"reason,omitempty"`
}
type Report struct {
	Coverage Coverage `json:"coverage"`
	Links    []Link   `json:"links"`
}

const (
	maxEndpoints      = 4096
	maxClaims         = 8192
	maxPort           = 256
	maxDeviceKeyBytes = 300
)

var (
	ErrInvalid = errors.New("adjacency: invalid selected evidence")
	ErrBudget  = errors.New("adjacency: evidence exceeds budget")
)

// Fits returns ErrBudget when s holds more inventory endpoints or claims
// than Project accepts. It reads only lengths and never allocates, so a
// caller can refuse an oversized snapshot before doing other work over it.
// A nil snapshot fits.
func Fits(s *Snapshot) error {
	if s != nil && (len(s.Inventory) > maxEndpoints || len(s.Claims) > maxClaims) {
		return ErrBudget
	}
	return nil
}

func siteToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// A device key is an Atlas native facet key (including a possible instance
// suffix), never a displayed label, API identifier to infer from, or entity ID.
func deviceKey(s string) bool {
	if len(s) == 0 || len(s) > maxDeviceKeyBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func validEndpoint(e Endpoint) bool { return deviceKey(e.Device) && e.Port != 0 && e.Port <= maxPort }

// outsideNeighbor stands for any port outside the inventory. Inventory
// indexes are never negative, so it never matches a projected pair.
const outsideNeighbor = -1

type pair struct{ a, b int }
type age uint8

const (
	noClaim age = iota
	undated
	future
	stale
	fresh
)

type pairEvidence struct{ ab, ba age }
type claimant struct {
	other         int
	set, conflict bool
}

func (p *claimant) add(other int) {
	if !p.set {
		p.other, p.set = other, true
		return
	}
	if p.other != other {
		p.conflict = true
	}
}

// Project links only references from one selected snapshot and an explicit
// already-authorized inventory, and never retains endpoint tokens in output.
// A pair is confirmed only when neither port has a fresh, in-scope claim to
// or from any other well-formed port, inside or outside the inventory: a
// fresh claim naming a port outside the inventory makes every pair at the
// inventoried port a conflict, though that outside port is never emitted.
// The caller must establish source/site binding and port existence, qualify
// complete coverage, and enforce a byte budget before materializing the input.
// The report is not a graph mutation, packet observation, or authorization
// decision. Aliases are local to this inventory, not stable across reports.
func Project(target Scope, selected *Snapshot, c Clock) (Report, error) {
	if target.Source.Class() != graph.ClassOwn || !siteToken(target.Site) || c.Now == 0 {
		return Report{}, ErrInvalid
	}
	out := Report{Coverage: Unsupported, Links: []Link{}}
	// Match the selected scope before inspecting sizes or contents. The
	// caller should never supply another site's frame in the first place.
	if selected == nil || selected.Scope != target {
		return out, nil
	}
	if err := Fits(selected); err != nil {
		return Report{}, err
	}
	switch selected.Coverage {
	case Unsupported:
		return out, nil
	case Partial, Complete:
	default:
		return Report{}, ErrInvalid
	}
	out.Coverage = selected.Coverage
	inv := slices.Clone(selected.Inventory)
	for _, e := range inv {
		if !validEndpoint(e) {
			return Report{}, ErrInvalid
		}
	}
	slices.SortFunc(inv, func(a, b Endpoint) int {
		if d := cmp.Compare(a.Device, b.Device); d != 0 {
			return d
		}
		return cmp.Compare(a.Port, b.Port)
	})
	index := make(map[Endpoint]int, len(inv))
	labels := make([]VisibleEndpoint, len(inv))
	var alias uint16
	for i, e := range inv {
		if i > 0 && inv[i-1] == e {
			return Report{}, ErrInvalid
		}
		if i == 0 || inv[i-1].Device != e.Device {
			alias++
		}
		labels[i] = VisibleEndpoint{alias, e.Port}
		index[e] = i
	}
	neighbors := make([]claimant, len(inv))
	pairs := make(map[pair]pairEvidence)
	for _, o := range selected.Claims {
		if o.From.Scope != target || o.To.Scope != target ||
			len(o.From.Endpoint.Device) > maxDeviceKeyBytes || len(o.To.Endpoint.Device) > maxDeviceKeyBytes {
			continue
		}
		from, fok := index[o.From.Endpoint]
		to, tok := index[o.To.Endpoint]
		a := fresh
		if o.At == 0 {
			a = undated
		} else if o.At > c.Now {
			a = future
		} else if c.Now-o.At > c.MaxAge {
			a = stale
		}
		if fok != tok {
			// A fresh in-scope claim between an inventoried port and a
			// well-formed port outside the inventory still contradicts any
			// direct cable at the inventoried port. It counts as a neighbor
			// that matches no pair, and the outside endpoint is never kept.
			if a == fresh && validEndpoint(o.From.Endpoint) && validEndpoint(o.To.Endpoint) {
				if fok {
					neighbors[from].add(outsideNeighbor)
				} else {
					neighbors[to].add(outsideNeighbor)
				}
			}
			continue
		}
		if !fok || from == to {
			continue
		}
		if a == fresh {
			neighbors[from].add(to)
			neighbors[to].add(from)
		}
		k := pair{min(from, to), max(from, to)}
		p := pairs[k]
		if from == k.a {
			p.ab = max(p.ab, a)
		} else {
			p.ba = max(p.ba, a)
		}
		pairs[k] = p
	}
	order := make([]pair, 0, len(pairs))
	for k := range pairs {
		order = append(order, k)
	}
	slices.SortFunc(order, func(x, y pair) int {
		if d := cmp.Compare(x.a, y.a); d != 0 {
			return d
		}
		return cmp.Compare(x.b, y.b)
	})
	out.Links = make([]Link, 0, len(order))
	for _, k := range order {
		p := pairs[k]
		l := Link{A: labels[k.a], B: labels[k.b], State: Uncertain}
		a, b := neighbors[k.a], neighbors[k.b]
		switch {
		case a.conflict || b.conflict || (a.set && a.other != k.b) || (b.set && b.other != k.a):
			l.Reason = Conflict
		case selected.Coverage == Partial:
			l.Reason = Incomplete
		case p.ab == fresh && p.ba == fresh:
			l.State = Confirmed
		case p.ab == stale || p.ba == stale:
			l.Reason = Expired
		case p.ab == future || p.ba == future:
			l.Reason = TimeAhead
		case p.ab == undated || p.ba == undated:
			l.Reason = UnknownTime
		default:
			l.Reason = OneSided
		}
		out.Links = append(out.Links, l)
	}
	return out, nil
}
