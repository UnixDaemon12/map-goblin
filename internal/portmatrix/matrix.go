// Package portmatrix projects one authorized site's switch-port inventory and
// link-state observations into an alias-only matrix. Pure and offline:
// no controller, credential, transport or graph mutation. Ported from the
// reviewed standalone projector (reviews/atlas/unifi-port-projector-20261121,
// SHA256-pinned); since then an undated observation (At zero) is reported as
// unknown-time instead of being aged, and a zero Clock.Now is refused.
package portmatrix

import (
	"errors"
	"slices"
)

type Scope struct{ Namespace, Site string }
type Coverage string

const (
	Complete    Coverage = "complete"
	Partial     Coverage = "partial"
	Unsupported Coverage = "unsupported"
)

type Link string

const (
	Unknown Link = "unknown"
	Up      Link = "up"
	Down    Link = "down"
)

type Reason string

const (
	Missing     Reason = "missing"
	Stale       Reason = "stale"
	Future      Reason = "future"
	Undated     Reason = "unknown-time"
	Incomplete  Reason = "partial"
	Conflict    Reason = "conflict"
	Unavailable Reason = "unsupported"
)

type Switch struct {
	Key   string
	Ports []uint16
}
type Observation struct {
	SwitchKey string
	Ordinal   uint16
	At        uint64
	Link      Link
}
type Snapshot struct {
	Scope        Scope
	Coverage     Coverage
	Inventory    []Switch
	Observations []Observation
}
type Limits struct {
	Switches, Ports, Observations int
	Ordinal                       uint16
}

// Clock must share a receipt-time domain with observations. Now must be
// nonzero. Zero MaxAge means exact-now; an observation At of zero has
// unknown time and never yields a current link state.
type Clock struct{ Now, MaxAge uint64 }

type Port struct {
	Ordinal uint16 `json:"ordinal"`
	Link    Link   `json:"link"`
	Reason  Reason `json:"reason,omitempty"`
}
type SwitchRow struct {
	Alias uint16 `json:"switch"`
	Ports []Port `json:"ports"`
}
type Report struct {
	Coverage Coverage    `json:"coverage"`
	Switches []SwitchRow `json:"switches"`
}

var (
	ErrInput  = errors.New("port matrix: invalid selected input")
	ErrBounds = errors.New("port matrix: input budget exceeded or invalid")
)

const (
	maxFrames       = 32
	maxSwitches     = 128
	maxPorts        = 6144
	maxObservations = 12288
	maxOrdinal      = 256
)

func token(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}
func validCoverage(c Coverage) bool { return c == Complete || c == Partial || c == Unsupported }

type portKey struct {
	sw   string
	port uint16
}
type best struct {
	at                             uint64
	link                           Link
	valid, conflict, stale, future bool
	undated                        bool
}

func (b *best) add(o Observation, c Clock) {
	if o.At == 0 {
		b.undated = true
		return
	}
	if o.At > c.Now {
		b.future = true
		return
	}
	if c.Now-o.At > c.MaxAge {
		b.stale = true
		return
	}
	if !b.valid || o.At > b.at {
		b.at = o.At
		b.valid = true
		b.link = o.Link
		b.conflict = false
		return
	}
	if o.At == b.at && o.Link != b.link {
		b.conflict = true
	}
}
func (b best) render(c Coverage, p uint16) Port {
	cell := Port{Ordinal: p, Link: Unknown}
	switch {
	case c == Unsupported:
		cell.Reason = Unavailable
	case b.conflict:
		cell.Reason = Conflict
	case b.valid && c == Partial && b.link == Up:
		cell.Reason = Incomplete
	case b.valid:
		cell.Link = b.link
	case b.stale:
		cell.Reason = Stale
	case b.future:
		cell.Reason = Future
	case b.undated:
		cell.Reason = Undated
	default:
		cell.Reason = Missing
	}
	return cell
}

func validLimits(lim Limits) bool {
	return lim.Switches >= 1 && lim.Switches <= maxSwitches && lim.Ports >= 1 && lim.Ports <= maxPorts &&
		lim.Observations >= 1 && lim.Observations <= maxObservations && lim.Ordinal >= 1 && lim.Ordinal <= maxOrdinal
}

// fits checks one frame's sizes against lim. It reads only lengths, walking
// at most lim.Switches rows, and never allocates.
func fits(s *Snapshot, lim Limits) bool {
	if len(s.Inventory) > lim.Switches || len(s.Observations) > lim.Observations {
		return false
	}
	n := 0
	for _, sw := range s.Inventory {
		if len(sw.Ports) > lim.Ports-n {
			return false
		}
		n += len(sw.Ports)
	}
	return true
}

// Fits returns ErrBounds unless lim is within the absolute budgets and s
// fits lim. It reads only lengths and never allocates, so a caller can check
// the budget before walking or copying s.
func Fits(s *Snapshot, lim Limits) error {
	if s == nil || !validLimits(lim) || !fits(s, lim) {
		return ErrBounds
	}
	return nil
}

// Project accepts a caller-qualified synthetic clock, coverage and scope;
// it does not authorize callers or ingest bytes. The configured per-target
// bounds and absolute all-frame bounds are checked before materializing rows.
// No success/error includes an input key. Missing selected frame yields an
// unsupported empty view, not evidence of absent hardware.
func Project(target Scope, frames []Snapshot, c Clock, lim Limits) (Report, error) {
	if !validLimits(lim) || len(frames) > maxFrames {
		return Report{}, ErrBounds
	}
	if !token(target.Namespace) || !token(target.Site) || c.Now == 0 {
		return Report{}, ErrInput
	}
	var chosen *Snapshot
	swLeft, portLeft, obsLeft := maxSwitches, maxPorts, maxObservations
	for i := range frames {
		f := &frames[i]
		if len(f.Inventory) > swLeft || len(f.Observations) > obsLeft {
			return Report{}, ErrBounds
		}
		swLeft -= len(f.Inventory)
		obsLeft -= len(f.Observations)
		for _, s := range f.Inventory {
			if len(s.Ports) > portLeft {
				return Report{}, ErrBounds
			}
			portLeft -= len(s.Ports)
		}
		if f.Scope == target {
			if chosen != nil {
				return Report{}, ErrInput
			}
			chosen = f
		}
	}
	out := Report{Coverage: Unsupported, Switches: []SwitchRow{}}
	if chosen == nil {
		return out, nil
	}
	f := chosen
	if !validCoverage(f.Coverage) {
		return Report{}, ErrInput
	}
	if !fits(f, lim) {
		return Report{}, ErrBounds
	}
	n := 0
	for _, s := range f.Inventory {
		n += len(s.Ports)
	}
	// Check input before allocating the output. Keep repeated switch rows
	// invalid even if they contain different port ordinals.
	seen := make(map[string]struct{}, len(f.Inventory))
	evidence := make(map[portKey]best, n)
	for _, s := range f.Inventory {
		if !token(s.Key) {
			return Report{}, ErrInput
		}
		if _, ok := seen[s.Key]; ok {
			return Report{}, ErrInput
		}
		seen[s.Key] = struct{}{}
		for _, p := range s.Ports {
			if p == 0 || p > lim.Ordinal {
				return Report{}, ErrInput
			}
			key := portKey{s.Key, p}
			if _, ok := evidence[key]; ok {
				return Report{}, ErrInput
			}
			evidence[key] = best{}
		}
	}
	if f.Coverage != Unsupported {
		for _, o := range f.Observations {
			if !token(o.SwitchKey) || o.Ordinal == 0 || o.Ordinal > lim.Ordinal || (o.Link != Up && o.Link != Down) {
				return Report{}, ErrInput
			}
			k := portKey{o.SwitchKey, o.Ordinal}
			b, known := evidence[k]
			if !known {
				continue
			}
			b.add(o, c)
			evidence[k] = b
		}
	}
	ordered := slices.Clone(f.Inventory)
	slices.SortFunc(ordered, func(a, b Switch) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	out.Coverage = f.Coverage
	out.Switches = make([]SwitchRow, len(ordered))
	for i, s := range ordered {
		cells := make([]Port, len(s.Ports))
		for j, p := range s.Ports {
			cells[j] = evidence[portKey{s.Key, p}].render(f.Coverage, p)
		}
		slices.SortFunc(cells, func(a, b Port) int { return int(a.Ordinal) - int(b.Ordinal) })
		out.Switches[i] = SwitchRow{Alias: uint16(i + 1), Ports: cells}
	}
	return out, nil
}
