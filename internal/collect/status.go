package collect

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Code levels: how a code is shown (design 9.7).
const (
	// LevelBlocking: the source is parked until the admin acts.
	LevelBlocking = "blocking"
	// LevelNeeds: a Needs-you item; the source keeps reading.
	LevelNeeds = "needs"
	// LevelWarning: shown on the source page and in /metrics.
	LevelWarning = "warning"
	// LevelInfo: shown on the source page only.
	LevelInfo = "info"
)

// Source states (SourceStatus.State).
const (
	StateRunning     = "running"
	StatePaused      = "paused"
	StateParked      = "parked"
	StateRemoved     = "removed"
	StateWaitClock   = "waiting-clock"
	StateStopped     = "stopped"
	StateUnavailable = "unavailable"
)

// statusKeep is how many outcomes a source keeps (design 9.7).
const statusKeep = 10

// blindRun is how many fetches in a row with blind refusals raise
// source.blind-refusal (design 9.7).
const blindRun = 3

// CodeDiscoveryFailed is a member source's failed discovery for a reason
// that does not park it (unreachable, timeout, bad-response, internal): no
// node is read meanwhile, so the source says so (Needs-you) until the next
// good discovery. Its Detail is the reason word.
const CodeDiscoveryFailed = "source.discovery-failed"

// codeClockBack is Ingest's scope code for a fetch stamped before the
// scope's floor; the collector shows it as the store raised it.
const codeClockBack = graph.CodeSourceClockBack

// OutcomeRecord is one committed outcome of one scope. It holds codes and
// counts only: no label, address, name or error text.
type OutcomeRecord struct {
	T       time.Time
	Scope   string
	Kind    string // complete, incomplete, failed, removed
	Reason  string
	Applied string
	Facets  int
	Refused map[string]int
	Took    time.Duration
}

// ActiveCode is one code a source or one of its scopes has raised and not
// yet cleared.
type ActiveCode struct {
	Code   string
	Scope  string // "" for the source as a whole
	Level  string
	Since  time.Time
	Counts map[string]int
	// Detail is fixed-vocabulary detail for the pages (an excess-privilege
	// refusal's privileges and paths, a failed discovery's reason word).
	// It is never logged and never a metric label.
	Detail []string
}

// GapNote is one area a scope's last read could not cover (design 9.3:
// coverage "not read (why)"): the area word (a reader's Gap.What, with
// "/guest" for a per-guest area) and the reason word (forbidden, timeout,
// failed).
type GapNote struct {
	Scope, Area, Reason string
}

// SourceStatus is what the collector knows of one source now. It is kept
// in memory and recomputed after a restart (design 9.7).
type SourceStatus struct {
	ID, Type string
	State    string
	// Parked is the parked reason ("" when not parked).
	Parked string
	// LastGood is the T of the last non-failed fetch of any of its scopes.
	LastGood time.Time
	// Scopes are the scope strings the source reads into, sorted.
	Scopes []string
	// Outcomes are the last ten committed outcomes, newest first.
	Outcomes []OutcomeRecord
	// Codes are the active codes, sorted by code then scope.
	Codes []ActiveCode
	// PendingIdentity says a read showed another identity (design 9.6):
	// the admin's "same machine" answer records it.
	PendingIdentity bool
	// NotRead are the areas each scope's last good read could not cover,
	// sorted by scope then area.
	NotRead []GapNote
}

// Need is one Needs-you item (design 9.7, 9.8): a store condition, the
// collector's own, or a source's code at level needs or blocking.
type Need struct {
	Code   string
	Source string // "" for the store or the collector as a whole
	Scope  string
	Level  string
	Since  time.Time
	Counts map[string]int
	Detail []string
}

// srcStatus is a source's mutable status (guarded by Manager.mu).
type srcStatus struct {
	id, typ  string
	state    string
	parked   string
	pending  bool
	lastGood time.Time
	scopes   map[string]bool
	outcomes []OutcomeRecord
	// codes by scope ("" for the source) then code.
	codes map[string]map[string]*ActiveCode
	// metrics: fetches by outcome, refusals by class.
	fetches map[string]int
	refused map[string]int
	// gaps by scope: area -> reason word, from the last good read.
	gaps map[string]map[string]string
}

func newStatus(id, typ string) *srcStatus {
	return &srcStatus{id: id, typ: typ, state: StateStopped, scopes: map[string]bool{},
		codes: map[string]map[string]*ActiveCode{}, fetches: map[string]int{}, refused: map[string]int{},
		gaps: map[string]map[string]string{}}
}

// record adds an outcome, newest first, keeping statusKeep.
func (s *srcStatus) record(o OutcomeRecord) {
	s.outcomes = append([]OutcomeRecord{o}, s.outcomes...)
	if len(s.outcomes) > statusKeep {
		s.outcomes = s.outcomes[:statusKeep]
	}
}

// setCodes replaces the codes of one scope ("" for the source) with next,
// keeping the first-seen time of a code still active.
func (s *srcStatus) setCodes(scope string, next map[string]*ActiveCode, now time.Time) {
	prev := s.codes[scope]
	for c, a := range next {
		a.Code, a.Scope = c, scope
		if p, ok := prev[c]; ok {
			a.Since = p.Since
		} else if a.Since.IsZero() {
			a.Since = now
		}
	}
	if len(next) == 0 {
		delete(s.codes, scope)
		return
	}
	s.codes[scope] = next
}

// raise sets one code on a scope ("" for the source), keeping its time.
// detail is the code's fixed-vocabulary detail (nil for none).
func (s *srcStatus) raise(scope, code, level string, counts map[string]int, now time.Time, detail ...string) {
	m := s.codes[scope]
	if m == nil {
		m = map[string]*ActiveCode{}
		s.codes[scope] = m
	}
	if p, ok := m[code]; ok {
		p.Level, p.Counts, p.Detail = level, counts, slices.Clone(detail)
		return
	}
	m[code] = &ActiveCode{Code: code, Scope: scope, Level: level, Since: now, Counts: counts, Detail: slices.Clone(detail)}
}

// clear drops one code from a scope ("" for the source).
func (s *srcStatus) clear(scope, code string) {
	if m := s.codes[scope]; m != nil {
		delete(m, code)
		if len(m) == 0 {
			delete(s.codes, scope)
		}
	}
}

// clearLevel drops every code of one level from every scope.
func (s *srcStatus) clearLevel(level string) {
	for sc, m := range s.codes {
		for c, a := range m {
			if a.Level == level {
				delete(m, c)
			}
		}
		if len(m) == 0 {
			delete(s.codes, sc)
		}
	}
}

func (s *srcStatus) view() SourceStatus {
	out := SourceStatus{ID: s.id, Type: s.typ, State: s.state, Parked: s.parked, LastGood: s.lastGood,
		Scopes: slices.Sorted(maps.Keys(s.scopes)), Outcomes: slices.Clone(s.outcomes), PendingIdentity: s.pending}
	for i := range out.Outcomes {
		out.Outcomes[i].Refused = maps.Clone(out.Outcomes[i].Refused)
	}
	for _, m := range s.codes {
		for _, a := range m {
			c := *a
			c.Counts = maps.Clone(a.Counts)
			c.Detail = slices.Clone(a.Detail)
			out.Codes = append(out.Codes, c)
		}
	}
	for sc, m := range s.gaps {
		for area, why := range m {
			out.NotRead = append(out.NotRead, GapNote{Scope: sc, Area: area, Reason: why})
		}
	}
	slices.SortFunc(out.NotRead, func(a, b GapNote) int {
		if c := strings.Compare(a.Scope, b.Scope); c != 0 {
			return c
		}
		return strings.Compare(a.Area, b.Area)
	})
	slices.SortFunc(out.Codes, func(a, b ActiveCode) int {
		if c := strings.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return strings.Compare(a.Scope, b.Scope)
	})
	return out
}

// levelOf is the level a code is shown at when raised by a fetch.
func levelOf(code string) string {
	switch code {
	case CodeIdentityChanged, CodeAuthFailed, CodePinChanged, CodeHostKeyChanged, CodeExcessPrivilege,
		CodeProxyWritable, CodeSSHUnrestricted:
		return LevelBlocking
	case CodeClaimScanSlow:
		return LevelWarning
	case CodeTrimmed, CodeTransportV1, CodeAgentUnavailable:
		return LevelInfo
	}
	return LevelNeeds
}

// codeOfReason is the code a Failed reason raises ("" for none).
func codeOfReason(reason string) string {
	switch reason {
	case ReasonAuth:
		return CodeAuthFailed
	case ReasonTLSPin:
		return CodePinChanged
	case ReasonHostKey:
		return CodeHostKeyChanged
	case ReasonIdentityChanged:
		return CodeIdentityChanged
	case ReasonExcessPrivilege:
		return CodeExcessPrivilege
	case ReasonProxyWritable:
		return CodeProxyWritable
	case ReasonProxyBroad:
		return CodeProxyBroad
	case ReasonSSHUnrestricted:
		return CodeSSHUnrestricted
	case ReasonOverLimit:
		return CodeOverLimit
	case ReasonBudget:
		return CodeBudget
	}
	return ""
}

// parked reports whether a Failed reason parks the source (design 9.4).
func parked(reason string) bool { return slices.Contains(ParkedReasons(), reason) }

// validCodeWord is the store's journal grammar for a reason:
// [a-z0-9-]{1,24}. Anything else would be blanked by the store.
func validCodeWord(s string) bool {
	if s == "" || len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
