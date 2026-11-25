package types

import (
	"errors"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// Count words the Emitter writes into its counts; they equal the
// collector's mapper count codes (collect.CountNameRefused, CountTrimmed),
// checked in the tests.
const (
	CountNameRefused = "name-refused"
	CountTrimmed     = "trimmed"
)

// Facet is what a mapper says about one thing, before the table check.
type Facet struct {
	Native    string
	Kind      contract.Kind
	Form      string
	Ref       bool
	Label     string
	Attrs     map[string]string
	Status    contract.Status
	HasStatus bool
	Claims    []Claim
	Unread    []contract.Rel
}

// Claim is one claim a mapper read: its field, raw value, and the native
// key of its network facet ("" for none).
type Claim struct {
	Field string
	Value string
	Net   string
}

// Emitter builds one batch against one table. It never sends Batch what
// the table refuses: a kind, native type, form, attribute, field or
// relation the table does not list is left out (design 10.6: a narrowed
// table and its mapper omit, never hold); a native key over the kind's
// MaxNative, not clean or holding '#' is refused and counted name-refused;
// a claim the graph would drop is left out; a facet over a class budget
// loses its MAC, IP and endpoint claims (counted trimmed), never its uid,
// native or edges, so identity never depends on order (design 10.3). So a
// mapper's batch has no refusals unless its observation breaks the batch
// caps, and then the batch fails whole (graph.ErrOverLimit).
type Emitter struct {
	t      graph.SourceType
	b      *graph.Batch
	idx    map[string]int
	kinds  map[string]contract.Kind
	edges  map[edgeKey]bool
	counts map[string]int
	err    error
	// attrOK caches the attribute check by kind, key and value: run, os,
	// health and the like repeat on most facets.
	attrOK map[attrKey]bool
}

type attrKey struct {
	kind       contract.Kind
	key, value string
}

type edgeKey struct {
	from, to string
	rel      contract.Rel
}

// ErrScope is returned by NewEmitter for a scope of another type.
var ErrScope = errors.New("types: scope is not of the table's type")

// NewEmitter returns an emitter for a batch of scope sc against table t.
// sc must be an own scope of type t.Name (atlas.<t.Name>.<n>).
func NewEmitter(t graph.SourceType, sc graph.Scope) (*Emitter, error) {
	rest, ok := strings.CutPrefix(sc.String(), "atlas."+t.Name+".")
	if sc.Class() != graph.ClassOwn || !ok || rest == "" || strings.IndexByte(rest, '.') >= 0 {
		return nil, ErrScope
	}
	return &Emitter{t: t, b: graph.NewBatch(sc), idx: map[string]int{}, kinds: map[string]contract.Kind{},
		edges: map[edgeKey]bool{}, counts: map[string]int{}, attrOK: map[attrKey]bool{}}, nil
}

// Batch returns the batch.
func (e *Emitter) Batch() *graph.Batch { return e.b }

// Err returns graph.ErrOverLimit once the batch went over a cap.
func (e *Emitter) Err() error { return e.err }

// Counts returns the emitter's counts (name-refused, trimmed).
func (e *Emitter) Counts() map[string]int {
	out := make(map[string]int, len(e.counts))
	for k, v := range e.counts {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// Count adds n to a count word.
func (e *Emitter) Count(code string, n int) { e.counts[code] += n }

// Has reports whether a facet with this native key was emitted.
func (e *Emitter) Has(native string) bool { _, ok := e.idx[native]; return ok }

// Len returns the number of facets emitted.
func (e *Emitter) Len() int { return len(e.idx) }

// NativeOK reports whether native is a key the table lets kind k use.
func (e *Emitter) NativeOK(k contract.Kind, native string) bool {
	kr, ok := e.t.Kinds[k]
	if !ok {
		return false
	}
	return nativeOK(kr, native)
}

func nativeOK(kr graph.KindRule, native string) bool {
	typ, val, hasVal := strings.Cut(native, "/")
	if !slices.Contains(kr.Natives, typ) {
		return false
	}
	if !hasVal {
		return true
	}
	max := kr.MaxNative
	if max <= 0 || max > 256 {
		max = 256
	}
	if len(val) < 1 || len(val) > max || strings.IndexByte(val, '#') >= 0 {
		return false
	}
	c, flags := contract.Clean(val)
	return c == val && flags&contract.CleanInvalid == 0
}

// Facet emits f. It reports false when f was left out: its kind is not in
// the table (silently: a narrowed table), its native key is refused or
// already used (counted name-refused), or the batch is over its cap (Err).
func (e *Emitter) Facet(f Facet) bool {
	if e.err != nil {
		return false
	}
	kr, ok := e.t.Kinds[f.Kind]
	if !ok || (f.Ref && !kr.Ref) {
		return false
	}
	if !nativeOK(kr, f.Native) || e.Has(f.Native) {
		e.counts[CountNameRefused]++
		return false
	}
	in := graph.FacetIn{Native: f.Native, Kind: f.Kind, Ref: f.Ref}
	if f.Form != "" && slices.Contains(kr.Forms, f.Form) && contract.ValidAttr(f.Kind, "form", f.Form) {
		in.Form = f.Form
	}
	if !f.Ref {
		in.Label = f.Label
		for k, v := range f.Attrs {
			if !slices.Contains(kr.Attrs, k) {
				continue
			}
			if !e.attrValid(f.Kind, k, v) {
				continue
			}
			if in.Attrs == nil {
				in.Attrs = map[string]string{}
			}
			in.Attrs[k] = v
			if len(in.Attrs) == contract.MaxAttrs {
				break
			}
		}
		if f.HasStatus && kr.Authoritative && f.Status <= contract.StatusFail {
			in.Status, in.HasStatus = f.Status, true
		}
	}
	in.Claims = e.claims(f.Claims)
	in.Unread = f.Unread
	i, err := e.b.Facet(in)
	if err != nil {
		if errors.Is(err, graph.ErrOverLimit) {
			e.err = graph.ErrOverLimit
		}
		return false
	}
	e.idx[f.Native] = i
	e.kinds[f.Native] = f.Kind
	return true
}

// attrValid reports whether Batch keeps attribute k=v on a facet of kind
// kind: the contract reads it unchanged and redact.Text leaves it.
func (e *Emitter) attrValid(kind contract.Kind, k, v string) bool {
	ak := attrKey{kind, k, v}
	if ok, seen := e.attrOK[ak]; seen {
		return ok
	}
	got, res := contract.ReadAttrResult(kind, k, v)
	ok := res == contract.AttrKept && got == v && redact.Text(v) == v
	if len(e.attrOK) < 4096 {
		e.attrOK[ak] = ok
	}
	return ok
}

// trimClasses are the classes a facet over a budget loses (design 10.3).
var trimClasses = []graph.ClaimClass{graph.ClassMAC, graph.ClassIP, graph.ClassEndpoint}

// claims checks, de-duplicates and budgets a facet's claims.
func (e *Emitter) claims(in []Claim) []graph.ClaimIn {
	type key struct {
		class    graph.ClaimClass
		value    string
		net      string
		strength graph.Strength
	}
	seen := map[key]bool{}
	var out []graph.ClaimIn
	var classes []graph.ClaimClass
	for _, c := range in {
		fr, ok := e.t.Fields[c.Field]
		if !ok {
			continue
		}
		v, ok := CheckClaim(fr.Class, c.Value)
		if !ok {
			continue
		}
		ci := graph.ClaimIn{Field: c.Field, Value: c.Value}
		net := ""
		if c.Net != "" && netScoped(fr.Class, v) {
			if i, ok := e.idx[c.Net]; ok && e.kinds[c.Net] == contract.KindNetwork {
				ci.Net, ci.HasNet, net = i, true, c.Net
			} else if fr.Class == graph.ClassIP {
				// An IP whose network was not emitted is left out, never
				// sent unscoped: it could merge across unrelated networks.
				continue
			}
		}
		if net == "" && fr.Class == graph.ClassMAC && contract.MACLocal(v) {
			// A locally administered MAC is unique only inside its
			// network: with none emitted it is left out, never sent
			// unscoped (the graph would key it across the scope).
			continue
		}
		k := key{fr.Class, v, net, fr.Strength}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ci)
		classes = append(classes, fr.Class)
	}
	if !e.overBudget(classes) {
		return out
	}
	e.counts[CountTrimmed]++
	kept, keptClasses := out[:0], classes[:0]
	for i, c := range out {
		if !slices.Contains(trimClasses, classes[i]) {
			kept = append(kept, c)
			keptClasses = append(keptClasses, classes[i])
		}
	}
	if e.overBudget(keptClasses) {
		// Only reachable with a table whose budgets leave no room for the
		// founding uid and a name: keep nothing rather than flood.
		return nil
	}
	return kept
}

// overBudget reports whether claims of these classes pass the table's
// per-facet or per-class budget.
func (e *Emitter) overBudget(classes []graph.ClaimClass) bool {
	maxAll := e.t.MaxClaimsPerFacet
	if maxAll <= 0 {
		maxAll = graph.SizeBoundClaims
	}
	if len(classes) > maxAll {
		return true
	}
	per := map[graph.ClaimClass]int{}
	for _, c := range classes {
		per[c]++
		lim := maxAll
		if b, ok := e.t.ClassBudget[c]; ok {
			lim = min(lim, b)
		}
		if per[c] > lim || per[c] > graph.MaxClaimsPerClass {
			return true
		}
	}
	return false
}

// netScoped reports whether a canonical claim may carry a network: an IP,
// an endpoint with an IP host, or a locally administered MAC.
func netScoped(c graph.ClaimClass, v string) bool {
	switch c {
	case graph.ClassIP:
		return true
	case graph.ClassMAC:
		return contract.MACLocal(v)
	case graph.ClassEndpoint:
		i := strings.LastIndexByte(v, ':')
		return i > 0 && isIP(strings.TrimSuffix(strings.TrimPrefix(v[:i], "["), "]"))
	}
	return false
}

// Link emits an edge between two emitted facets. It reports false when it
// was left out: an end not emitted, a self-loop, a relation the table does
// not list for the two kinds with that reason, or a repeat.
func (e *Emitter) Link(from, to string, rel contract.Rel, reason string) bool {
	if e.err != nil {
		return false
	}
	fi, ok1 := e.idx[from]
	ti, ok2 := e.idx[to]
	if !ok1 || !ok2 || fi == ti || !e.relOK(rel, e.kinds[from], e.kinds[to], reason) {
		return false
	}
	k := edgeKey{from, to, rel}
	if e.edges[k] {
		return false
	}
	if err := e.b.Link(graph.EdgeIn{From: fi, To: ti, Rel: rel, Need: rel.DefaultNeed(), Reason: reason}); err != nil {
		if errors.Is(err, graph.ErrOverLimit) {
			e.err = graph.ErrOverLimit
		}
		return false
	}
	e.edges[k] = true
	return true
}

// RelOK reports whether the table lists rel from kind a to kind b with
// reason.
func (e *Emitter) RelOK(rel contract.Rel, a, b contract.Kind, reason string) bool {
	return e.relOK(rel, a, b, reason)
}

func (e *Emitter) relOK(rel contract.Rel, a, b contract.Kind, reason string) bool {
	for _, r := range e.t.Rels {
		if r.Rel == rel && r.From == a && r.To == b && slices.Contains(r.Reasons, reason) {
			return true
		}
	}
	return false
}
