package graph

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// DropError says why Batch.Facet or Batch.Link refused an item: a code from
// the contract's drop list, never the input.
type DropError struct{ Code contract.Drop }

// Error returns "graph: <code>".
func (e *DropError) Error() string { return "graph: " + string(e.Code) }

func drop(c contract.Drop) error { return &DropError{Code: c} }

// ErrOverLimit is returned once a batch passes its scope's cap; the whole
// batch then fails with reason over-limit (design 5.2, CONS-9: one rule,
// fail-whole, never "keep the first N").
var ErrOverLimit = errors.New("graph: over-limit")

// Refusal counters beyond the contract's drop codes.
const (
	// CountAttrDropped counts attributes dropped from kept facets.
	CountAttrDropped = "attr-dropped"
	// CountKeyFlood counts facets that lost every key over a claim cap.
	CountKeyFlood = "key-flood"
)

// FacetIn is what a connector says about one thing. It has no scope, class,
// confidence or ID field: trust comes from the batch's Scope, and each
// claim's strength from the source type's field table.
type FacetIn struct {
	// Native is the source's key for the thing: `<type>` or `<type>/<value>`
	// (type from the kind's table, value clean, at most 256 bytes, no '#');
	// a peer's is its own entity ID, which is peer-local.
	Native string
	Kind   contract.Kind
	Form   string
	Ref    bool
	Label  string
	Attrs  map[string]string
	Status contract.Status
	// HasStatus says Status was read.
	HasStatus bool
	Claims    []ClaimIn
	// Unread lists the relations this item's edges could not be read for
	// this time; their previous edges are kept, marked stale.
	Unread []contract.Rel
}

// ClaimIn is one claim as a connector read it: the field it came from (its
// table gives class and strength) and the raw value.
type ClaimIn struct {
	Field string
	Value string
	// Net is the batch index of the claim's network facet when HasNet.
	Net    int
	HasNet bool
}

// EdgeIn is one edge as a connector read it. From and To are indexes into
// the same batch, so a batch can never name another scope's facet.
type EdgeIn struct {
	From, To int
	Rel      contract.Rel
	Need     contract.Need
	Reason   string
	// Claimed is a peer's own confidence, for display only; it never
	// changes the stored confidence.
	Claimed    contract.Confidence
	HasClaimed bool
}

// Batch collects one fetch of one scope. Data enters the graph only
// through a Batch.
type Batch struct {
	scope      Scope
	facets     []Item // accepted, in arrival order (the batch index)
	edges      []EdgeIn
	refused    map[string]int
	overLimit  bool
	facetCalls int    // raw inputs, refused facets included
	linkCalls  int    // raw inputs, refused links included
	done       []Item // items() result, computed once
	finished   bool
	// held lists the native keys of facets refused after their key was
	// read (A1K-GRA-5): Ingest counts each as sighted for the stale rules,
	// so a refusal is never read as an absence. blind counts the facets
	// refused before their key could be read; Ingest then applies a
	// complete fetch as incomplete.
	held         map[string]bool
	blind        int
	blindRefused map[string]int
	// heldEdges lists the (from, rel, to) triples, by source native key,
	// of links refused after both ends and the relation were read
	// (contract.md "Object drops": a readable dropped edge). Ingest keeps
	// the item's previous edge of that triple, marked stale, through a
	// complete sighting of the item.
	heldEdges map[heldEdge]bool
	// claimBytes is the claim cost (claimPrecheck) of the facets that
	// reached the claim scan (A2 design 5.1).
	claimBytes int
	// scanNow and scanTime time the claim scan when a caller gave a clock
	// (SetScanClock); the package itself reads no clock (TestPureImports).
	scanNow  func() int64
	scanTime int64
}

// heldEdge is a refused link's triple, by source native key.
type heldEdge struct {
	from, to string
	rel      contract.Rel
}

// holdEdge records a link refused after its triple was read.
func (b *Batch) holdEdge(from, to int, rel contract.Rel) {
	if b.heldEdges == nil {
		b.heldEdges = map[heldEdge]bool{}
	}
	b.heldEdges[heldEdge{from: b.facets[from].Native, to: b.facets[to].Native, rel: rel}] = true
}

// NewBatch returns an empty batch for scope s. A zero Scope accepts nothing.
func NewBatch(s Scope) *Batch { return &Batch{scope: s, refused: map[string]int{}} }

// Scope returns the batch's scope.
func (b *Batch) Scope() Scope { return b.scope }

// Len returns the number of facets accepted so far.
func (b *Batch) Len() int { return len(b.facets) }

// OverLimit reports whether the batch went over its scope's cap.
func (b *Batch) OverLimit() bool { return b.overLimit }

// Refused returns the refusal counts: drop codes, attr-dropped and
// key-flood. Codes and counts only.
func (b *Batch) Refused() map[string]int {
	out := make(map[string]int, len(b.refused))
	for k, v := range b.refused {
		out[k] = v
	}
	return out
}

// Held returns nonblind refusal counts by code, including dropped
// attributes, claims and readable edges. Counts include duplicates after
// ingestion finalizes the batch. The returned map is a copy.
func (b *Batch) Held() map[string]int {
	out := b.Refused()
	for code, n := range b.blindRefused {
		out[code] -= n
		if out[code] == 0 {
			delete(out, code)
		}
	}
	return out
}

// Blind returns refusal counts whose key or edge triple could not be read.
// These refusals make a complete fetch incomplete. The map is a copy.
func (b *Batch) Blind() map[string]int { return maps.Clone(b.blindRefused) }

// SetScanClock gives the batch a monotonic clock in nanoseconds, so that
// ScanTime can report how long the claim scan took (A2 design 5.1, code
// source.claim-scan-slow). The graph package reads no clock of its own.
func (b *Batch) SetScanClock(now func() int64) { b.scanNow = now }

// ScanTime returns the nanoseconds spent normalising and checking claims so
// far, by the clock SetScanClock gave; 0 without one.
func (b *Batch) ScanTime() int64 { return b.scanTime }

// ClaimBytes returns the claim cost counted toward the batch claim byte cap
// so far: each scanned claim of a known field at its raw length, at most
// its class ceiling.
func (b *Batch) ClaimBytes() int { return b.claimBytes }

func (b *Batch) count(code string) { b.refused[code]++ }

// refuseBlind counts a refusal before its native key or edge triple was read.
func (b *Batch) refuseBlind(c contract.Drop) error {
	b.count(string(c))
	b.blind++
	if b.blindRefused == nil {
		b.blindRefused = map[string]int{}
	}
	b.blindRefused[string(c)]++
	return drop(c)
}

// refuseHeld counts a facet refused after its native key was read, and
// holds the key.
func (b *Batch) refuseHeld(native string, c contract.Drop) error {
	b.count(string(c))
	b.hold(native)
	return drop(c)
}

func (b *Batch) hold(native string) {
	if b.held == nil {
		b.held = map[string]bool{}
	}
	b.held[native] = true
}

// Facet validates f against the scope's table and adds it. It returns the
// facet's batch index, or an error: a *DropError (the facet is refused and
// counted) or ErrOverLimit. Bad claims and attributes are dropped alone and
// counted. A native key given twice drops every facet that uses it when the
// batch is ingested, whatever the order.
//
// A refusal is never read as an absence (A1K-GRA-5): a facet refused after
// its native key was read (checked against its kind's table) is held, and
// Ingest counts it as sighted for the stale rules; a facet refused before
// (a denied or unknown kind, or a native key that does not read) is blind,
// and Ingest applies a complete fetch that holds one as incomplete.
func (b *Batch) Facet(f FacetIn) (int, error) {
	if b.overLimit {
		return -1, ErrOverLimit
	}
	if b.facetCalls >= b.scope.maxFacets() && b.scope.maxFacets() > 0 {
		b.overLimit = true
		return -1, ErrOverLimit
	}
	b.facetCalls++
	if b.scope.IsZero() || b.scope.class == ClassDeclared {
		return -1, b.refuseBlind(contract.DropConfined)
	}
	if contract.DeniedKind(string(f.Kind)) {
		return -1, b.refuseBlind(contract.DropDeniedKind)
	}
	kr, ok := b.scope.kindRule(f.Kind)
	if !ok {
		return -1, b.refuseBlind(contract.DropConfined)
	}
	if !b.validNative(f.Native, kr) {
		return -1, b.refuseBlind(contract.DropMissingField)
	}
	peer := b.scope.class == ClassPeer
	if (f.Ref && (!kr.Ref || peer)) ||
		(f.Ref && (f.Label != "" || len(f.Attrs) > 0 || f.HasStatus)) ||
		(peer && f.Label != "") {
		return -1, b.refuseHeld(f.Native, contract.DropConfined)
	}
	if !validForm(f.Kind, f.Form, kr) {
		return -1, b.refuseHeld(f.Native, contract.DropConfined)
	}
	if f.HasStatus && f.Status > contract.StatusFail {
		return -1, b.refuseHeld(f.Native, contract.DropMissingField)
	}
	if len(f.Attrs) > contract.MaxAttrs {
		return -1, b.refuseHeld(f.Native, contract.DropOverCap)
	}
	it := Item{Native: f.Native, Base: f.Native, Kind: f.Kind, Form: f.Form, Ref: f.Ref,
		Status: f.Status, HasStatus: f.HasStatus}
	if !f.HasStatus {
		it.Status = contract.StatusUnknown
	}
	it.Label, it.LabelFlags = contract.Clean(f.Label)
	if it.LabelFlags&contract.CleanInvalid != 0 {
		it.Label = ""
	}
	for k, v := range f.Attrs {
		if !slices.Contains(kr.Attrs, k) {
			b.count(CountAttrDropped)
			continue
		}
		if got, res := contract.ReadAttrResult(f.Kind, k, v); res != contract.AttrKept || got != v || redact.Text(v) != v {
			b.count(CountAttrDropped)
			continue
		}
		if it.Attrs == nil {
			it.Attrs = map[string]string{}
		}
		it.Attrs[k] = v
	}
	// Claims are bounded before any is scanned (A2 design 5.1, 10.3): a
	// facet over its raw claim count or a class budget keeps no claims
	// (key-flood) and costs nothing; otherwise its claim cost (each known
	// field's raw length, at most its class ceiling) is checked against the
	// batch claim byte cap, past which the batch fails whole.
	if flood, cost := b.claimPrecheck(f.Claims); flood {
		it.KeyFlood = true
	} else {
		if m := b.scope.maxClaimBytes(); m > 0 && cost > m-b.claimBytes {
			b.overLimit = true
			return -1, ErrOverLimit
		}
		b.claimBytes += cost
		var start int64
		if b.scanNow != nil {
			start = b.scanNow()
		}
		it.Claims, it.KeyFlood = b.claims(f.Claims)
		if b.scanNow != nil {
			b.scanTime += max(b.scanNow()-start, 0)
		}
	}
	if it.KeyFlood {
		b.count(CountKeyFlood)
	}
	for _, r := range f.Unread {
		if slices.Contains(contract.Rels(), r) && !slices.Contains(it.Unread, r) {
			it.Unread = append(it.Unread, r)
		}
	}
	slices.Sort(it.Unread)
	b.facets = append(b.facets, it)
	return len(b.facets) - 1, nil
}

// validNative checks a native key against the scope: a peer's is a valid
// entity ID; an own one is `<type>` or `<type>/<value>`.
func (b *Batch) validNative(n string, kr KindRule) bool {
	if b.scope.class == ClassPeer {
		_, err := contract.ParseID(n, contract.PrefixEntity)
		return err == nil
	}
	typ, val, hasVal := strings.Cut(n, "/")
	if !slices.Contains(kr.Natives, typ) {
		return false
	}
	if !hasVal {
		return true
	}
	if len(val) < 1 || len(val) > kr.maxNative() || strings.IndexByte(val, '#') >= 0 {
		return false
	}
	c, flags := contract.Clean(val)
	return c == val && flags&contract.CleanInvalid == 0
}

// validForm checks a facet's form against its kind's table and the
// contract's form vocabulary.
func validForm(k contract.Kind, form string, kr KindRule) bool {
	if form == "" {
		return true
	}
	return slices.Contains(kr.Forms, form) && contract.ValidAttr(k, "form", form)
}

// claims normalises a facet's claims: an unknown field, a value that does
// not normalise or looks like a secret, or a bad network reference drops
// that claim (bad-key). Over MaxClaimsPerClass of one class the facet loses
// every claim (flood). Identical claims merge, keeping the strongest.
func (b *Batch) claims(in []ClaimIn) ([]Claim, bool) {
	var out []Claim
	perClass := map[ClaimClass]int{}
	for _, c := range in {
		fr, ok := b.field(c.Field)
		if !ok {
			b.count(string(contract.DropBadKey))
			continue
		}
		// The per-class length prefilter runs before normClaim, so an
		// over-length value never reaches redact.Text (A2 design 5.1).
		if len(c.Value) > b.scope.claimCeiling(fr.Class) {
			b.count(string(contract.DropBadKey))
			continue
		}
		v, err := scanClaim(fr.Class, c.Value)
		if err != nil {
			b.count(string(contract.DropBadKey))
			continue
		}
		cl := Claim{Class: fr.Class, Value: v, Strength: fr.Strength}
		if b.scope.class == ClassPeer {
			cl.Strength = Weak
		}
		if c.HasNet {
			if !netScoped(cl) || c.Net < 0 || c.Net >= len(b.facets) || b.facets[c.Net].Kind != contract.KindNetwork {
				b.count(string(contract.DropBadKey))
				continue
			}
			cl.Net = b.facets[c.Net].Native
		}
		perClass[cl.Class]++
		out = append(out, cl)
	}
	for _, n := range perClass {
		if n > MaxClaimsPerClass {
			return nil, true
		}
	}
	return mergeClaims(out), false
}

// maxFieldName is the longest connector field name a table can hold
// (validTypeName); a longer one is unknown without a lookup.
const maxFieldName = 16

// field looks a claim's field up in the scope's table.
func (b *Batch) field(name string) (FieldRule, bool) {
	if len(name) > maxFieldName {
		return FieldRule{}, false
	}
	return b.scope.field(name)
}

// claimPrecheck bounds a facet's claims before any is scanned: flood when
// there are more raw claims than the scope's per-facet cap, or more of
// one class than the type's class budget (refused claims count: the cap is
// on the work, not the result); else cost is the facet's claim bytes, each
// known field's raw value counted at most at its class ceiling.
func (b *Batch) claimPrecheck(in []ClaimIn) (flood bool, cost int) {
	if len(in) > b.scope.maxClaimsPerFacet() {
		return true, 0
	}
	var per [ClassHostname + 1]int
	for _, c := range in {
		fr, ok := b.field(c.Field)
		if !ok {
			continue
		}
		per[fr.Class]++
		if per[fr.Class] > b.scope.classBudget(fr.Class) {
			return true, 0
		}
		cost += min(len(c.Value), b.scope.claimCeiling(fr.Class))
	}
	return false, cost
}

// mergeClaims sorts claims and merges identical ones, keeping the
// strongest strength.
func mergeClaims(in []Claim) []Claim {
	slices.SortFunc(in, compareClaim)
	merged := in[:0]
	for _, c := range in {
		if n := len(merged); n > 0 && sameClaim(merged[n-1], c) {
			if c.Strength > merged[n-1].Strength {
				merged[n-1].Strength = c.Strength
			}
			continue
		}
		merged = append(merged, c)
	}
	return merged
}

func compareClaim(a, b Claim) int {
	return cmp.Or(cmp.Compare(a.Class, b.Class), strings.Compare(a.Value, b.Value), strings.Compare(a.Net, b.Net),
		cmp.Compare(a.Strength, b.Strength))
}

func sameClaim(a, b Claim) bool { return a.Class == b.Class && a.Value == b.Value && a.Net == b.Net }

// Link validates e and adds it: both ends must be accepted facets of this
// batch (else dangling, as is a self-loop), the relation and reason must be
// in the scope's table for the two kinds (else confined), and the reason
// must be a code (else missing-field). A (from, rel, to) given twice drops
// every copy when the batch is ingested. A link refused once its triple was
// read is held (set 2, "Object drops"): Ingest keeps the item's previous
// edge of that triple, marked stale, rather than reading it as left out.
func (b *Batch) Link(e EdgeIn) error {
	if b.overLimit {
		return ErrOverLimit
	}
	if m := b.scope.maxEdges(); m > 0 && b.linkCalls >= m {
		b.overLimit = true
		return ErrOverLimit
	}
	b.linkCalls++
	if e.From < 0 || e.From >= len(b.facets) || e.To < 0 || e.To >= len(b.facets) || e.From == e.To {
		// -1 is the sentinel returned for a refused facet. That facet's
		// held/blind classification already decides the fetch outcome.
		if e.From < -1 || e.From >= len(b.facets) || e.To < -1 || e.To >= len(b.facets) {
			return b.refuseBlind(contract.DropDangling)
		}
		b.count(string(contract.DropDangling))
		return drop(contract.DropDangling)
	}
	if !slices.Contains(contract.Rels(), e.Rel) {
		return b.refuseBlind(contract.DropConfined)
	}
	// From here both ends and the rev-1 relation were read: a refusal is
	// a readable dropped edge, whose kept copy stays, marked stale.
	if !contract.ValidCode(e.Reason) {
		b.count(string(contract.DropMissingField))
		b.holdEdge(e.From, e.To, e.Rel)
		return drop(contract.DropMissingField)
	}
	if e.Need != contract.NeedNone && e.Need != contract.NeedHard && e.Need != contract.NeedSoft {
		b.count(string(contract.DropMissingField))
		b.holdEdge(e.From, e.To, e.Rel)
		return drop(contract.DropMissingField)
	}
	if !b.scope.relAllowed(e.Rel, b.facets[e.From].Kind, b.facets[e.To].Kind, e.Reason) {
		b.count(string(contract.DropConfined))
		b.holdEdge(e.From, e.To, e.Rel)
		return drop(contract.DropConfined)
	}
	if b.scope.class != ClassPeer {
		e.HasClaimed, e.Claimed = false, 0
	}
	b.edges = append(b.edges, e)
	return nil
}

// items finishes the batch: every facet whose native key is used more than
// once is dropped (duplicate-id) and its key held, edges that touch a
// dropped facet are dropped (dangling), every copy of a repeated (from,
// rel, to) is dropped (duplicate-id), and the rest becomes items sorted by
// native key, each holding its own edges. The batch's counts are updated.
func (b *Batch) items() []Item {
	if b.finished {
		return b.done
	}
	b.finished = true
	uses := map[string]int{}
	for _, f := range b.facets {
		uses[f.Native]++
	}
	keep := make([]bool, len(b.facets))
	for i, f := range b.facets {
		keep[i] = uses[f.Native] == 1
		if !keep[i] {
			b.count(string(contract.DropDuplicateID))
			b.hold(f.Native)
		}
	}
	type triple struct {
		from, to int
		rel      contract.Rel
	}
	seen := map[triple]int{}
	for _, e := range b.edges {
		seen[triple{e.From, e.To, e.Rel}]++
	}
	out := make([]Item, 0, len(b.facets))
	idx := make([]int, len(b.facets))
	for i := range b.facets {
		idx[i] = -1
		if keep[i] {
			idx[i] = len(out)
			out = append(out, b.facets[i].clone())
		}
	}
	for _, e := range b.edges {
		switch {
		case !keep[e.From] || !keep[e.To]:
			b.count(string(contract.DropDangling))
			continue
		case seen[triple{e.From, e.To, e.Rel}] > 1:
			b.count(string(contract.DropDuplicateID))
			b.holdEdge(e.From, e.To, e.Rel)
			continue
		}
		from := &out[idx[e.From]]
		from.Edges = append(from.Edges, ItemEdge{Rel: e.Rel, To: b.facets[e.To].Native, Need: e.Need,
			Reason: e.Reason, Claimed: e.Claimed, HasClaimed: e.HasClaimed})
	}
	for i := range out {
		sortEdges(out[i].Edges)
		// A claim's network reference to a dropped facet is dropped with
		// the reference (the claim stays, unscoped).
		for j := range out[i].Claims {
			if n := out[i].Claims[j].Net; n != "" && uses[n] != 1 {
				out[i].Claims[j].Net = ""
			}
		}
		out[i].Claims = mergeClaims(out[i].Claims)
	}
	sortItems(out)
	b.done = out
	return out
}

func sortEdges(es []ItemEdge) { slices.SortFunc(es, compareEdge) }

// compareEdge orders item edges by (rel, to).
func compareEdge(a, b ItemEdge) int {
	return cmp.Or(strings.Compare(string(a.Rel), string(b.Rel)), strings.Compare(a.To, b.To))
}
