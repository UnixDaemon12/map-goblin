package contract

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strconv"
	"unicode/utf8"
)

// EncodeError says why Encode refused a value: the path of the offending
// member and a code. It never holds the value.
type EncodeError struct {
	Path string
	Code string
}

// Error returns "homelab/1 encode: <path>: <code>".
func (e *EncodeError) Error() string { return "homelab/1 encode: " + e.Path + ": " + e.Code }

// Encode codes beyond the drop and refusal codes.
const (
	encBadEnum = "bad-enum" // a value outside the rev-1 vocabulary
	encBadAttr = "bad-attr" // an attribute ReadAttr would not keep unchanged
	encBadName = "bad-name" // a name, scope, reason, code or token outside its grammar
	encZeroID  = "zero-id"  // the all-zero 128-bit ID, which no issuer mints
	// encNotWritten is a member the view's writer never writes: placement
	// `current`, since the subject is the reader's own ID and `entity` is
	// always the survivor (contract.md "Items of the provisional views").
	encNotWritten = "not-written"
)

func encErr(path, code string) error { return &EncodeError{Path: path, Code: code} }

func at(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

// Document is a view document Encode writes: *GraphView, *EventsView,
// *DepsView, *ImpactView, *EntityStateView or *PlacementView.
type Document interface {
	isNil() bool
	viewName() string
	header() *Header
	limits() (items int, max int, what string)
	encodeBody(w *writer) error
}

func (v *GraphView) isNil() bool       { return v == nil }
func (v *EventsView) isNil() bool      { return v == nil }
func (v *DepsView) isNil() bool        { return v == nil }
func (v *ImpactView) isNil() bool      { return v == nil }
func (v *EntityStateView) isNil() bool { return v == nil }
func (v *PlacementView) isNil() bool   { return v == nil }

func (*GraphView) viewName() string       { return ViewGraph }
func (*EventsView) viewName() string      { return ViewEvents }
func (*DepsView) viewName() string        { return ViewDeps }
func (*ImpactView) viewName() string      { return ViewImpact }
func (*EntityStateView) viewName() string { return ViewEntityState }
func (*PlacementView) viewName() string   { return ViewPlacement }

func (v *GraphView) header() *Header       { return &v.Header }
func (v *EventsView) header() *Header      { return &v.Header }
func (v *DepsView) header() *Header        { return &v.Header }
func (v *ImpactView) header() *Header      { return &v.Header }
func (v *EntityStateView) header() *Header { return &v.Header }
func (v *PlacementView) header() *Header   { return &v.Header }

func (v *GraphView) limits() (int, int, string) {
	l := DefaultLimits(ViewGraph)
	if len(v.Edges) > l.MaxEdges {
		return len(v.Edges), l.MaxEdges, "edges"
	}
	return len(v.Entities), l.MaxEntities, "entities"
}
func (v *EventsView) limits() (int, int, string) {
	return len(v.Events), DefaultLimits(ViewEvents).MaxEvents, "events"
}
func (v *DepsView) limits() (int, int, string) {
	return len(v.Items), DefaultLimits(ViewDeps).MaxItems, "items"
}
func (v *ImpactView) limits() (int, int, string) {
	return len(v.Items), DefaultLimits(ViewImpact).MaxItems, "items"
}
func (v *EntityStateView) limits() (int, int, string) {
	return len(v.Items), DefaultLimits(ViewEntityState).MaxItems, "items"
}
func (v *PlacementView) limits() (int, int, string) {
	return len(v.Items), DefaultLimits(ViewPlacement).MaxItems, "items"
}

// Encode writes a view document in the recommended member order with its
// arrays sorted (design 1.1), after checking every value a reader checks.
// An empty Contract, Type or View is filled in (Name, "view", the view's
// name), a zero Rev becomes Rev and a zero ViewV becomes 1. Encode refuses
// rather than repairs: callers clean attribute values with Clean and
// normalise claims with NormClaim first. It never changes v. A page over the
// view's default caps or the page ceiling (MaxPageBytes) is refused too; a
// larger answer must be paged. Readers decode Encode's output with zero
// drops and count nothing in it unknown: every writer test checks exactly
// that.
//
// Encode is a writer, so it writes only rev-1 vocabulary: it refuses the
// literal "unknown" where the vocabulary leaves it out (a kind, a relation,
// an event type or state, a dir or a mode: bad-enum, A1K-CON-2). A status
// the caller did not set is the zero Status, StatusUnknown, and is written
// "unknown", never "ok" (A1K-CON-3). It refuses the all-zero ID in every ID
// member (zero-id, C-047): an unset 16-byte array encodes to it, and no
// issuer mints it, though a reader parses it like any other ID.
//
// Each graph page is checked on its own: an edge's ends, and an `ip`
// claim's `net`, must be entities of the same page (dangling), though a
// reader resolves edges across every page of one logical response
// (ResolveGraph). A writer that pages a graph therefore puts each edge on a
// page that holds both its ends, as Atlas's own views will (A8b,
// A1K-CON-8).
func Encode(d Document) ([]byte, error) { return encode(d, false) }

// reencode writes a decoded document back as it was read: as Encode, except
// that the literal "unknown" a reader made of a newer writer's value is
// written as read. Only the decoder's tests use it (FuzzDecode and the
// vectors' comparison form re-encode what they decoded); a writer uses
// Encode.
func reencode(d Document) ([]byte, error) { return encode(d, true) }

func encode(d Document, asRead bool) ([]byte, error) {
	if d == nil || d.isNil() {
		return nil, encErr("", "nil-document")
	}
	h := *d.header()
	if h.Contract == "" {
		h.Contract = Name
	}
	if h.Type == "" {
		h.Type = "view"
	}
	if h.View == "" {
		h.View = d.viewName()
	}
	if h.Rev == 0 {
		h.Rev = Rev
	}
	if h.ViewV == 0 {
		h.ViewV = 1
	}
	if err := checkHeader(h, d.viewName()); err != nil {
		return nil, err
	}
	if n, max, what := d.limits(); n > max {
		return nil, encErr(what, string(RefuseTooMany))
	}
	w := &writer{asRead: asRead}
	w.open('{')
	w.member("contract").str(h.Contract)
	w.member("rev").int(h.Rev)
	w.member("type").str(h.Type)
	w.member("view").str(h.View)
	w.member("view_v").int(h.ViewV)
	w.member("tool").str(h.Tool)
	w.member("generated").str(h.Generated.String())
	w.member("snapshot").str(h.Snapshot)
	w.member("complete").bool(h.Complete)
	if h.Next != "" {
		w.member("next").str(h.Next)
	}
	if err := d.encodeBody(w); err != nil {
		return nil, err
	}
	w.close('}')
	if len(w.b) > DefaultLimits(d.viewName()).pageCap() {
		return nil, encErr("", string(RefuseTooLarge))
	}
	return w.b, nil
}

func checkHeader(h Header, view string) error {
	switch {
	case h.Contract != Name:
		return encErr("contract", string(RefuseContractMajor))
	case h.Rev < 1 || h.Rev > MaxInt:
		return encErr("rev", string(RefuseBadNumber))
	case h.Type != "view" || h.View != view:
		return encErr("view", string(RefuseBadHeader))
	case h.ViewV < 1 || h.ViewV > MaxInt:
		return encErr("view_v", string(RefuseBadNumber))
	case !ValidName(h.Tool):
		return encErr("tool", encBadName)
	case h.Generated.IsZero():
		return encErr("generated", string(DropMissingField))
	case !ValidToken(h.Snapshot):
		return encErr("snapshot", encBadName)
	case h.Next != "" && !ValidToken(h.Next):
		return encErr("next", encBadName)
	}
	return nil
}

func checkID(path string, id ID, p Prefix) error {
	if id == "" {
		return encErr(path, string(DropMissingField))
	}
	if _, err := ParseID(string(id), p); err != nil {
		return encErr(path, string(DropBadID))
	}
	return nil
}

// id checks an ID member as checkID does; a writer also refuses the
// all-zero ID (zero-id), which a re-encode (asRead) writes as read.
func (w *writer) id(path string, id ID, p Prefix) error {
	if err := checkID(path, id, p); err != nil {
		return err
	}
	if !w.asRead && allZeroID(id) {
		return encErr(path, encZeroID)
	}
	return nil
}

// allZeroID reports whether a valid ID holds the all-zero 128-bit value
// (its 26 characters after the prefix are all `0`).
func allZeroID(id ID) bool {
	b, ok := id.Bytes()
	return ok && b == [16]byte{}
}

// vocab refuses a value outside its vocabulary (bad-enum): read is whether
// a reader reads it back unchanged (Parse(x) == x), known whether it is a
// rev-1 value. A writer writes only known values; a re-encode (asRead)
// also writes the literal "unknown" a reader made of a newer value.
func (w *writer) vocab(path string, read, known bool) error {
	if !read || (!known && !w.asRead) {
		return encErr(path, encBadEnum)
	}
	return nil
}

func checkKind(w *writer, path string, k Kind) error {
	if DeniedKind(string(k)) {
		return encErr(path, string(DropDeniedKind))
	}
	return w.vocab(path, ParseKind(string(k)) == k, knownKind(string(k)))
}

func checkStatus(path string, s Status) error {
	if s > StatusFail {
		return encErr(path, encBadEnum)
	}
	return nil
}

func checkConfidence(path string, c Confidence) error {
	if c > ConfidenceObserved {
		return encErr(path, encBadEnum)
	}
	return nil
}

func checkRel(w *writer, path string, r Rel) error {
	return w.vocab(path, ParseRel(string(r)) == r, knownRel(string(r)))
}

func checkTime(path string, t Time) error {
	if t.IsZero() {
		return encErr(path, string(DropMissingField))
	}
	return nil
}

func (v *GraphView) encodeBody(w *writer) error {
	ents := slices.Clone(v.Entities)
	slices.SortFunc(ents, func(a, b Entity) int { return cmp.Compare(a.ID, b.ID) })
	kinds := make(map[ID]Kind, len(ents))
	for i, e := range ents {
		if i > 0 && ents[i-1].ID == e.ID {
			return encErr(at("entities", i), string(DropDuplicateID))
		}
		kinds[e.ID] = e.Kind
	}
	w.member("entities").open('[')
	for i, e := range ents {
		if err := encodeEntity(w, at("entities", i), e, kinds); err != nil {
			return err
		}
	}
	w.close(']')
	edges := slices.Clone(v.Edges)
	slices.SortFunc(edges, compareEdges)
	w.member("edges").open('[')
	for i, e := range edges {
		path := at("edges", i)
		if i > 0 && compareEdges(edges[i-1], e) == 0 {
			return encErr(path, string(DropDuplicateID))
		}
		if err := encodeEdge(w, path, e, kinds); err != nil {
			return err
		}
	}
	w.close(']')
	return nil
}

func encodeEntity(w *writer, path string, e Entity, kinds map[ID]Kind) error {
	if err := w.id(path+".id", e.ID, PrefixEntity); err != nil {
		return err
	}
	if err := checkKind(w, path+".kind", e.Kind); err != nil {
		return err
	}
	if err := checkStatus(path+".status", e.Status); err != nil {
		return err
	}
	if err := checkTime(path+".seen", e.Seen); err != nil {
		return err
	}
	if len(e.Claims) > MaxClaims {
		return encErr(path+".claims", string(DropOverCap))
	}
	if len(e.Attrs) > MaxAttrs {
		return encErr(path+".attrs", string(DropOverCap))
	}
	keys := slices.Clone(e.Claims)
	slices.SortFunc(keys, compareClaims)
	keys = slices.Compact(keys)
	for i, k := range keys {
		kp := at(path+".claims", i)
		if _, ok := ParseClaimType(string(k.T)); !ok {
			return encErr(kp, string(DropBadKey))
		}
		if c, err := NormClaim(k.T, k.V); err != nil || c != k.V {
			return encErr(kp, string(DropBadKey))
		}
		if !k.Net.IsZero() {
			if k.T != ClaimIP {
				return encErr(kp, string(DropBadKey))
			}
			if err := w.id(kp+".net", k.Net, PrefixEntity); err != nil {
				return err
			}
			if kinds[k.Net] != KindNetwork {
				return encErr(kp+".net", string(DropDangling))
			}
		}
	}
	attrKeys := slices.Sorted(maps.Keys(e.Attrs))
	for _, k := range attrKeys {
		if !ValidAttr(e.Kind, k, e.Attrs[k]) {
			return encErr(path+".attrs", encBadAttr)
		}
	}
	w.open('{')
	w.member("id").str(string(e.ID))
	w.member("kind").str(string(e.Kind))
	w.member("status").str(e.Status.String())
	if !e.Since.IsZero() {
		w.member("since").str(e.Since.String())
	}
	w.member("seen").str(e.Seen.String())
	if !e.StaleSince.IsZero() {
		w.member("stale_since").str(e.StaleSince.String())
	}
	if len(keys) > 0 {
		w.member("claims").open('[')
		for _, k := range keys {
			w.open('{')
			w.member("t").str(string(k.T))
			w.member("v").str(k.V)
			if !k.Net.IsZero() {
				w.member("net").str(string(k.Net))
			}
			w.close('}')
		}
		w.close(']')
	}
	if len(attrKeys) > 0 {
		w.member("attrs").open('{')
		for _, k := range attrKeys {
			w.member(k).str(e.Attrs[k])
		}
		w.close('}')
	}
	w.close('}')
	return nil
}

func encodeEdge(w *writer, path string, e Edge, kinds map[ID]Kind) error {
	if err := w.id(path+".from", e.From, PrefixEntity); err != nil {
		return err
	}
	if err := w.id(path+".to", e.To, PrefixEntity); err != nil {
		return err
	}
	if _, ok := kinds[e.From]; !ok || e.From == e.To {
		return encErr(path+".from", string(DropDangling))
	}
	if _, ok := kinds[e.To]; !ok {
		return encErr(path+".to", string(DropDangling))
	}
	if err := checkRel(w, path+".rel", e.Rel); err != nil {
		return err
	}
	if len(e.Evidence) == 0 {
		return encErr(path+".evidence", string(DropMissingField))
	}
	if len(e.Evidence) > MaxEvidence {
		return encErr(path+".evidence", string(DropOverCap))
	}
	ev := slices.Clone(e.Evidence)
	slices.SortFunc(ev, compareEvidence)
	ev = slices.Compact(ev)
	for i, x := range ev {
		ep := at(path+".evidence", i)
		switch {
		case !ValidScope(x.Scope):
			return encErr(ep+".scope", encBadName)
		case !ValidCode(x.Reason):
			return encErr(ep+".reason", encBadName)
		case x.Need != NeedNone && x.Need != NeedHard && x.Need != NeedSoft:
			return encErr(ep+".need", encBadEnum)
		}
		if err := checkConfidence(ep+".confidence", x.Confidence); err != nil {
			return err
		}
		if err := checkTime(ep+".seen", x.Seen); err != nil {
			return err
		}
	}
	w.open('{')
	w.member("from").str(string(e.From))
	w.member("rel").str(string(e.Rel))
	w.member("to").str(string(e.To))
	w.member("evidence").open('[')
	for _, x := range ev {
		w.open('{')
		w.member("scope").str(x.Scope)
		w.member("confidence").str(x.Confidence.String())
		w.member("reason").str(x.Reason)
		if x.Need != NeedNone {
			w.member("need").str(string(x.Need))
		}
		w.member("seen").str(x.Seen.String())
		if !x.StaleSince.IsZero() {
			w.member("stale_since").str(x.StaleSince.String())
		}
		w.close('}')
	}
	w.close(']')
	w.close('}')
	return nil
}

func (v *EventsView) encodeBody(w *writer) error {
	evs := slices.Clone(v.Events)
	slices.SortFunc(evs, func(a, b Event) int {
		return cmp.Or(cmp.Compare(a.Time.Unix(), b.Time.Unix()), cmp.Compare(a.ID, b.ID))
	})
	seen := make(map[ID]bool, len(evs))
	w.member("events").open('[')
	for i, e := range evs {
		path := at("events", i)
		if seen[e.ID] {
			return encErr(path, string(DropDuplicateID))
		}
		seen[e.ID] = true
		if err := encodeEvent(w, path, e); err != nil {
			return err
		}
	}
	w.close(']')
	if v.Truncated < 0 || v.Truncated > MaxInt {
		return encErr("truncated", string(RefuseBadNumber))
	}
	if v.Truncated > 0 {
		w.member("truncated").int(v.Truncated)
	}
	return nil
}

func encodeEvent(w *writer, path string, e Event) error {
	if err := w.id(path+".id", e.ID, PrefixEvent); err != nil {
		return err
	}
	if !ValidName(e.Tool) {
		return encErr(path+".tool", encBadName)
	}
	if err := w.vocab(path+".type", ParseEventType(string(e.Type)) == e.Type, knownEventType(string(e.Type))); err != nil {
		return err
	}
	if err := w.vocab(path+".state", ParseEventState(string(e.State)) == e.State, knownEventState(string(e.State))); err != nil {
		return err
	}
	switch {
	case !ValidCode(e.Code):
		return encErr(path+".code", encBadName)
	case len(e.Counts) > MaxCounts:
		return encErr(path+".counts", string(DropOverCap))
	}
	if err := checkStatus(path+".severity", e.Severity); err != nil {
		return err
	}
	if !e.Entity.IsZero() {
		if err := w.id(path+".entity", e.Entity, PrefixEntity); err != nil {
			return err
		}
	}
	if e.App != "" && (!ValidName(string(e.App)) || ParseApp(string(e.App)) != e.App) {
		return encErr(path+".app", encBadEnum)
	}
	countKeys := slices.Sorted(maps.Keys(e.Counts))
	for _, k := range countKeys {
		if n := e.Counts[k]; !ValidCountKey(k) || n < 0 || n > MaxInt {
			return encErr(path+".counts", encBadName)
		}
	}
	if err := checkTime(path+".time", e.Time); err != nil {
		return err
	}
	w.open('{')
	w.member("id").str(string(e.ID))
	w.member("tool").str(e.Tool)
	w.member("type").str(string(e.Type))
	w.member("state").str(string(e.State))
	w.member("severity").str(e.Severity.String())
	w.member("code").str(e.Code)
	if !e.Entity.IsZero() {
		w.member("entity").str(string(e.Entity))
	}
	if e.App != "" {
		w.member("app").str(string(e.App))
	}
	if len(countKeys) > 0 {
		w.member("counts").open('{')
		for _, k := range countKeys {
			w.member(k).int(e.Counts[k])
		}
		w.close('}')
	}
	w.member("time").str(e.Time.String())
	w.close('}')
	return nil
}

// current checks an optional top-level `current`.
func (w *writer) current(id ID) error {
	if id.IsZero() {
		return nil
	}
	return w.id("current", id, PrefixEntity)
}

func (v *DepsView) encodeBody(w *writer) error {
	if err := w.id("subject", v.Subject, PrefixEntity); err != nil {
		return err
	}
	if err := w.current(v.Current); err != nil {
		return err
	}
	if v.Counts.NeedsUnlinked < 0 || v.Counts.NeedsUnlinked > MaxInt ||
		v.Counts.NeededByUnlinked < 0 || v.Counts.NeededByUnlinked > MaxInt {
		return encErr("counts", string(RefuseBadNumber))
	}
	items := slices.Clone(v.Items)
	slices.SortFunc(items, compareDeps)
	w.member("subject").str(string(v.Subject))
	if !v.Current.IsZero() {
		w.member("current").str(string(v.Current))
	}
	w.member("items").open('[')
	for i, it := range items {
		path := at("items", i)
		if i > 0 && compareDeps(items[i-1], it) == 0 {
			return encErr(path, string(DropDuplicateID))
		}
		if err := w.id(path+".entity", it.Entity, PrefixEntity); err != nil {
			return err
		}
		if err := checkKind(w, path+".kind", it.Kind); err != nil {
			return err
		}
		if err := checkStatus(path+".status", it.Status); err != nil {
			return err
		}
		if err := checkTime(path+".seen", it.Seen); err != nil {
			return err
		}
		if err := checkRel(w, path+".rel", it.Rel); err != nil {
			return err
		}
		if err := w.vocab(path+".dir", ParseDir(string(it.Dir)) == it.Dir, knownDir(string(it.Dir))); err != nil {
			return err
		}
		if it.Depth < 1 || it.Depth > MaxInt {
			return encErr(path+".depth", string(RefuseBadNumber))
		}
		if err := checkConfidence(path+".confidence", it.Confidence); err != nil {
			return err
		}
		w.open('{')
		w.member("entity").str(string(it.Entity))
		w.member("kind").str(string(it.Kind))
		w.member("status").str(it.Status.String())
		w.member("seen").str(it.Seen.String())
		w.member("stale").bool(it.Stale)
		w.member("rel").str(string(it.Rel))
		w.member("dir").str(string(it.Dir))
		w.member("depth").int(it.Depth)
		w.member("confidence").str(it.Confidence.String())
		w.member("holdable").bool(it.Holdable)
		w.close('}')
	}
	w.close(']')
	w.member("counts").open('{')
	w.member("needs_unlinked").int(v.Counts.NeedsUnlinked)
	w.member("needed_by_unlinked").int(v.Counts.NeededByUnlinked)
	w.close('}')
	w.member("truncated").bool(v.Truncated)
	return nil
}

func (v *ImpactView) encodeBody(w *writer) error {
	if err := w.id("root", v.Root, PrefixEntity); err != nil {
		return err
	}
	if err := w.current(v.Current); err != nil {
		return err
	}
	if err := w.vocab("mode", ParseMode(string(v.Mode)) == v.Mode, knownMode(string(v.Mode))); err != nil {
		return err
	}
	for _, n := range []int64{v.Counts.Stop, v.Counts.Cutoff, v.Counts.Degrade, v.Counts.Unknown} {
		if n < 0 || n > MaxInt {
			return encErr("counts", string(RefuseBadNumber))
		}
	}
	if v.Withheld < 0 || v.Withheld > MaxInt {
		return encErr("withheld", string(RefuseBadNumber))
	}
	items := slices.Clone(v.Items)
	slices.SortFunc(items, func(a, b ImpactItem) int { return cmp.Compare(a.Entity, b.Entity) })
	w.member("root").str(string(v.Root))
	if !v.Current.IsZero() {
		w.member("current").str(string(v.Current))
	}
	w.member("mode").str(string(v.Mode))
	w.member("items").open('[')
	for i, it := range items {
		path := at("items", i)
		if i > 0 && items[i-1].Entity == it.Entity {
			return encErr(path, string(DropDuplicateID))
		}
		if err := w.id(path+".entity", it.Entity, PrefixEntity); err != nil {
			return err
		}
		if err := checkKind(w, path+".kind", it.Kind); err != nil {
			return err
		}
		if it.Effect == EffectNone || it.Effect > EffectStop {
			return encErr(path+".effect", encBadEnum)
		}
		if it.Firm == EffectUnknown || it.Firm > EffectStop {
			return encErr(path+".firm", encBadEnum)
		}
		if err := checkConfidence(path+".confidence", it.Confidence); err != nil {
			return err
		}
		w.open('{')
		w.member("entity").str(string(it.Entity))
		w.member("kind").str(string(it.Kind))
		w.member("effect").str(it.Effect.String())
		if it.Firm != EffectNone {
			w.member("firm").str(it.Firm.String())
		}
		w.member("confidence").str(it.Confidence.String())
		w.member("holdable").bool(it.Holdable)
		w.member("stale").bool(it.Stale)
		w.close('}')
	}
	w.close(']')
	w.member("counts").open('{')
	w.member("stop").int(v.Counts.Stop)
	w.member("cutoff").int(v.Counts.Cutoff)
	w.member("degrade").int(v.Counts.Degrade)
	w.member("unknown").int(v.Counts.Unknown)
	w.close('}')
	w.member("truncated").bool(v.Truncated)
	if v.Incomplete {
		w.member("incomplete").bool(true)
	}
	if v.Withheld > 0 {
		w.member("withheld").int(v.Withheld)
	}
	return nil
}

func (v *EntityStateView) encodeBody(w *writer) error {
	items := slices.Clone(v.Items)
	slices.SortFunc(items, func(a, b EntityStateItem) int { return cmp.Compare(a.Entity, b.Entity) })
	w.member("items").open('[')
	for i, it := range items {
		path := at("items", i)
		if i > 0 && items[i-1].Entity == it.Entity {
			return encErr(path, string(DropDuplicateID))
		}
		if err := w.id(path+".entity", it.Entity, PrefixEntity); err != nil {
			return err
		}
		if err := checkStatus(path+".status", it.Status); err != nil {
			return err
		}
		if err := checkTime(path+".seen", it.Seen); err != nil {
			return err
		}
		w.open('{')
		w.member("entity").str(string(it.Entity))
		w.member("status").str(it.Status.String())
		if !it.Since.IsZero() {
			w.member("since").str(it.Since.String())
		}
		w.member("seen").str(it.Seen.String())
		w.close('}')
	}
	w.close(']')
	return nil
}

// checkRun checks a running state; the empty Run is written as unknown.
func checkRun(path string, r Run) (Run, error) {
	if r == "" {
		r = RunUnknown
	}
	if ParseRun(string(r)) != r {
		return r, encErr(path, encBadEnum)
	}
	return r, nil
}

func (v *PlacementView) encodeBody(w *writer) error {
	if err := w.current(v.Current); err != nil {
		return err
	}
	if !v.Current.IsZero() && !w.asRead {
		return encErr("current", encNotWritten)
	}
	items := slices.Clone(v.Items)
	slices.SortFunc(items, func(a, b PlacementItem) int { return cmp.Compare(a.Subject, b.Subject) })
	if !v.Current.IsZero() {
		w.member("current").str(string(v.Current))
	}
	w.member("items").open('[')
	for i, it := range items {
		path := at("items", i)
		if i > 0 && items[i-1].Subject == it.Subject {
			return encErr(path, string(DropDuplicateID))
		}
		if err := w.id(path+".subject", it.Subject, PrefixEntity); err != nil {
			return err
		}
		if !it.Entity.IsZero() {
			if err := w.id(path+".entity", it.Entity, PrefixEntity); err != nil {
				return err
			}
		}
		if it.Kind != "" {
			// The kind of entity, written only with it.
			if it.Entity.IsZero() && !w.asRead {
				return encErr(path+".kind", string(DropMissingField))
			}
			if err := checkKind(w, path+".kind", it.Kind); err != nil {
				return err
			}
		}
		if err := checkStatus(path+".status", it.Status); err != nil {
			return err
		}
		run, err := checkRun(path+".run", it.Run)
		if err != nil {
			return err
		}
		h := it.Host
		var hostRun Run
		if it.HasHost {
			if err := w.id(path+".host.entity", h.Entity, PrefixEntity); err != nil {
				return err
			}
			if err := checkKind(w, path+".host.kind", h.Kind); err != nil {
				return err
			}
			if err := checkStatus(path+".host.status", h.Status); err != nil {
				return err
			}
			if err := checkTime(path+".host.seen", h.Seen); err != nil {
				return err
			}
			if hostRun, err = checkRun(path+".host.run", h.Run); err != nil {
				return err
			}
			if h.Form != "" && !slices.Contains(hostFormList, h.Form) {
				return encErr(path+".host.form", encBadEnum)
			}
		}
		if len(it.Storage) > MaxStorage {
			return encErr(path+".storage", string(DropOverCap))
		}
		storage := slices.Clone(it.Storage)
		slices.SortFunc(storage, func(a, b PlacementStorage) int { return cmp.Compare(a.Entity, b.Entity) })
		for j, s := range storage {
			sp := at(path+".storage", j)
			if j > 0 && storage[j-1].Entity == s.Entity {
				return encErr(sp, string(DropDuplicateID))
			}
			if err := w.id(sp+".entity", s.Entity, PrefixEntity); err != nil {
				return err
			}
			if err := checkStatus(sp+".status", s.Status); err != nil {
				return err
			}
			if err := checkTime(sp+".seen", s.Seen); err != nil {
				return err
			}
			if s.HasFill && (s.FillPct < 0 || s.FillPct > 100) {
				return encErr(sp+".fill_pct", string(RefuseBadNumber))
			}
			if s.Form != "" && !slices.Contains(storageFormList, s.Form) {
				return encErr(sp+".form", encBadEnum)
			}
		}
		w.open('{')
		w.member("subject").str(string(it.Subject))
		if !it.Entity.IsZero() {
			w.member("entity").str(string(it.Entity))
		}
		if it.Kind != "" {
			w.member("kind").str(string(it.Kind))
		}
		w.member("status").str(it.Status.String())
		w.member("run").str(string(run))
		if !it.Seen.IsZero() {
			w.member("seen").str(it.Seen.String())
		}
		w.member("stale").bool(it.Stale)
		if it.HasHost {
			w.member("host").open('{')
			w.member("entity").str(string(h.Entity))
			w.member("kind").str(string(h.Kind))
			w.member("status").str(h.Status.String())
			w.member("seen").str(h.Seen.String())
			w.member("run").str(string(hostRun))
			w.member("stale").bool(h.Stale)
			if h.Form != "" {
				w.member("form").str(h.Form)
			}
			w.close('}')
		}
		if len(storage) > 0 {
			w.member("storage").open('[')
			for _, s := range storage {
				w.open('{')
				w.member("entity").str(string(s.Entity))
				w.member("status").str(s.Status.String())
				w.member("seen").str(s.Seen.String())
				if s.HasFill {
					w.member("fill_pct").int(s.FillPct)
				}
				w.member("stale").bool(s.Stale)
				if s.Form != "" {
					w.member("form").str(s.Form)
				}
				w.close('}')
			}
			w.close(']')
		}
		if it.StorageTruncated {
			w.member("storage_truncated").bool(true)
		}
		w.close('}')
	}
	w.close(']')
	return nil
}

// EncodeGone writes the body of a HandlerGone answer: `{"since":<time>}`.
// It refuses a zero time.
func EncodeGone(since Time) ([]byte, error) {
	if err := checkTime("since", since); err != nil {
		return nil, err
	}
	w := &writer{}
	w.open('{')
	w.member("since").str(since.String())
	w.close('}')
	return w.b, nil
}

// writer appends compact JSON. It tracks whether a comma is due at each
// open level.
type writer struct {
	b     []byte
	comma []bool // per open level: a value was written at this level
	// asRead is set for a re-encode of a decoded document (reencode).
	asRead bool
}

func (w *writer) sep() {
	if n := len(w.comma); n > 0 {
		if w.comma[n-1] {
			w.b = append(w.b, ',')
		}
		w.comma[n-1] = true
	}
}

func (w *writer) open(c byte) *writer {
	w.sep()
	w.b = append(w.b, c)
	w.comma = append(w.comma, false)
	return w
}

func (w *writer) close(c byte) {
	w.b = append(w.b, c)
	w.comma = w.comma[:len(w.comma)-1]
}

// member writes a member name; the next call writes its value.
func (w *writer) member(name string) *writer {
	w.sep()
	w.b = appendString(w.b, name)
	w.b = append(w.b, ':')
	// The value that follows must not write another comma.
	w.comma[len(w.comma)-1] = false
	return w
}

func (w *writer) value(f func([]byte) []byte) {
	w.sep()
	w.b = f(w.b)
}

func (w *writer) str(s string) { w.value(func(b []byte) []byte { return appendString(b, s) }) }

func (w *writer) int(n int64) { w.value(func(b []byte) []byte { return strconv.AppendInt(b, n, 10) }) }

func (w *writer) bool(v bool) { w.value(func(b []byte) []byte { return strconv.AppendBool(b, v) }) }

// appendString writes s as a JSON string with the minimal escapes: `\"`,
// `\\`, and `\u00xx` (lower-case hex) for U+0000 to U+001F. Everything else,
// U+2028, U+2029, `<`, `>` and `&` included, is written as raw UTF-8. This is
// also the canonical string form.
func appendString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}

// CanonicalMaxDepth is the deepest nesting Canonical accepts.
const CanonicalMaxDepth = 32

// ErrCanonicalNull is returned by Canonical for a null inside an array,
// which has no canonical form (a null member is simply omitted).
var ErrCanonicalNull = errors.New("homelab/1: canonical: null in an array")

// Canonical returns the Atlas-internal canonical encoding of a JSON
// document (the journal's graph hash and the claim fingerprint, design 3.4
// and 5.3). It exists only inside Atlas: no other tool needs it, and writer
// vectors compare decoded values, never bytes.
//
// The input is read under the homelab/1 encoding rules (raw UTF-8, duplicate
// members refused, integers 0 to 2^53-1 only, U+FFFD refused), with depth up
// to CanonicalMaxDepth. The output has no white space; object members sorted
// by the bytes of their names; null members omitted; arrays in their given
// order; integers in decimal; strings with the minimal escapes of
// appendString. Canonical(Canonical(x)) == Canonical(x).
func Canonical(b []byte) ([]byte, error) {
	if !utf8.Valid(b) {
		return nil, refuse(RefuseNotUTF8)
	}
	p := newParser(b, CanonicalMaxDepth)
	v, err := p.open()
	if err != nil {
		return nil, err
	}
	out, err := canonicalValue(p, v, nil)
	if err != nil {
		return nil, err
	}
	if err := p.end(); err != nil {
		return nil, err
	}
	return out, nil
}

// canonicalValue appends the canonical form of v (already opened).
func canonicalValue(p *parser, v value, out []byte) ([]byte, error) {
	switch v.k {
	case vString:
		return appendString(out, v.s), nil
	case vNumber:
		return strconv.AppendInt(out, v.n, 10), nil
	case vBool:
		return strconv.AppendBool(out, v.b), nil
	case vNull:
		return append(out, "null"...), nil
	case vArray:
		out = append(out, '[')
		n := 0
		err := p.elements(func() error {
			ev, err := p.open()
			if err != nil {
				return err
			}
			if ev.k == vNull {
				return ErrCanonicalNull
			}
			if n > 0 {
				out = append(out, ',')
			}
			n++
			out, err = canonicalValue(p, ev, out)
			return err
		})
		return append(out, ']'), err
	case vObject:
		type member struct {
			name string
			val  []byte
		}
		var ms []member
		err := p.members(func(name string) error {
			mv, err := p.open()
			if err != nil {
				return err
			}
			if mv.k == vNull {
				return nil
			}
			val, err := canonicalValue(p, mv, nil)
			ms = append(ms, member{name: name, val: val})
			return err
		})
		if err != nil {
			return out, err
		}
		slices.SortFunc(ms, func(a, b member) int { return cmp.Compare(a.name, b.name) })
		out = append(out, '{')
		for i, m := range ms {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendString(out, m.name)
			out = append(out, ':')
			out = append(out, m.val...)
		}
		return append(out, '}'), nil
	}
	return out, refuse(RefuseNotJSON)
}
