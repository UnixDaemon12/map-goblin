package contract

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"
)

// View names of rev 1. Each bundle carries exactly one view, so a view name
// is also its bundle name.
const (
	ViewGraph       = "graph"
	ViewEvents      = "events"
	ViewDeps        = "deps"
	ViewImpact      = "impact"
	ViewEntityState = "entity-state"
	ViewPlacement   = "placement"
)

// Views returns the rev-1 view names.
func Views() []string {
	return []string{ViewGraph, ViewEvents, ViewDeps, ViewImpact, ViewEntityState, ViewPlacement}
}

// MaxPageBytes is the page ceiling: the largest body one page may have, so
// that frame("homelab/1 response-body v1", reason, body) fills the largest
// padding bucket (1 MiB; the pairing kit seals nothing larger). The frame
// adds 38 bytes for a success: the 26-byte label and three 4-byte lengths.
// A reader refuses a larger page (too-large), whatever the view's summed
// cap and whatever the provider's padding buckets. A provider pages so
// that each page's frame fits its own largest padding bucket, whatever its
// admin set, and is never above 1 MiB.
const MaxPageBytes = 1<<20 - 38

// Limits caps one logical response (design 1.8): bytes and the number of
// top-level items, summed over every page, plus the per-page byte ceiling.
// A zero field takes the view's default (DefaultLimits).
type Limits struct {
	MaxBytes     int
	MaxEntities  int
	MaxEdges     int
	MaxItems     int
	MaxEvents    int
	MaxPageBytes int
}

// DefaultLimits returns the reader caps of a view: 4 MiB for `graph`,
// 64 KiB for Gluarr's `card`, 256 KiB for every other view; 10,000 entities,
// 50,000 edges, 2,000 items and 500 events; and the page ceiling
// MaxPageBytes. The counts and bytes are summed over pages.
func DefaultLimits(view string) Limits {
	l := Limits{MaxBytes: 256 << 10, MaxEntities: 10000, MaxEdges: 50000, MaxItems: 2000, MaxEvents: 500,
		MaxPageBytes: MaxPageBytes}
	switch view {
	case ViewGraph:
		l.MaxBytes = 4 << 20
	case "card":
		l.MaxBytes = 64 << 10
	}
	return l
}

func (l Limits) withDefaults(view string) Limits {
	d := DefaultLimits(view)
	if l.MaxBytes > 0 {
		d.MaxBytes = l.MaxBytes
	}
	if l.MaxEntities > 0 {
		d.MaxEntities = l.MaxEntities
	}
	if l.MaxEdges > 0 {
		d.MaxEdges = l.MaxEdges
	}
	if l.MaxItems > 0 {
		d.MaxItems = l.MaxItems
	}
	if l.MaxEvents > 0 {
		d.MaxEvents = l.MaxEvents
	}
	if l.MaxPageBytes > 0 {
		d.MaxPageBytes = l.MaxPageBytes
	}
	return d
}

// pageCap is the most bytes one document may have: the smaller of the
// summed cap and the page ceiling.
func (l Limits) pageCap() int { return min(l.MaxBytes, l.MaxPageBytes) }

// Options says what the reader asked for.
type Options struct {
	// ViewV is the version the reader asked for: its version floor for the
	// (pair, bundle) (VersionFloor.Floor); 0 means 1. A document with a
	// lower `view_v` is refused (view-version); a higher one is an additive
	// version of the same major and is read. The major itself is checked
	// through `contract`.
	ViewV int64
	// Asked is the requested deps subject or impact root. Zero skips the
	// check; a real exchange always sets it.
	Asked ID
	// Limits caps the document; zero fields take DefaultLimits.
	Limits Limits
}

// Stats counts what a reader dropped or ignored in a document it accepted.
//
// Dropped and AttrsDropped are diagnostics: a count above zero shows as a
// "contract mismatch", never as payload. Unknown is not a diagnostic: it
// counts what a newer writer may legitimately send (unknown members, enum
// values outside the rev-1 vocabulary, claim types, attribute keys and
// attribute values), which reads safely (design 1.10.2, K5).
//
// Counting rule: an object dropped for its own fault counts once under its
// code, and nothing inside it is counted. A drop decided across objects
// (duplicate-id, dangling) does not undo counts already made inside them.
type Stats struct {
	// Dropped counts dropped objects by code.
	Dropped map[Drop]int
	// AttrsDropped counts malformed attributes and event counts dropped
	// one by one.
	AttrsDropped int
	// Unknown counts newer-writer values read safely, in objects the reader
	// kept.
	Unknown int
	// Elements counts the elements of the document's own view arrays as read,
	// before any drop. It is not a diagnostic, and Map leaves it out.
	Elements Elements
	// Unread counts the dropped objects of the body's arrays whose identity
	// did not read (contract.md "Object checks"). With Readable it is the
	// decoder's drop report, which a reader applies under the stale rules'
	// "Object drops": an unread identity makes the fetch incomplete. A
	// nested object (a claim, an evidence item, a placement host or storage
	// entry) is never reported: it is judged with its parent. Map leaves it
	// out.
	Unread int
	// readable holds the identities of the dropped objects of the body's
	// arrays whose identity read, in the order they were dropped and
	// possibly more than once; Readable returns each once. A Stats owns
	// its list: report and merge append to it in place (amortised O(1)),
	// merge only reads the other's, and no Stats is copied and then
	// appended to on both sides, so no two values share spare capacity.
	readable []Identity
	// quiet counts the optional members a reader dropped alone, uncounted:
	// a wrong-typed or invalid optional member, which a reader reads as
	// absent. It is never a diagnostic and Map leaves it out; only a
	// writer's self-test reads it (SelfTest, `optional-dropped`).
	quiet int
}

// Identity is the identity of an object of a body's arrays, its members in
// member order (contract.md "Object checks"): an entity's or an event's
// `id`; an edge's `from`, `rel` and `to`; a `deps` item's `entity` and
// `dir`; an `impact` or `entity-state` item's `entity`; a `placement`
// item's `subject`. A decoder reads each member on its own, whatever fault
// decided the drop: the identity reads only when every member is present
// and valid, a valid ID of its prefix or a value of this rev's vocabulary.
// A member that reads unknown (an edge `rel`, a `deps` `dir`) leaves it
// unread.
type Identity []string

// Readable returns the identities of the dropped objects of the body's
// arrays whose identity read, each once, sorted by their members.
func (s Stats) Readable() []Identity {
	if len(s.readable) == 0 {
		return nil
	}
	out := slices.Clone(s.readable)
	slices.SortFunc(out, func(a, b Identity) int { return slices.Compare(a, b) })
	return slices.CompactFunc(out, func(a, b Identity) bool { return slices.Equal(a, b) })
}

// report records the identity of one dropped object of a body's arrays:
// nil when it did not read.
func (s *Stats) report(id Identity) {
	if id == nil {
		s.Unread++
		return
	}
	s.readable = append(s.readable, id)
}

// dropReport is what an object reader returns with a drop: no count made
// inside the object (the counting rule), only its identity report.
func dropReport(id Identity) Stats {
	var s Stats
	s.report(id)
	return s
}

// readID reads one identity member that is an ID of prefix pre: ok is
// false when it is absent or not a valid ID.
func readID(v value, pre Prefix) (string, bool) {
	if v.k != vString {
		return "", false
	}
	if _, err := ParseID(v.s, pre); err != nil {
		return "", false
	}
	return v.s, true
}

// identOf reads a one-member identity: nil when it did not read.
func identOf(v value, pre Prefix) Identity {
	if s, ok := readID(v, pre); ok {
		return Identity{s}
	}
	return nil
}

// effective returns a status as every use reads it: a stale object's
// status is at least unknown (stale ok and info read unknown; stale warn and
// fail stay), so the comparison form and the deps order see it
// (contract.md "Counts").
func effective(s Status, stale bool) Status {
	if stale {
		return s.StaleAtLeast()
	}
	return s
}

// Elements counts the elements of a page's own view arrays as read, before any
// drop: null elements and every element a reader dropped included, as the
// summed caps count them (contract.md "The walk" and "Counts"). Each
// decoder of a view document (DecodeGraphPage and DecodeGraph: entities and
// edges; DecodeEvents: events; DecodeDeps, DecodeImpact, DecodeEntityState
// and DecodePlacement: items) returns them in Stats.Elements, and PageOf
// hands them to Walk (A1K-CON-4).
type Elements struct {
	Entities, Edges, Items, Events int
}

func (s *Stats) drop(d Drop) {
	if s.Dropped == nil {
		s.Dropped = make(map[Drop]int)
	}
	s.Dropped[d]++
}

func (s *Stats) merge(o Stats) {
	for d, n := range o.Dropped {
		if s.Dropped == nil {
			s.Dropped = make(map[Drop]int)
		}
		s.Dropped[d] += n
	}
	s.AttrsDropped += o.AttrsDropped
	s.Unknown += o.Unknown
	s.Unread += o.Unread
	s.quiet += o.quiet
	if len(o.readable) > 0 {
		s.readable = append(s.readable, o.readable...)
	}
	s.Elements.Entities += o.Elements.Entities
	s.Elements.Edges += o.Elements.Edges
	s.Elements.Items += o.Elements.Items
	s.Elements.Events += o.Elements.Events
}

// unknownUnless counts one unknown value when known is false.
func (s *Stats) unknownUnless(known bool) {
	if !known {
		s.Unknown++
	}
}

// Drops returns the number of dropped objects.
func (s Stats) Drops() int {
	n := 0
	for _, c := range s.Dropped {
		n += c
	}
	return n
}

// Mismatch reports whether the document shows a contract mismatch: any
// dropped object or dropped attribute. Unknown values never do.
func (s Stats) Mismatch() bool { return s.Drops() > 0 || s.AttrsDropped > 0 }

// Map returns the counts in the vectors' flat form: drop codes, plus
// "attr-dropped" and "unknown", only those above zero.
func (s Stats) Map() map[string]int {
	m := make(map[string]int)
	for d, n := range s.Dropped {
		if n > 0 {
			m[string(d)] = n
		}
	}
	if s.AttrsDropped > 0 {
		m["attr-dropped"] = s.AttrsDropped
	}
	if s.Unknown > 0 {
		m["unknown"] = s.Unknown
	}
	return m
}

// rawHeader holds the header members as read, checked after the whole
// document has been read (members may come in any order).
type rawHeader struct {
	contract, rev, typ, view, viewV, tool, generated, snapshot, complete, next value
}

// member reads name into h when it is a header member.
func (h *rawHeader) member(p *parser, name string) (bool, error) {
	var dst *value
	switch name {
	case "contract":
		dst = &h.contract
	case "rev":
		dst = &h.rev
	case "type":
		dst = &h.typ
	case "view":
		dst = &h.view
	case "view_v":
		dst = &h.viewV
	case "tool":
		dst = &h.tool
	case "generated":
		dst = &h.generated
	case "snapshot":
		dst = &h.snapshot
	case "complete":
		dst = &h.complete
	case "next":
		dst = &h.next
	default:
		return false, nil
	}
	v, err := p.scalar()
	*dst = v
	return true, err
}

// majorGrammar reports whether s is a contract major: [1-9][0-9]*.
func majorGrammar(s string) bool {
	return s != "" && s[0] != '0' && allBytes(s, func(c byte) bool { return c >= '0' && c <= '9' })
}

// check validates the header of a view document, in the fixed order
// contract, type, view, view_v, then the rest. `contract` follows the
// grammar homelab/[1-9][0-9]*: outside it is bad-header, a major other than
// Major is contract-major.
func (h *rawHeader) check(view string, viewV int64) (Header, error) {
	var out Header
	if h.contract.k != vString || !strings.HasPrefix(h.contract.s, "homelab/") ||
		!majorGrammar(strings.TrimPrefix(h.contract.s, "homelab/")) {
		return out, refuse(RefuseBadHeader)
	}
	if h.contract.s != Name {
		return out, refuse(RefuseContractMajor)
	}
	out.Contract = h.contract.s
	if h.typ.k != vString || h.typ.s != "view" {
		return out, refuse(RefuseBadHeader)
	}
	out.Type = h.typ.s
	if h.view.k != vString || h.view.s != view {
		return out, refuse(RefuseBadHeader)
	}
	out.View = h.view.s
	if h.viewV.k != vNumber || h.viewV.n < 1 {
		return out, refuse(RefuseBadHeader)
	}
	if viewV <= 0 {
		viewV = 1
	}
	if h.viewV.n < viewV {
		return out, refuse(RefuseViewVersion)
	}
	out.ViewV = h.viewV.n
	if h.rev.k != vNumber || h.rev.n < 1 {
		return out, refuse(RefuseBadHeader)
	}
	out.Rev = h.rev.n
	if h.tool.k != vString || !ValidName(h.tool.s) {
		return out, refuse(RefuseBadHeader)
	}
	out.Tool = h.tool.s
	if h.generated.k != vString {
		return out, refuse(RefuseBadHeader)
	}
	t, err := ParseTime(h.generated.s)
	if err != nil {
		return out, refuse(RefuseBadHeader)
	}
	out.Generated = t
	if h.snapshot.k != vString || !ValidToken(h.snapshot.s) {
		return out, refuse(RefuseBadHeader)
	}
	out.Snapshot = h.snapshot.s
	if h.complete.k != vBool {
		return out, refuse(RefuseBadHeader)
	}
	out.Complete = h.complete.b
	// An invalid cursor refuses rather than being dropped alone: dropped,
	// it would end the walk early and make a partial answer look complete.
	switch h.next.k {
	case vAbsent, vNull:
	case vString:
		if !ValidToken(h.next.s) {
			return out, refuse(RefuseBadHeader)
		}
		out.Next = h.next.s
	default:
		return out, refuse(RefuseBadHeader)
	}
	return out, nil
}

// bodyFunc reads a body member; it reports false for a name it does not
// know, which the caller then counts as unknown and skips.
type bodyFunc func(p *parser, name string) (bool, error)

// readDoc runs the document-level checks and the top-level member loop.
// Refusal precedence: too-large, not-utf8, then the first syntax-level fault
// in document order, then the header (contract-major before bad-header,
// view-version after type and view), then the caller's body checks.
func readDoc(b []byte, view string, o Options, lim Limits, body bodyFunc) (Header, Stats, error) {
	var st Stats
	if len(b) > lim.pageCap() {
		return Header{}, st, refuse(RefuseTooLarge)
	}
	if !utf8.Valid(b) {
		return Header{}, st, refuse(RefuseNotUTF8)
	}
	// One top-level object: any first token but '{' is not-json before any
	// per-token rule runs, so `-1`, `1.5` and `"\ud800"` alone are not-json
	// like `[...]` (A1C-7).
	if i := skipJSONSpace(b); i == len(b) || b[i] != '{' {
		return Header{}, st, refuse(RefuseNotJSON)
	}
	p := newParser(b, MaxDepth)
	top, err := p.open()
	if err != nil {
		return Header{}, st, err
	}
	if top.k != vObject {
		return Header{}, st, refuse(RefuseNotJSON)
	}
	var h rawHeader
	err = p.members(func(name string) error {
		if ok, err := h.member(p, name); ok || err != nil {
			return err
		}
		if ok, err := body(p, name); ok || err != nil {
			return err
		}
		n, err := p.skipUnknown()
		st.Unknown += n
		return err
	})
	if err != nil {
		return Header{}, Stats{}, err
	}
	if err := p.end(); err != nil {
		return Header{}, Stats{}, err
	}
	hdr, err := h.check(view, o.ViewV)
	if err != nil {
		return Header{}, Stats{}, err
	}
	return hdr, st, nil
}

// arrayMember reads a top-level body array: absent or null is empty, any
// other non-array marks the body bad (bad-header). each is called per
// element while fewer than limit have been seen; later elements are only
// counted and skipped (the caller refuses too-many after the header check).
func arrayMember(p *parser, bad *bool, count *int, limit int, each func() error) error {
	v, err := p.open()
	if err != nil {
		return err
	}
	switch v.k {
	case vArray:
		return p.elements(func() error {
			*count++
			if *count > limit {
				return p.skipValue()
			}
			return each()
		})
	case vNull:
		return nil
	}
	*bad = true
	return p.skipRest(v)
}

// Member checks shared by the object readers. Each returns the drop code
// ("" when fine).

// fault is the code for a required member that is not of the wanted JSON
// type: missing-field when absent or null, bad-type otherwise.
func fault(v value) Drop {
	if !v.present() {
		return DropMissingField
	}
	return DropBadType
}

// objectElement opens the next array element, which must be an object. On
// another type it skips the element and returns its drop code: null is
// missing-field, anything else bad-type.
func objectElement(p *parser) (Drop, error) {
	v, err := p.open()
	if err != nil {
		return "", err
	}
	if v.k == vObject {
		return "", nil
	}
	if err := p.skipRest(v); err != nil {
		return "", err
	}
	return fault(v), nil
}

func reqID(v value, pre Prefix) (ID, Drop) {
	if v.k != vString {
		return "", fault(v)
	}
	id, err := ParseID(v.s, pre)
	if err != nil {
		return "", DropBadID
	}
	return id, ""
}

// optID reads an optional ID member of an object: absent or null is none.
// A present one must be valid (bad-type, bad-id): dropping it alone would
// change what the object is about (an entity event would read as
// tool-wide).
func optID(v value, pre Prefix) (ID, Drop) {
	if !v.present() {
		return "", ""
	}
	return reqID(v, pre)
}

func reqTime(v value) (Time, Drop) {
	if v.k != vString {
		return Time{}, fault(v)
	}
	t, err := ParseTime(v.s)
	if err != nil {
		return Time{}, DropBadTime
	}
	return t, ""
}

// optTime reads an optional time; an invalid or wrong-typed one is dropped
// alone, uncounted (only a writer's self-test sees it, through st).
func optTime(v value, st *Stats) Time {
	if !v.present() {
		return Time{}
	}
	if v.k != vString {
		st.quiet++
		return Time{}
	}
	t, err := ParseTime(v.s)
	if err != nil {
		st.quiet++
	}
	return t
}

// staleSince reads an optional `stale_since` (contract.md "Counts",
// Effective status): present and not null, it marks its object stale
// whatever its value, so a malformed one fails closed. A value that is not
// a valid time is dropped alone, uncounted, and reads as the object's own
// `seen`.
func staleSince(v value, seen Time, st *Stats) Time {
	t := optTime(v, st)
	if t.IsZero() && v.present() {
		return seen
	}
	return t
}

// skipOptional skips an optional member of the wrong type, dropped alone and
// uncounted; a null one is absent.
func skipOptional(p *parser, v value, st *Stats) error {
	if v.k != vNull {
		st.quiet++
	}
	return p.skipRest(v)
}

// reqString reads a required string; a value outside its grammar is
// missing-field.
func reqString(v value, ok func(string) bool) (string, Drop) {
	if v.k != vString {
		return "", fault(v)
	}
	if !ok(v.s) {
		return "", DropMissingField
	}
	return v.s, ""
}

func anyString(string) bool { return true }

// reqBool reads a required boolean: only the JSON literals true and false.
func reqBool(v value) (bool, Drop) {
	if v.k != vBool {
		return false, fault(v)
	}
	return v.b, ""
}

// reqPositive reads a required integer of at least 1; 0 is outside the
// grammar (missing-field).
func reqPositive(v value) (int64, Drop) {
	if v.k != vNumber {
		return 0, fault(v)
	}
	if v.n < 1 {
		return 0, DropMissingField
	}
	return v.n, ""
}

// reqKind reads a required kind: denied kinds drop the object.
func reqKind(v value) (Kind, Drop) {
	if v.k != vString {
		return "", fault(v)
	}
	if DeniedKind(v.s) {
		return "", DropDeniedKind
	}
	return ParseKind(v.s), ""
}

// optStatus reads an optional status: absent or wrong-typed is unknown; an
// unrecognised string reads as unknown and is counted in st.
func optStatus(v value, st *Stats) Status {
	if v.k != vString {
		if v.present() {
			st.quiet++
		}
		return StatusUnknown
	}
	st.unknownUnless(knownStatus(v.s))
	return ParseStatus(v.s)
}

// optRun reads an optional running state the same way.
func optRun(v value, st *Stats) Run {
	if v.k != vString {
		if v.present() {
			st.quiet++
		}
		return RunUnknown
	}
	st.unknownUnless(knownRun(v.s))
	return ParseRun(v.s)
}

// first returns the first non-empty drop code.
func first(ds ...Drop) Drop {
	for _, d := range ds {
		if d != "" {
			return d
		}
	}
	return ""
}

// ---- graph ----

// readEntity reads one element of `entities`, with the counts made inside
// it (merged by the caller only when the entity is kept). Checks run in the
// member table order (id, kind, seen, claims cap, attrs cap); the first
// fault decides the code.
func readEntity(p *parser) (Entity, Stats, Drop, error) {
	var e Entity
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return e, dropReport(nil), d, err
	}
	var id, kind, status, since, seen, stale value
	var claims []Claim
	nClaims, nAttrs := 0, 0
	type rawAttr struct {
		k string
		v value
	}
	var attrs []rawAttr
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "id":
			id, err = p.scalar()
		case "kind":
			kind, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "since":
			since, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "stale_since":
			stale, err = p.scalar()
		case "claims":
			var v value
			if v, err = p.open(); err != nil {
				return err
			}
			if v.k != vArray { // an optional member of the wrong type is dropped alone
				return skipOptional(p, v, &in)
			}
			return p.elements(func() error {
				nClaims++
				if nClaims > MaxClaims {
					return p.skipValue()
				}
				c, res, unknown, err := readClaim(p)
				if err != nil {
					return err
				}
				switch res {
				case claimKept:
					in.Unknown += unknown
					claims = append(claims, c)
				case claimUnknown:
					in.Unknown++
				default:
					in.drop(DropBadKey)
				}
				return nil
			})
		case "attrs":
			var v value
			if v, err = p.open(); err != nil {
				return err
			}
			if v.k != vObject { // an optional member of the wrong type is dropped alone
				return skipOptional(p, v, &in)
			}
			return p.members(func(key string) error {
				av, err := p.scalar()
				if err != nil || av.k == vNull {
					return err // a null member is absent: never counted toward the cap (A1C-6)
				}
				if nAttrs++; nAttrs > MaxAttrs {
					return nil
				}
				attrs = append(attrs, rawAttr{k: key, v: av})
				return nil
			})
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return e, in, "", err
	}
	var dID, dKind, dSeen, dCap Drop
	e.ID, dID = reqID(id, PrefixEntity)
	e.Kind, dKind = reqKind(kind)
	e.Seen, dSeen = reqTime(seen)
	if nClaims > MaxClaims || nAttrs > MaxAttrs {
		dCap = DropOverCap
	}
	if d := first(dID, dKind, dSeen, dCap); d != "" {
		return Entity{}, dropReport(identOf(id, PrefixEntity)), d, nil
	}
	in.unknownUnless(knownKind(kind.s))
	e.Since = optTime(since, &in)
	e.StaleSince = staleSince(stale, e.Seen, &in)
	e.Status = effective(optStatus(status, &in), !e.StaleSince.IsZero())
	e.Claims = dedupClaims(claims)
	for _, a := range attrs {
		if a.v.k != vString {
			// The key is checked before the value (A1C-5): a well-formed
			// key outside the kind's list is a newer writer's attribute,
			// whatever its value; a non-string under a known key or a
			// malformed key is malformed.
			if _, res := readAttrRule(e.Kind, a.k, "x"); res == AttrUnknownKey {
				in.Unknown++
			} else {
				in.AttrsDropped++
			}
			continue
		}
		v, res := readAttrRule(e.Kind, a.k, a.v.s)
		switch res {
		case AttrKept, AttrUnknownValue:
			if e.Attrs == nil {
				e.Attrs = make(map[string]string)
			}
			e.Attrs[a.k] = v
			in.unknownUnless(res == AttrKept)
		case AttrUnknownKey:
			in.Unknown++
		default:
			in.AttrsDropped++
		}
	}
	return e, in, "", nil
}

// The graph-reader rules the entity reader applies: the attribute reading
// and claim normalisation. They are variables only so the vector harness can
// prove that no reader-core case depends on them (A1C-1).
var (
	readAttrRule  = ReadAttrResult
	normClaimRule = NormClaim
)

// claimResult says what a reader made of one claim.
type claimResult uint8

const (
	claimKept    claimResult = iota // valid and kept
	claimUnknown                    // a well-formed claim type outside the rev-1 list: ignored, counted unknown
	claimBad                        // malformed: dropped as bad-key
)

// readClaim reads one identity claim. unknown counts unknown members inside
// a kept claim. Every fault inside a claim, wrong JSON types included, is
// bad-key. A `net` on a claim type other than `ip` is ignored.
func readClaim(p *parser) (Claim, claimResult, int, error) {
	if d, err := objectElement(p); err != nil || d != "" {
		return Claim{}, claimBad, 0, err
	}
	var t, v, net value
	unknown := 0
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "t":
			t, err = p.scalar()
		case "v":
			v, err = p.scalar()
		case "net":
			net, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			unknown += n
		}
		return err
	})
	if err != nil {
		return Claim{}, claimBad, 0, err
	}
	if t.k != vString || !ValidName(t.s) {
		return Claim{}, claimBad, 0, nil
	}
	ct, ok := ParseClaimType(t.s)
	if !ok {
		return Claim{}, claimUnknown, 0, nil
	}
	if v.k != vString {
		return Claim{}, claimBad, 0, nil
	}
	canon, err := normClaimRule(ct, v.s)
	if err != nil {
		return Claim{}, claimBad, 0, nil
	}
	c := Claim{T: ct, V: canon}
	if ct == ClaimIP && net.present() {
		if net.k != vString {
			return Claim{}, claimBad, 0, nil
		}
		id, err := ParseID(net.s, PrefixEntity)
		if err != nil {
			return Claim{}, claimBad, 0, nil
		}
		c.Net = id
	}
	return c, claimKept, unknown, nil
}

func dedupClaims(claims []Claim) []Claim {
	if len(claims) == 0 {
		return nil
	}
	slices.SortFunc(claims, compareClaims)
	return slices.Compact(claims)
}

func compareClaims(a, b Claim) int {
	return cmp.Or(cmp.Compare(a.T, b.T), cmp.Compare(a.V, b.V), cmp.Compare(a.Net, b.Net))
}

// readEdge reads one element of `edges`.
func readEdge(p *parser) (Edge, Stats, Drop, error) {
	var e Edge
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return e, dropReport(nil), d, err
	}
	var from, to, rel value
	var ev []Evidence
	nEv := 0
	evKind := vAbsent
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "from":
			from, err = p.scalar()
		case "to":
			to, err = p.scalar()
		case "rel":
			rel, err = p.scalar()
		case "evidence":
			var v value
			if v, err = p.open(); err != nil {
				return err
			}
			evKind = v.k
			if v.k != vArray {
				return p.skipRest(v)
			}
			return p.elements(func() error {
				nEv++
				if nEv > MaxEvidence {
					return p.skipValue()
				}
				x, xin, d, err := readEvidence(p)
				if err != nil {
					return err
				}
				if d != "" {
					in.drop(d)
					return nil
				}
				in.merge(xin)
				ev = append(ev, x)
				return nil
			})
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return e, in, "", err
	}
	var dFrom, dTo, dRel, dEv Drop
	var rs string
	e.From, dFrom = reqID(from, PrefixEntity)
	e.To, dTo = reqID(to, PrefixEntity)
	rs, dRel = reqString(rel, anyString)
	switch {
	case evKind != vArray:
		dEv = fault(value{k: evKind})
	case nEv == 0:
		dEv = DropMissingField
	case nEv > MaxEvidence:
		dEv = DropOverCap
	case len(ev) == 0:
		dEv = DropMissingField
	}
	if d := first(dFrom, dTo, dRel, dEv); d != "" {
		return Edge{}, dropReport(edgeIdent(from, rel, to)), d, nil
	}
	e.Rel = ParseRel(rs)
	in.unknownUnless(knownRel(rs))
	e.Evidence = dedupEvidence(ev)
	return e, in, "", nil
}

// edgeIdent reads an edge's identity (from, rel, to): nil when an end is
// not a valid entity ID or `rel` is not a relation of this rev.
func edgeIdent(from, rel, to value) Identity {
	f, okF := readID(from, PrefixEntity)
	t, okT := readID(to, PrefixEntity)
	if !okF || !okT || rel.k != vString || !knownRel(rel.s) {
		return nil
	}
	return Identity{f, rel.s, t}
}

// edgeIdentity is a kept edge's identity, nil when its relation reads
// unknown.
func edgeIdentity(e Edge) Identity {
	if e.Rel == RelUnknown {
		return nil
	}
	return Identity{string(e.From), string(e.Rel), string(e.To)}
}

// readEvidence reads one evidence item.
func readEvidence(p *parser) (Evidence, Stats, Drop, error) {
	var e Evidence
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return e, in, d, err
	}
	var scope, conf, reason, need, seen, stale value
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "scope":
			scope, err = p.scalar()
		case "confidence":
			conf, err = p.scalar()
		case "reason":
			reason, err = p.scalar()
		case "need":
			need, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "stale_since":
			stale, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return e, in, "", err
	}
	var dScope, dConf, dReason, dSeen Drop
	var c string
	e.Scope, dScope = reqString(scope, ValidScope)
	c, dConf = reqString(conf, anyString)
	e.Reason, dReason = reqString(reason, ValidCode)
	e.Seen, dSeen = reqTime(seen)
	if d := first(dScope, dConf, dReason, dSeen); d != "" {
		return Evidence{}, Stats{}, d, nil
	}
	e.Confidence = ParseConfidence(c)
	in.unknownUnless(knownConfidence(c))
	if need.k == vString {
		e.Need = ParseNeed(need.s)
		in.unknownUnless(knownNeed(need.s))
	} else if need.present() {
		in.quiet++
	}
	e.StaleSince = staleSince(stale, e.Seen, &in)
	return e, in, "", nil
}

func dedupEvidence(ev []Evidence) []Evidence {
	slices.SortFunc(ev, compareEvidence)
	return slices.Compact(ev)
}

func compareEvidence(a, b Evidence) int {
	return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Reason, b.Reason),
		cmp.Compare(a.Confidence.String(), b.Confidence.String()), cmp.Compare(a.Need, b.Need),
		cmp.Compare(a.Seen.String(), b.Seen.String()), cmp.Compare(a.StaleSince.String(), b.StaleSince.String()))
}

// DecodeGraphPage decodes one page of a `graph` response: every check that
// stays inside one object. ResolveGraph then applies the checks that span
// objects (and pages). Use DecodeGraph for a single-page response.
func DecodeGraphPage(b []byte, o Options) (*GraphView, Stats, error) {
	lim := o.Limits.withDefaults(ViewGraph)
	var ents []Entity
	var edges []Edge
	var st Stats
	nEnt, nEdge := 0, 0
	bad := false
	body := func(p *parser, name string) (bool, error) {
		switch name {
		case "entities":
			return true, arrayMember(p, &bad, &nEnt, lim.MaxEntities, func() error {
				e, in, d, err := readEntity(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				ents = append(ents, e)
				return nil
			})
		case "edges":
			return true, arrayMember(p, &bad, &nEdge, lim.MaxEdges, func() error {
				e, in, d, err := readEdge(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				edges = append(edges, e)
				return nil
			})
		}
		return false, nil
	}
	h, top, err := readDoc(b, ViewGraph, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	if bad {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if nEnt > lim.MaxEntities || nEdge > lim.MaxEdges {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	st.merge(top)
	st.Elements = Elements{Entities: nEnt, Edges: nEdge}
	return &GraphView{Header: h, Entities: ents, Edges: edges}, st, nil
}

// ResolveGraph joins the delivered pages of one `graph` walk (from
// DecodeGraphPage), in page order, and applies the checks that span
// objects once over their arrays. It stops at the first page whose
// snapshot differs from the first page's: that page and every later one
// are never used, as the walk ends incomplete before it (snapshot-changed).
// The checks:
//   - entities sharing an ID are all dropped (duplicate-id);
//   - an `ip` claim whose `net` names no kept `network` entity is dropped
//     (dangling), the entity kept;
//   - an edge whose end names no kept entity, or a self-loop, is dropped
//     (dangling);
//   - edges sharing a (from, rel, to) triple of a rev-1 relation are all
//     dropped (duplicate-id); edges whose relation reads unknown and that
//     share (from, to) are joined into one edge, their evidence joined and
//     de-duplicated, since a reader cannot tell two newer relations apart
//     and an unknown value is never a mismatch (A1C-2). A joined edge over
//     the evidence cap is ignored and counted unknown.
//
// The result's header is the first page's, with Next cleared and Complete
// true only when every page was complete and carried the first page's
// snapshot. An edge whose end lies past the cut of an incomplete walk is
// dropped dangling like any other. Callers also enforce Limits over the sum
// (see Walk).
func ResolveGraph(pages ...*GraphView) (*GraphView, Stats) {
	var st Stats
	out := &GraphView{}
	if len(pages) == 0 {
		return out, st
	}
	for _, pg := range pages {
		if pg.isNil() {
			return out, st
		}
	}
	out.Header = pages[0].Header
	out.Next = ""
	var ents []Entity
	var edges []Edge
	lastNext := ""
	for _, pg := range pages {
		if pg.Snapshot != out.Snapshot {
			out.Complete = false
			break
		}
		if !pg.Complete {
			out.Complete = false
		}
		ents = append(ents, pg.Entities...)
		edges = append(edges, pg.Edges...)
		lastNext = pg.Next
	}
	if lastNext != "" {
		out.Complete = false
	}
	count := make(map[ID]int, len(ents))
	for _, e := range ents {
		count[e.ID]++
	}
	kinds := make(map[ID]Kind, len(ents))
	for _, e := range ents {
		if count[e.ID] > 1 {
			st.drop(DropDuplicateID)
			st.report(Identity{string(e.ID)})
			continue
		}
		kinds[e.ID] = e.Kind
	}
	for _, e := range ents {
		if count[e.ID] > 1 {
			continue
		}
		claims := e.Claims[:0:0]
		for _, c := range e.Claims {
			if !c.Net.IsZero() && kinds[c.Net] != KindNetwork {
				st.drop(DropDangling)
				continue
			}
			claims = append(claims, c)
		}
		if len(claims) == 0 {
			claims = nil
		}
		e.Claims = claims
		out.Entities = append(out.Entities, e)
	}
	slices.SortFunc(out.Entities, func(a, b Entity) int { return cmp.Compare(a.ID, b.ID) })
	triples := make(map[[3]string]int, len(edges))
	var live []Edge
	for _, e := range edges {
		_, okF := kinds[e.From]
		_, okT := kinds[e.To]
		if !okF || !okT || e.From == e.To {
			st.drop(DropDangling)
			st.report(edgeIdentity(e))
			continue
		}
		triples[[3]string{string(e.From), string(e.Rel), string(e.To)}]++
		live = append(live, e)
	}
	joined := map[[3]string]int{} // an unknown relation's (from, to) -> its edge in out
	for _, e := range live {
		k := [3]string{string(e.From), string(e.Rel), string(e.To)}
		if triples[k] > 1 {
			if e.Rel != RelUnknown {
				st.drop(DropDuplicateID)
				st.report(edgeIdentity(e))
				continue
			}
			if i, ok := joined[k]; ok {
				out.Edges[i].Evidence = append(out.Edges[i].Evidence, e.Evidence...)
				continue
			}
			joined[k] = len(out.Edges)
			e.Evidence = slices.Clone(e.Evidence)
		}
		out.Edges = append(out.Edges, e)
	}
	kept := out.Edges[:0]
	for _, e := range out.Edges {
		if triples[[3]string{string(e.From), string(e.Rel), string(e.To)}] > 1 {
			if e.Evidence = dedupEvidence(e.Evidence); len(e.Evidence) > MaxEvidence {
				st.Unknown++
				continue
			}
		}
		kept = append(kept, e)
	}
	out.Edges = kept
	slices.SortFunc(out.Edges, compareEdges)
	return out, st
}

func compareEdges(a, b Edge) int {
	return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.Rel, b.Rel), cmp.Compare(a.To, b.To))
}

// DecodeGraph decodes a single-page `graph` view: DecodeGraphPage, then
// ResolveGraph on that page.
func DecodeGraph(b []byte, o Options) (*GraphView, Stats, error) {
	pg, st, err := DecodeGraphPage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v, rst := ResolveGraph(pg)
	v.Next = pg.Next
	v.Complete = pg.Complete
	st.merge(rst)
	return v, st, nil
}

// DecodePage decodes one page of a walk of view: every check that stays
// inside one object. The checks across objects (duplicate-id, dangling,
// claim `net`, the unknown-relation and unknown-dir joins, event IDs) run
// once over the delivered pages of the walk, in ResolvePages. A view this
// package does not decode is refused (bad-header).
func DecodePage(view string, b []byte, o Options) (Document, Stats, error) {
	var d Document
	var st Stats
	var err error
	switch view {
	case ViewGraph:
		var v *GraphView
		v, st, err = DecodeGraphPage(b, o)
		d = v
	case ViewEvents:
		var v *EventsView
		v, st, err = decodeEventsPage(b, o)
		d = v
	case ViewDeps:
		var v *DepsView
		v, st, err = decodeDepsPage(b, o)
		d = v
	case ViewImpact:
		var v *ImpactView
		v, st, err = decodeImpactPage(b, o)
		d = v
	case ViewEntityState:
		var v *EntityStateView
		v, st, err = decodeEntityStatePage(b, o)
		d = v
	case ViewPlacement:
		var v *PlacementView
		v, st, err = decodePlacementPage(b, o)
		d = v
	default:
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if err != nil {
		return nil, Stats{}, err
	}
	return d, st, nil
}

// ResolvePages joins the pages of one ended walk, in page order: the
// delivered pages, or every page of its last attempt (it stops at the first
// page whose snapshot differs). It returns nil unless end is the final
// step with outcome complete or incomplete. Complete is true only when
// the walk ended complete, every used page was complete on one snapshot,
// and the last used page carries no next. Cross-object Stats exclude each
// page's own Stats, which the caller adds for the delivered pages only.
func ResolvePages(end Step, pages ...Document) (Document, Stats) {
	var st Stats
	if !end.Done || (end.Outcome != WalkComplete && end.Outcome != WalkIncomplete) ||
		len(pages) == 0 || pages[0] == nil || pages[0].isNil() {
		return nil, st
	}
	view := pages[0].viewName()
	for _, pg := range pages {
		if pg == nil || pg.isNil() || pg.viewName() != view {
			return nil, st
		}
	}
	h := *pages[0].header()
	h.Complete = h.Complete && end.Outcome == WalkComplete
	h.Next = ""
	used := 0
	for _, pg := range pages {
		ph := pg.header()
		if ph.Snapshot != h.Snapshot {
			h.Complete = false
			break
		}
		if !ph.Complete {
			h.Complete = false
		}
		used++
	}
	pages = pages[:used]
	if pages[len(pages)-1].header().Next != "" {
		h.Complete = false
	}
	switch first := pages[0].(type) {
	case *GraphView:
		gs := make([]*GraphView, len(pages))
		for i, pg := range pages {
			gs[i] = pg.(*GraphView)
		}
		v, rst := ResolveGraph(gs...)
		v.Header = h
		return v, rst
	case *EventsView:
		v := *first
		v.Header, v.Events = h, nil
		for _, pg := range pages {
			v.Events = append(v.Events, pg.(*EventsView).Events...)
		}
		v.resolve(&st)
		return &v, st
	case *DepsView:
		v := *first
		v.Header, v.Items = h, nil
		for _, pg := range pages {
			v.Items = append(v.Items, pg.(*DepsView).Items...)
		}
		v.resolve(&st)
		return &v, st
	case *ImpactView:
		v := *first
		v.Header, v.Items = h, nil
		for _, pg := range pages {
			v.Items = append(v.Items, pg.(*ImpactView).Items...)
		}
		v.resolve(&st)
		return &v, st
	case *EntityStateView:
		v := *first
		v.Header, v.Items = h, nil
		for _, pg := range pages {
			v.Items = append(v.Items, pg.(*EntityStateView).Items...)
		}
		v.resolve(&st)
		return &v, st
	case *PlacementView:
		v := *first
		v.Header, v.Items = h, nil
		for _, pg := range pages {
			v.Items = append(v.Items, pg.(*PlacementView).Items...)
		}
		v.resolve(&st)
		return &v, st
	}
	return nil, st
}

// ---- events ----

// readEvent reads one element of `events`.
func readEvent(p *parser) (Event, Stats, Drop, error) {
	var e Event
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return e, dropReport(nil), d, err
	}
	var id, tool, typ, state, sev, code, entity, app, tm value
	nCounts := 0
	var counts map[string]int64
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "id":
			id, err = p.scalar()
		case "tool":
			tool, err = p.scalar()
		case "type":
			typ, err = p.scalar()
		case "state":
			state, err = p.scalar()
		case "severity":
			sev, err = p.scalar()
		case "code":
			code, err = p.scalar()
		case "entity":
			entity, err = p.scalar()
		case "app":
			app, err = p.scalar()
		case "time":
			tm, err = p.scalar()
		case "counts":
			var v value
			if v, err = p.open(); err != nil {
				return err
			}
			if v.k != vObject { // an optional member of the wrong type is dropped alone
				return skipOptional(p, v, &in)
			}
			return p.members(func(key string) error {
				cv, err := p.scalar()
				if err != nil || cv.k == vNull {
					return err // a null member is absent: never counted toward the cap (A1C-6)
				}
				if nCounts++; nCounts > MaxCounts {
					return nil
				}
				if cv.k != vNumber || !ValidCountKey(key) {
					in.AttrsDropped++
					return nil
				}
				if counts == nil {
					counts = make(map[string]int64)
				}
				counts[key] = cv.n
				return nil
			})
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return e, in, "", err
	}
	var dID, dTool, dType, dState, dSev, dCode, dEnt, dCap, dTime Drop
	var ts, ss, sv string
	e.ID, dID = reqID(id, PrefixEvent)
	e.Tool, dTool = reqString(tool, ValidName)
	ts, dType = reqString(typ, anyString)
	ss, dState = reqString(state, anyString)
	sv, dSev = reqString(sev, anyString)
	e.Code, dCode = reqString(code, ValidCode)
	e.Entity, dEnt = optID(entity, PrefixEntity)
	if nCounts > MaxCounts {
		dCap = DropOverCap
	}
	e.Time, dTime = reqTime(tm)
	if d := first(dID, dTool, dType, dState, dSev, dCode, dEnt, dCap, dTime); d != "" {
		return Event{}, dropReport(identOf(id, PrefixEvent)), d, nil
	}
	e.Type = ParseEventType(ts)
	e.State = ParseEventState(ss)
	e.Severity = ParseStatus(sv)
	in.unknownUnless(knownEventType(ts))
	in.unknownUnless(knownEventState(ss))
	in.unknownUnless(knownStatus(sv))
	e.App = readEventApp(app, &in)
	e.Counts = counts
	return e, in, "", nil
}

// readEventApp reads an event's optional `app` (provisional): absent or
// null names no app. A non-string, or a string outside [a-z0-9-]{1,32}
// (empty, address-like, upper case), is dropped alone and counted
// attr-dropped, an exception to the uncounted drop of an invalid optional
// member: a writer's garbage shows as a mismatch. Any other value outside
// vocab/apps.json reads AppOther, counted unknown.
func readEventApp(v value, st *Stats) App {
	if !v.present() {
		return ""
	}
	if v.k != vString || !ValidName(v.s) {
		st.AttrsDropped++
		return ""
	}
	st.unknownUnless(knownApp(v.s))
	return ParseApp(v.s)
}

// DecodeEvents decodes a single-page `events` view. Events sharing an ID
// are all dropped (duplicate-id). The optional top-level `truncated`
// (provisional) counts the events the writer's window left out; any other
// type refuses the document (bad-header).
func DecodeEvents(b []byte, o Options) (*EventsView, Stats, error) {
	v, st, err := decodeEventsPage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v.resolve(&st)
	return v, st, nil
}

// resolve runs the checks across the events of the delivered pages: every
// copy of an ID that comes more than once is dropped (duplicate-id); the
// rest are sorted.
func (v *EventsView) resolve(st *Stats) {
	v.Events = dropDuplicates(v.Events, func(e Event) string { return string(e.ID) }, st, true)
	slices.SortFunc(v.Events, func(a, b Event) int {
		return cmp.Or(cmp.Compare(a.Time.Unix(), b.Time.Unix()), cmp.Compare(a.ID, b.ID))
	})
}

// decodeEventsPage decodes one page of an `events` walk: every check that
// stays inside one event. ResolvePages runs the checks across them.
func decodeEventsPage(b []byte, o Options) (*EventsView, Stats, error) {
	lim := o.Limits.withDefaults(ViewEvents)
	var evs []Event
	var st Stats
	var trunc value
	n := 0
	bad := false
	body := func(p *parser, name string) (bool, error) {
		switch name {
		case "events":
			return true, arrayMember(p, &bad, &n, lim.MaxEvents, func() error {
				e, in, d, err := readEvent(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				evs = append(evs, e)
				return nil
			})
		case "truncated":
			var err error
			trunc, err = p.scalar()
			return true, err
		}
		return false, nil
	}
	h, top, err := readDoc(b, ViewEvents, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	if bad || (trunc.present() && trunc.k != vNumber) {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if n > lim.MaxEvents {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	st.merge(top)
	st.Elements = Elements{Events: n}
	return &EventsView{Header: h, Events: evs, Truncated: trunc.n}, st, nil
}

// dropDuplicates drops every element whose identity is shared. With report,
// each dropped element's identity (its one-member key) goes into the drop
// report; a nested object's (a storage entry's) never does.
func dropDuplicates[T any](in []T, key func(T) string, st *Stats, report bool) []T {
	count := make(map[string]int, len(in))
	for _, x := range in {
		count[key(x)]++
	}
	var out []T
	for _, x := range in {
		if count[key(x)] > 1 {
			st.drop(DropDuplicateID)
			if report {
				st.report(Identity{key(x)})
			}
			continue
		}
		out = append(out, x)
	}
	return out
}
