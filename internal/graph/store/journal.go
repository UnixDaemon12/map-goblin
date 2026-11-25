package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// The journal (design 5.3, 5.4): segments of sealed lines, each segment a
// plaintext header line followed by lines {"seq":N,"n":..,"d":..}. A commit
// is a begin record, change and assign records and an end record. A record
// may span several lines (CONS-14): each line's plaintext is a marker byte
// ('+' more of this record follows, '.' the record ends here) and at most
// maxChunk bytes of the record's canonical JSON. Segments rotate before a
// commit would overflow one, and a commit larger than a segment continues
// in the next, so no segment ever passes SegmentMax and no line passes
// maxLine.

// Journal sizes (design 5.2, 5.4; documented defaults).
const (
	// SegmentMax is the largest segment; it is also the segment read cap.
	SegmentMax = 8 << 20
	// maxLine is the per-line read cap.
	maxLine = 1 << 20
	// maxChunk is the most record bytes one line holds, so a sealed line
	// stays well under maxLine.
	maxChunk = 512 << 10
	// maxRecord caps one record assembled from its lines (an assign record
	// at the graph caps fits).
	maxRecord = 64 << 20
	// JournalKeep is how long whole segments are kept (90 days).
	JournalKeep = 90 * 24 * 3600
	// JournalMax is the journal size beyond which the oldest segments go.
	JournalMax = 64 << 20
	// collapseOver is the number of display records with one code in one
	// commit beyond which they become one record with counts.items.
	collapseOver = 50
	// coalesceWindow is the least time between two inventory.changed
	// records of one entity and field.
	coalesceWindow = 3600
	recordDepth    = 8
)

// Line markers.
const (
	markMore = '+'
	markEnd  = '.'
)

// Record kinds and begin inputs.
const (
	recBegin  = "begin"
	recChange = "change"
	recAssign = "assign"
	recEnd    = "end"

	inputFetch    = "fetch"
	inputDecision = "decision"
	inputTick     = "tick"
	inputRecovery = "recovery"
)

// Store journal codes (design 5.3), beyond graph's.
const (
	CodeRecovered      = "store.recovered"
	CodeJournalDamaged = "store.journal-damaged"
	CodeIDsRebuilt     = "store.ids-rebuilt"
	// CodeJournalPruned journals the deletion of old segments (design 5.4:
	// "deletion is journaled"): counts.segments, and counts.first_seq, the
	// first seq the journal keeps (A1Q-1), so a journal that starts later
	// lost its head unjournaled.
	CodeJournalPruned = "store.journal-pruned"
	// CodeScopeReleased journals the release of removed or revoked scopes
	// whose items are all purged (A1Q-5); the begin record names them.
	CodeScopeReleased   = "store.scope-released"
	CodeDecisionAdded   = "decision.added"
	CodeDecisionRemoved = "decision.removed"
)

// isNeedCode reports whether a store record raises a needs-you code (Open
// raises it again while the record is in the journal, A1Q-12).
func isNeedCode(code string) bool {
	return code == CodeJournalDamaged || code == CodeIDsRebuilt || code == CodeRecovered
}

// countFirstSeq is the count a store.journal-pruned record carries for the
// first seq the journal keeps after the prune (A1Q-1); countHeadSeq is the
// count a store.journal-damaged record carries for a missing journal head:
// the first seq the journal should have started at.
const (
	countFirstSeq = "first_seq"
	countHeadSeq  = "head_seq"
)

// needsOf returns the needs-you codes a retained store record raises.
func needsOf(code string, counts map[string]int64) []string {
	switch code {
	case CodeJournalDamaged:
		return []string{NeedJournalDamaged}
	case CodeIDsRebuilt:
		return []string{NeedIDsRebuilt}
	case CodeRecovered:
		var out []string
		for k, need := range map[string]string{"lost": NeedSourceLost, "fallback": NeedSourceDamaged,
			"stray": NeedSourceDamaged, "rebuilt": NeedRecovered, "decisions": NeedDecisionsRebuilt} {
			if counts[k] > 0 {
				out = append(out, need)
			}
		}
		return out
	}
	return nil
}

// beginRec opens a commit.
type beginRec struct {
	Commit uint64
	// Time is the commit's T: the purge and expiry clock, never earlier
	// than the previous commit's.
	Time contract.Time
	// Input is fetch, decision, tick or recovery.
	Input   string
	Scope   string
	Outcome string
	Reason  string
	// Fetch is a fetch's start, the T Ingest used (per scope, CONS-4).
	Fetch contract.Time
	// Decisions is the commit of the decisions the commit was computed on
	// (0: the empty decisions of a fresh store). A rebuild of
	// decisions.json from an older copy replays from the first journaled
	// commit that names that copy, so it needs no commit retention pruned
	// (SECU-10, CONS-13).
	Decisions uint64
	// Files names the input files the commit writes, in write order: roles
	// such as source:<scope> and decisions.
	Files []string
	// Sources names, sorted by scope, the commit of every source file the
	// commit was computed on (A1Q-1). A source file older than a retained
	// begin record names for its scope is a rollback, even once retention
	// has removed the commit that wrote it: the active segment is never
	// pruned, so the last begin record always names every kept scope.
	Sources []srcCommit
	// Removed names, sorted, the scopes removed or revoked once the commit
	// is applied (A1S-2): a fallback of such a scope to an older copy
	// applies the removal again, whatever commit last wrote its file (a
	// tick included), and even once retention removed the removal's own
	// commit. The last begin record always names them all.
	Removed []string
}

// srcCommit is one scope's source file commit in a begin record.
type srcCommit struct {
	Scope  string
	Commit uint64
}

// changeDelta is a change record's private part: IDs, a relation and field
// names only (graph.Diff gives nothing else), or a whole decision.
type changeDelta struct {
	Other        contract.ID
	Rel          contract.Rel
	Fields       []string
	Conflict     contract.ID
	ConflictCode string
	// Decision is a one-decision decisions document (graph.MarshalDecisions)
	// on decision.added and decision.removed records, so decisions.json can
	// be rebuilt from the journal (design 5.6).
	Decision string
}

// changeRec is a change record: exactly an event (1.7) plus its cause and
// delta.
type changeRec struct {
	Commit uint64
	Event  contract.Event
	Cause  string
	Delta  changeDelta
}

// endRec closes a commit: the number of lines it took, begin and end
// included, and the graph hash.
type endRec struct {
	Commit  uint64
	Records int
	Graph   [32]byte
}

// record is one decoded record of any kind.
type record struct {
	kind   string
	begin  beginRec
	change changeRec
	assign graph.Delta
	// assignV1 says an assign record has no `ids` member: it was written
	// under `atlas entity-id v1`, before set 2 (graph.AssignmentIDs).
	assignV1 bool
	end      endRec
}

// ---- encoding ----

// cw writes canonical JSON (the form contract.Canonical gives: no white
// space, members sorted by name, null members omitted, minimal string
// escapes) directly, with no reflection and no re-parse. Callers write each
// object's members in sorted order; TestRecordsCanonical checks every
// record kind against contract.Canonical.
type cw struct {
	b []byte
	// more says, per open object or array, whether it holds a value yet.
	more []bool
	err  error
}

func (w *cw) sep() {
	if n := len(w.more); n > 0 {
		if w.more[n-1] {
			w.b = append(w.b, ',')
		}
		w.more[n-1] = true
	}
}

// str appends s as a JSON string with the canonical escapes: `\"`, `\\`
// and `\u00xx` (lower-case hex) for U+0000 to U+001F; everything else raw.
// A string that is not valid UTF-8 has no canonical form.
func (w *cw) str(s string) {
	if !utf8.ValidString(s) {
		w.err = ErrDamaged
	}
	const hexd = "0123456789abcdef"
	w.b = append(w.b, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			w.b = append(w.b, '\\', c)
		case c < 0x20:
			w.b = append(w.b, '\\', 'u', '0', '0', hexd[c>>4], hexd[c&0xf])
		default:
			w.b = append(w.b, c)
		}
	}
	w.b = append(w.b, '"')
}

func (w *cw) open(c byte)  { w.b = append(w.b, c); w.more = append(w.more, false) }
func (w *cw) close(c byte) { w.b = append(w.b, c); w.more = w.more[:len(w.more)-1] }

// key starts a member.
func (w *cw) key(k string) {
	w.sep()
	w.str(k)
	w.b = append(w.b, ':')
}

// elem starts an array element.
func (w *cw) elem() { w.sep() }

func (w *cw) obj(k string) { w.key(k); w.open('{') }
func (w *cw) arr(k string) { w.key(k); w.open('[') }

func (w *cw) s(k, v string) { w.key(k); w.str(v) }

// so writes a string member unless it is empty (absent).
func (w *cw) so(k, v string) {
	if v != "" {
		w.s(k, v)
	}
}

func (w *cw) u(k string, v uint64) { w.key(k); w.b = strconv.AppendUint(w.b, v, 10) }

// t writes a time member unless it is zero (absent).
func (w *cw) t(k string, v contract.Time) {
	if !v.IsZero() {
		w.s(k, v.String())
	}
}

func (w *cw) facetKey(k graph.FacetKey) {
	w.open('{')
	w.s("native", k.Native)
	w.s("scope", k.Scope)
	w.close('}')
}

func (w *cw) facetKeys(name string, ks []graph.FacetKey) {
	w.arr(name)
	for _, k := range ks {
		w.elem()
		w.facetKey(k)
	}
	w.close(']')
}

func (w *cw) strs(name string, xs []string) {
	w.arr(name)
	for _, x := range xs {
		w.elem()
		w.str(x)
	}
	w.close(']')
}

func (w *cw) ids(name string, ids []contract.ID) {
	if len(ids) == 0 {
		return
	}
	w.arr(name)
	for _, id := range ids {
		w.elem()
		w.str(string(id))
	}
	w.close(']')
}

func (w *cw) done() ([]byte, error) {
	if w.err != nil {
		return nil, w.err
	}
	return w.b, nil
}

func (b beginRec) encode() ([]byte, error) {
	w := &cw{}
	w.open('{')
	w.u("commit", b.Commit)
	w.u("decisions", b.Decisions)
	w.t("fetch", b.Fetch)
	if len(b.Files) > 0 {
		w.strs("files", b.Files)
	}
	w.s("input", b.Input)
	w.so("outcome", b.Outcome)
	w.so("reason", b.Reason)
	w.s("rec", recBegin)
	if len(b.Removed) > 0 {
		w.strs("removed", b.Removed)
	}
	w.so("scope", b.Scope)
	if len(b.Sources) > 0 {
		w.obj("sources")
		for _, x := range b.Sources {
			w.u(x.Scope, x.Commit)
		}
		w.close('}')
	}
	w.t("time", b.Time)
	w.close('}')
	return w.done()
}

func (c changeRec) encode() ([]byte, error) {
	e := c.Event
	w := &cw{}
	w.open('{')
	w.s("cause", c.Cause)
	w.s("code", e.Code)
	w.u("commit", c.Commit)
	if len(e.Counts) > 0 {
		w.obj("counts")
		for _, k := range slices.Sorted(maps.Keys(e.Counts)) {
			if v := e.Counts[k]; v >= 0 {
				w.u(k, uint64(v))
			} else {
				w.err = ErrDamaged
			}
		}
		w.close('}')
	}
	d := c.Delta
	if d.Conflict != "" || d.ConflictCode != "" || d.Decision != "" || len(d.Fields) > 0 || d.Other != "" || d.Rel != "" {
		w.obj("delta")
		w.so("conflict", string(d.Conflict))
		w.so("conflict_code", d.ConflictCode)
		w.so("decision", d.Decision)
		if len(d.Fields) > 0 {
			w.strs("fields", d.Fields)
		}
		w.so("other", string(d.Other))
		w.so("rel", string(d.Rel))
		w.close('}')
	}
	w.so("entity", string(e.Entity))
	w.s("id", string(e.ID))
	w.s("rec", recChange)
	w.s("severity", e.Severity.String())
	w.s("state", string(e.State))
	w.t("time", e.Time)
	w.s("tool", e.Tool)
	w.s("type", string(e.Type))
	w.close('}')
	return w.done()
}

func encodeAssign(commit uint64, d graph.Delta) ([]byte, error) {
	w := &cw{b: make([]byte, 0, 64+256*(len(d.Set)+len(d.Alias)+len(d.Tomb)))}
	w.open('{')
	if len(d.Alias) > 0 {
		w.arr("alias")
		for _, r := range d.Alias {
			w.elem()
			w.open('{')
			w.key("founder")
			w.facetKey(r.Founder)
			w.s("id", string(r.ID))
			w.u("n", uint64(r.N))
			w.s("target", string(r.Target))
			w.t("until", r.Until)
			w.close('}')
		}
		w.close(']')
	}
	w.u("commit", commit)
	w.u("ids", graph.AssignmentIDs)
	w.s("rec", recAssign)
	if len(d.Set) > 0 {
		w.arr("set")
		for _, r := range d.Set {
			w.elem()
			w.open('{')
			if r.Class != 0 {
				w.u("class", uint64(r.Class))
			}
			w.t("created", r.Created)
			w.key("founder")
			w.facetKey(r.Founder)
			w.s("id", string(r.ID))
			w.facetKeys("members", r.Members)
			w.u("n", uint64(r.N))
			w.close('}')
		}
		w.close(']')
	}
	if len(d.Tomb) > 0 {
		w.arr("tomb")
		for _, r := range d.Tomb {
			w.elem()
			w.open('{')
			w.key("founder")
			w.facetKey(r.Founder)
			w.t("gone", r.Gone)
			w.s("id", string(r.ID))
			w.u("n", uint64(r.N))
			w.close('}')
		}
		w.close(']')
	}
	w.ids("unalias", d.Unalias)
	w.ids("unset", d.Unset)
	w.ids("untomb", d.Untomb)
	w.close('}')
	return w.done()
}

func (e endRec) encode() ([]byte, error) {
	w := &cw{}
	w.open('{')
	w.u("commit", e.Commit)
	w.s("graph", hex.EncodeToString(e.Graph[:]))
	w.s("rec", recEnd)
	w.u("records", uint64(e.Records))
	w.close('}')
	return w.done()
}

// chunk cuts a record into line plaintexts: a marker plus at most size
// bytes each (size is maxChunk, smaller in tests).
func chunk(rec []byte, size int) [][]byte {
	if size <= 0 || size > maxChunk {
		size = maxChunk
	}
	var out [][]byte
	for len(rec) > size {
		out = append(out, append([]byte{markMore}, rec[:size]...))
		rec = rec[size:]
	}
	return append(out, append([]byte{markEnd}, rec...))
}

// ---- decoding ----

// recFields are the members each record kind may hold; required ones are
// checked by kind.
var recFields = map[string][]string{
	recBegin:  {"commit", "rec", "time", "input", "scope", "outcome", "reason", "fetch", "files", "decisions", "sources", "removed"},
	recChange: {"commit", "rec", "id", "tool", "type", "state", "severity", "code", "entity", "counts", "time", "cause", "delta"},
	recAssign: {"commit", "rec", "ids", "set", "unset", "alias", "unalias", "tomb", "untomb"},
	recEnd:    {"commit", "rec", "records", "graph"},
}

// decodeRecord reads one record strictly: unknown members, wrong types,
// missing required members or values outside their grammar are ErrDamaged.
func decodeRecord(b []byte) (record, error) {
	var rec record
	var kind string
	var commit int64
	seen := map[string]bool{}
	var tm, fetch contract.Time
	var input, scope, outcome, reason, cause string
	var files, removed []string
	var srcs []srcCommit
	var ev contract.Event
	var severity, typ, state, id, entity string
	var delta changeDelta
	var d graph.Delta
	var records, decs, ids int64
	var graphHex string
	r, err := contract.NewReader(b, maxRecord, recordDepth)
	if err != nil {
		return rec, ErrDamaged
	}
	f := fieldReader{r: r}
	err = r.Object(func(name string) error {
		if seen[name] {
			return ErrDamaged
		}
		seen[name] = true
		switch name {
		case "commit":
			return f.int(&commit)
		case "rec":
			return f.str(&kind)
		case "time":
			return f.time(&tm)
		case "input":
			return f.str(&input)
		case "scope":
			return f.str(&scope)
		case "outcome":
			return f.str(&outcome)
		case "reason":
			return f.str(&reason)
		case "fetch":
			return f.time(&fetch)
		case "decisions":
			return f.int(&decs)
		case "files":
			return f.strs(&files, 1+MaxScopes)
		case "sources":
			return f.sources(&srcs)
		case "removed":
			return f.strs(&removed, MaxScopes)
		case "id":
			return f.str(&id)
		case "tool":
			return f.str(&ev.Tool)
		case "type":
			return f.str(&typ)
		case "state":
			return f.str(&state)
		case "severity":
			return f.str(&severity)
		case "code":
			return f.str(&ev.Code)
		case "entity":
			return f.str(&entity)
		case "counts":
			return f.counts(&ev.Counts)
		case "cause":
			return f.str(&cause)
		case "delta":
			return f.delta(&delta)
		case "set":
			return f.assignSet(&d.Set)
		case "alias":
			return f.assignAlias(&d.Alias)
		case "tomb":
			return f.assignTomb(&d.Tomb)
		case "unset":
			return f.ids(&d.Unset, contract.PrefixEntity)
		case "unalias":
			return f.ids(&d.Unalias, contract.PrefixEntity)
		case "untomb":
			return f.ids(&d.Untomb, contract.PrefixEntity)
		case "ids":
			return f.int(&ids)
		case "records":
			return f.int(&records)
		case "graph":
			return f.str(&graphHex)
		}
		return ErrDamaged
	})
	if err != nil || r.End() != nil {
		return rec, ErrDamaged
	}
	allowed, ok := recFields[kind]
	if !ok || !seen["commit"] || commit < 1 {
		return rec, ErrDamaged
	}
	for name := range seen {
		if !slices.Contains(allowed, name) {
			return rec, ErrDamaged
		}
	}
	rec.kind = kind
	c := uint64(commit)
	switch kind {
	case recBegin:
		switch input {
		case inputFetch, inputDecision, inputTick, inputRecovery:
		default:
			return rec, ErrDamaged
		}
		if tm.IsZero() || !seen["decisions"] || uint64(decs) >= c || (scope != "" && !validScopeName(scope)) ||
			(reason != "" && !validCodeWord(reason)) {
			return rec, ErrDamaged
		}
		if outcome != "" {
			if _, ok := graph.ParseOutcomeKind(outcome); !ok {
				return rec, ErrDamaged
			}
		}
		for _, role := range files {
			if !validRole(role) {
				return rec, ErrDamaged
			}
		}
		for _, x := range srcs {
			if x.Commit >= c {
				return rec, ErrDamaged
			}
		}
		for i, sc := range removed {
			if !validScopeName(sc) || i > 0 && sc <= removed[i-1] {
				return rec, ErrDamaged
			}
		}
		rec.begin = beginRec{Commit: c, Time: tm, Input: input, Scope: scope, Outcome: outcome, Reason: reason, Fetch: fetch,
			Files: files, Decisions: uint64(decs), Sources: srcs, Removed: removed}
	case recChange:
		var err error
		if ev.ID, err = contract.ParseID(id, contract.PrefixEvent); err != nil {
			return rec, ErrDamaged
		}
		if entity != "" {
			if ev.Entity, err = contract.ParseID(entity, contract.PrefixEntity); err != nil {
				return rec, ErrDamaged
			}
		}
		ev.Type, ev.State, ev.Severity, ev.Time = contract.ParseEventType(typ), contract.ParseEventState(state), contract.ParseStatus(severity), tm
		if string(ev.Type) != typ || string(ev.State) != state || ev.Severity.String() != severity || tm.IsZero() ||
			!contract.ValidCode(ev.Code) || ev.Tool != "atlas" || !validCodeWord(cause) {
			return rec, ErrDamaged
		}
		rec.change = changeRec{Commit: c, Event: ev, Cause: cause, Delta: delta}
	case recAssign:
		if seen["ids"] && ids != graph.AssignmentIDs {
			return rec, ErrDamaged
		}
		rec.assignV1 = !seen["ids"]
		d.Set, d.Alias, d.Tomb = sortedBy(d.Set, func(r graph.AssignRec) contract.ID { return r.ID }),
			sortedBy(d.Alias, func(r graph.AliasRec) contract.ID { return r.ID }),
			sortedBy(d.Tomb, func(r graph.TombRec) contract.ID { return r.ID })
		rec.assign = d
		rec.begin.Commit = c
	case recEnd:
		h, err := hex.DecodeString(graphHex)
		if err != nil || len(h) != 32 || hex.EncodeToString(h) != graphHex || records < 2 {
			return rec, ErrDamaged
		}
		rec.end = endRec{Commit: c, Records: int(records), Graph: [32]byte(h)}
	}
	rec.begin.Commit, rec.change.Commit, rec.end.Commit = c, c, c
	return rec, nil
}

// commitOf returns a record's commit number.
func (r record) commitOf() uint64 { return r.begin.Commit }

func sortedBy[T any](xs []T, id func(T) contract.ID) []T {
	slices.SortFunc(xs, func(a, b T) int { return strings.Compare(string(id(a)), string(id(b))) })
	return xs
}

// validScopeName reports whether s names a scope the store keeps a file
// for: atlas.<type>.<n> or peer.<32 hex>. Scope strings become file names,
// so the grammar is checked before any path is built.
func validScopeName(s string) bool {
	if !contract.ValidScope(s) || strings.Contains(s, "..") || strings.HasSuffix(s, ".prev") {
		return false
	}
	parts := strings.Split(s, ".")
	switch {
	case len(parts) == 3 && parts[0] == "atlas" && parts[1] != "declared":
		n, err := strconv.Atoi(parts[2])
		return err == nil && n >= 1 && strconv.Itoa(n) == parts[2] && parts[1] != ""
	case len(parts) == 2 && parts[0] == "peer" && len(parts[1]) == 32:
		_, err := hex.DecodeString(parts[1])
		return err == nil && strings.ToLower(parts[1]) == parts[1]
	}
	return false
}

// validRole reports whether s is a file role a begin record may name.
func validRole(s string) bool {
	if s == roleDecisions {
		return true
	}
	if sc, ok := strings.CutPrefix(s, rolePrefixRelease); ok {
		return validScopeName(sc)
	}
	sc, ok := strings.CutPrefix(s, rolePrefixSource)
	return ok && validScopeName(sc)
}

// validCodeWord reports whether s is a short code word: [a-z0-9-]{1,24}.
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

// fieldReader decodes typed values from a contract.Reader; every failure
// is ErrDamaged.
type fieldReader struct{ r *contract.Reader }

func (f fieldReader) str(p *string) error {
	s, err := f.r.Str()
	if err != nil {
		return ErrDamaged
	}
	*p = s
	return nil
}

func (f fieldReader) int(p *int64) error {
	v, err := f.r.Int()
	if err != nil {
		return ErrDamaged
	}
	*p = v
	return nil
}

func (f fieldReader) time(p *contract.Time) error {
	v, err := f.r.Time()
	if err != nil {
		return ErrDamaged
	}
	*p = v
	return nil
}

func (f fieldReader) strs(p *[]string, maxN int) error {
	var out []string
	err := f.r.Array(func() error {
		if len(out) >= maxN {
			return ErrDamaged
		}
		var s string
		if err := f.str(&s); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = out
	return nil
}

// sources reads a begin record's sources member: at most MaxScopes scope
// names in strictly rising order (the canonical order, so no duplicate),
// each with a commit of at least 1.
func (f fieldReader) sources(p *[]srcCommit) error {
	var out []srcCommit
	err := f.r.Object(func(name string) error {
		if len(out) >= MaxScopes || !validScopeName(name) || (len(out) > 0 && name <= out[len(out)-1].Scope) {
			return ErrDamaged
		}
		var v int64
		if err := f.int(&v); err != nil || v < 1 {
			return ErrDamaged
		}
		out = append(out, srcCommit{Scope: name, Commit: uint64(v)})
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = out
	return nil
}

func (f fieldReader) counts(p *map[string]int64) error {
	m := map[string]int64{}
	err := f.r.Object(func(name string) error {
		if !contract.ValidCountKey(name) || len(m) >= 8 {
			return ErrDamaged
		}
		var v int64
		if err := f.int(&v); err != nil {
			return err
		}
		m[name] = v
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = m
	return nil
}

func (f fieldReader) id(p *contract.ID, pre contract.Prefix) error {
	var s string
	if err := f.str(&s); err != nil {
		return err
	}
	id, err := contract.ParseID(s, pre)
	if err != nil {
		return ErrDamaged
	}
	*p = id
	return nil
}

func (f fieldReader) ids(p *[]contract.ID, pre contract.Prefix) error {
	var out []contract.ID
	err := f.r.Array(func() error {
		var id contract.ID
		if err := f.id(&id, pre); err != nil {
			return err
		}
		out = append(out, id)
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	slices.Sort(out)
	*p = out
	return nil
}

func (f fieldReader) facetKey(p *graph.FacetKey) error {
	var k graph.FacetKey
	err := f.r.Object(func(name string) error {
		switch name {
		case "scope":
			return f.str(&k.Scope)
		case "native":
			return f.str(&k.Native)
		}
		return ErrDamaged
	})
	if err != nil || k.Scope == "" || k.Native == "" || len(k.Scope) > 64 || len(k.Native) > 300 {
		return ErrDamaged
	}
	*p = k
	return nil
}

func (f fieldReader) facetKeys(p *[]graph.FacetKey) error {
	var out []graph.FacetKey
	err := f.r.Array(func() error {
		var k graph.FacetKey
		if err := f.facetKey(&k); err != nil {
			return err
		}
		out = append(out, k)
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = out
	return nil
}

func (f fieldReader) small(p *int) error {
	var v int64
	if err := f.int(&v); err != nil || v > graph.MaxIDSteps {
		return ErrDamaged
	}
	*p = int(v)
	return nil
}

func (f fieldReader) assignSet(p *[]graph.AssignRec) error {
	return f.r.Array(func() error {
		var x graph.AssignRec
		err := f.r.Object(func(n string) error {
			switch n {
			case "id":
				return f.id(&x.ID, contract.PrefixEntity)
			case "founder":
				return f.facetKey(&x.Founder)
			case "n":
				return f.small(&x.N)
			case "members":
				return f.facetKeys(&x.Members)
			case "class":
				var c int
				if err := f.small(&c); err != nil || c < 1 || c > 2 {
					return ErrDamaged
				}
				x.Class = uint8(c)
				return nil
			case "created":
				return f.time(&x.Created)
			}
			return ErrDamaged
		})
		if err != nil || x.ID == "" || x.Founder.Scope == "" {
			return ErrDamaged
		}
		*p = append(*p, x)
		return nil
	})
}

func (f fieldReader) assignAlias(p *[]graph.AliasRec) error {
	return f.r.Array(func() error {
		var x graph.AliasRec
		err := f.r.Object(func(n string) error {
			switch n {
			case "id":
				return f.id(&x.ID, contract.PrefixEntity)
			case "target":
				return f.id(&x.Target, contract.PrefixEntity)
			case "founder":
				return f.facetKey(&x.Founder)
			case "n":
				return f.small(&x.N)
			case "until":
				return f.time(&x.Until)
			}
			return ErrDamaged
		})
		if err != nil || x.ID == "" || x.Target == "" || x.Founder.Scope == "" {
			return ErrDamaged
		}
		*p = append(*p, x)
		return nil
	})
}

func (f fieldReader) assignTomb(p *[]graph.TombRec) error {
	return f.r.Array(func() error {
		var x graph.TombRec
		err := f.r.Object(func(n string) error {
			switch n {
			case "id":
				return f.id(&x.ID, contract.PrefixEntity)
			case "founder":
				return f.facetKey(&x.Founder)
			case "n":
				return f.small(&x.N)
			case "gone":
				return f.time(&x.Gone)
			}
			return ErrDamaged
		})
		if err != nil || x.ID == "" || x.Founder.Scope == "" {
			return ErrDamaged
		}
		*p = append(*p, x)
		return nil
	})
}

func (f fieldReader) delta(p *changeDelta) error {
	var d changeDelta
	var rel string
	err := f.r.Object(func(name string) error {
		switch name {
		case "other":
			return f.id(&d.Other, contract.PrefixEntity)
		case "rel":
			return f.str(&rel)
		case "fields":
			return f.strs(&d.Fields, 16)
		case "conflict":
			return f.id(&d.Conflict, contract.PrefixConflict)
		case "conflict_code":
			return f.str(&d.ConflictCode)
		case "decision":
			return f.str(&d.Decision)
		}
		return ErrDamaged
	})
	if err != nil {
		return ErrDamaged
	}
	if rel != "" {
		if d.Rel = contract.ParseRel(rel); d.Rel == contract.RelUnknown {
			return ErrDamaged
		}
	}
	if d.ConflictCode != "" && !contract.ValidCode(d.ConflictCode) {
		return ErrDamaged
	}
	for _, x := range d.Fields {
		if !validCodeWord(x) {
			return ErrDamaged
		}
	}
	*p = d
	return nil
}

// ---- segments ----

// segHeader is a segment's plaintext first line.
type segHeader struct {
	Store    [16]byte
	Key      string
	Segment  uint64
	FirstSeq uint64
}

// encode writes the header's canonical line, newline included.
func (h segHeader) encode() []byte {
	return fmt.Appendf(nil, `{"contract":%q,"first_seq":%d,"key":%q,"rev":%d,"segment":%d,"store":%q,"tool":"atlas","type":"journal"}`+"\n",
		contract.Name, h.FirstSeq, h.Key, contract.Rev, h.Segment, hex.EncodeToString(h.Store[:]))
}

// decodeSegHeader reads a header line (without its newline): exactly the
// canonical bytes encode writes.
func decodeSegHeader(line []byte) (segHeader, error) {
	var h segHeader
	var storeHex, typ, tool, name string
	var rev, seg, first int64
	r, err := contract.NewReader(line, 512, 2)
	if err != nil {
		return h, ErrDamaged
	}
	f := fieldReader{r: r}
	err = r.Object(func(n string) error {
		switch n {
		case "contract":
			return f.str(&name)
		case "first_seq":
			return f.int(&first)
		case "key":
			return f.str(&h.Key)
		case "rev":
			return f.int(&rev)
		case "segment":
			return f.int(&seg)
		case "store":
			return f.str(&storeHex)
		case "tool":
			return f.str(&tool)
		case "type":
			return f.str(&typ)
		}
		return ErrDamaged
	})
	if err != nil || r.End() != nil || name != contract.Name || typ != "journal" || tool != "atlas" || !isKeyID(h.Key) ||
		seg < 1 || first < 1 {
		return h, ErrDamaged
	}
	sb, err := hex.DecodeString(storeHex)
	if err != nil || len(sb) != 16 {
		return h, ErrDamaged
	}
	h.Store, h.Segment, h.FirstSeq = [16]byte(sb), uint64(seg), uint64(first)
	if enc := h.encode(); !bytes.Equal(enc[:len(enc)-1], line) {
		return h, ErrDamaged
	}
	return h, nil
}

// segName is a segment's file name: its first seq in 16 digits.
func segName(firstSeq uint64) string { return fmt.Sprintf("%016d.jsonl", firstSeq) }

// parseSegName reads a segment file name.
func parseSegName(name string) (uint64, bool) {
	s, ok := strings.CutSuffix(name, ".jsonl")
	if !ok || len(s) != 16 {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil && v >= 1
}

// segInfo is what the store knows about one segment.
type segInfo struct {
	identity fs.FileInfo
	name     string
	number   uint64
	firstSeq uint64
	// size is the segment's valid length in bytes.
	size int64
	// headerLen is the header line's length.
	headerLen int64
	// lines counts its sealed lines.
	lines int
	// startsAtBegin says its first line opens a commit (or it has no line),
	// so every older segment may be pruned without cutting a commit.
	startsAtBegin bool
	// maxCommit is the highest commit with a line in it.
	maxCommit uint64
	// newest is the newest begin time in it.
	newest contract.Time
	// loose says the file has group or other mode bits (tightened at open).
	loose bool
}

// commitInfo is one complete commit found by a scan.
type commitInfo struct {
	begin beginRec
	// changes holds the decision records, or every change record when the
	// scan keeps them.
	changes   []changeRec
	delta     graph.Delta
	hasAssign bool
	// idsV1 says its assign record was written under `atlas entity-id v1`.
	idsV1 bool
	end   endRec
	// seg and off locate its begin line, for cutting it; firstSeq is that
	// line's seq.
	seg      int
	off      int64
	firstSeq uint64
	// run is the index of the run (a stretch of the journal without
	// damage) it belongs to.
	run int
}

// scanResult is what a scan of the journal found.
type scanResult struct {
	segs []segInfo
	// commits are the complete commits of every run, in order. A run ends
	// at damage; the next one starts at a later segment whose first line
	// is a begin record (the store opens a fresh segment after damage).
	commits []*commitInfo
	// runs counts the runs started; the last one is runs-1. A run that
	// ended in damage before its first commit holds no commit.
	runs int
	// damaged: the last run ended in damage (or none started), so the next
	// commit opens a new segment.
	damaged bool
	// damageSeqs are the seqs where damaged stretches start (each is
	// journaled once, as counts.seq of a store.journal-damaged record).
	damageSeqs []uint64
	// cut: the last run ends with a partial commit or a torn line; the
	// journal is cut at (cutSeg, cutOff) and later segments removed.
	cut    bool
	cutSeg int
	cutOff int64
	// highestSeq covers every line that opened; highestCommit every commit
	// number but those of a tail that is cut. New lines and commits never
	// reuse a number that stays in the journal.
	highestSeq, highestCommit uint64
	// foldedHigh is the highest commit number seen outside the last run's
	// complete commits (damaged stretches, runs that ended in damage).
	foldedHigh uint64
	// nextSeq is the seq the next line takes when the last run is intact
	// (after any cut).
	nextSeq uint64
	// srcBound is, per scope, the highest commit any complete commit's
	// begin record names for its source file (A1Q-1). Only the last two
	// commits keep their begin record's Sources (a cut removes at most the
	// last one), so a long journal's scan stays small.
	srcBound map[string]uint64
	// headSeq is non-zero when the journal starts after the seq it should
	// start at (A1Q-1): 1, or the first seq the newest retained
	// store.journal-pruned record kept. Its oldest segments were deleted
	// without being journaled: damage, not a short journal.
	headSeq uint64
}

// after returns the commits numbered above c. ok is false when they do not
// run on from c one by one inside the last run (a replay from c is then
// impossible).
func (r *scanResult) after(c uint64) ([]*commitInfo, bool) {
	var out []*commitInfo
	for _, ci := range r.commits {
		if ci.begin.Commit > c {
			out = append(out, ci)
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	next := c + 1
	for _, ci := range out {
		if ci.begin.Commit != next || ci.run != out[0].run {
			return out, false
		}
		next++
	}
	return out, true
}

// setHighest sets highestCommit from the folded numbers and the last
// run's last complete commit (again after a cut drops commits).
func (r *scanResult) setHighest(damaged bool) {
	r.highestCommit = r.foldedHigh
	if m := r.last(); m != nil && (damaged || m.run == r.runs-1) {
		r.highestCommit = max(r.highestCommit, m.begin.Commit)
	}
}

// last returns the newest complete commit, or nil.
func (r *scanResult) last() *commitInfo {
	if len(r.commits) == 0 {
		return nil
	}
	return r.commits[len(r.commits)-1]
}

// pos is a place in the journal: a segment index and a byte offset.
type pos struct {
	seg int
	off int64
}

// scanOpts says what a scan keeps beyond what recovery needs.
type scanOpts struct {
	// keep keeps change records of commits after after: at most limit of
	// them (0: no limit), counted in journal order, and the scan stops at
	// the end of the commit that reaches the limit. Decision, needs-you
	// and prune records are always kept.
	keep  bool
	after uint64
	limit int
	// noDelta drops the assignment deltas (Changes does not read them).
	noDelta bool
}

// segView is one segment to scan: its name and the bytes to read (a size
// below zero reads the whole file).
type segView struct {
	name string
	size int64
}

// scanner holds a scan's state.
type scanner struct {
	res  *scanResult
	opt  scanOpts
	kept int
	// stop: the change records asked for are complete.
	stop bool
	// active: collecting commits (false before the first resume point and
	// after damage).
	active    bool
	expectSeq uint64
	// buf holds the record being assembled; recStart is where its first
	// line starts and recLine its line number.
	buf      []byte
	recStart pos
	recLine  int
	recSeq   uint64
	cur      *commitInfo
	curLine  int
	line     int
	// lastGood is the end of the last complete commit (or the start of the
	// run), lastGoodSeq the seq that follows it.
	lastGood    pos
	lastGoodSeq uint64
	// needBegin: the run was just resumed and its first record must be a
	// begin.
	needBegin bool
	// runHigh is the highest commit number seen in the current run; it
	// counts once the run ends in damage (a cut tail never counts).
	runHigh uint64
	// inDamage: inside a damaged stretch (until a run resumes); resumeSeq
	// is where the current run started and resumeSeg its segment.
	inDamage  bool
	resumeSeq uint64
	resumeSeg int
	// started: a run has begun at a begin record. Before that, lines that
	// open but do not start with a begin are the tail of a commit whose
	// first segments retention removed (a crash part way through pruning a
	// commit that spans segments), never damage.
	started bool
}

// notResume ends a tentative run that did not start at a begin record: the
// damaged stretch (or, at the journal's start, the pruned commit) goes on,
// and the segment the run was tried at does not start a commit.
func (sc *scanner) notResume(info *segInfo, seg int) {
	sc.active, sc.cur, sc.buf = false, nil, nil
	sc.res.foldedHigh = max(sc.res.foldedHigh, sc.runHigh)
	sc.runHigh = 0
	if sc.resumeSeg == seg {
		info.startsAtBegin = false
	} else if sc.resumeSeg < len(sc.res.segs) {
		sc.res.segs[sc.resumeSeg].startsAtBegin = false
	}
}

// damageAt marks damage starting at seq (once per damaged stretch).
func (sc *scanner) damageAt(seq uint64) {
	if sc.active || !sc.inDamage {
		sc.res.damageSeqs = append(sc.res.damageSeqs, seq)
	}
	sc.inDamage = true
	sc.damage()
}

func (sc *scanner) damage() {
	sc.active, sc.cur, sc.buf = false, nil, nil
	sc.res.foldedHigh = max(sc.res.foldedHigh, sc.runHigh)
	sc.runHigh = 0
}

// resume starts a run, tentatively, at a segment's first line: the run
// holds if that line starts a begin record; anything else is damage again.
func (sc *scanner) resume(seg int, headerLen int64, seq uint64) {
	sc.active, sc.expectSeq, sc.cur, sc.buf = true, seq, nil, nil
	sc.lastGood, sc.lastGoodSeq = pos{seg, headerLen}, seq
	sc.needBegin = true
	sc.res.runs++
	sc.resumeSeq, sc.resumeSeg = seq, seg
}

// wholeRecord decodes a line plaintext that holds one whole record.
func wholeRecord(plain []byte) (record, bool) {
	if len(plain) == 0 || plain[0] != markEnd {
		return record{}, false
	}
	r, err := decodeRecord(plain[1:])
	return r, err == nil
}

func isDecisionCode(code string) bool {
	return code == CodeDecisionAdded || code == CodeDecisionRemoved
}

// feed takes one opened line of the active run.
func (sc *scanner) feed(seg int, lineOff, next int64, seq uint64, plain []byte, info *segInfo) {
	if seq != sc.expectSeq || len(plain) == 0 || (plain[0] != markMore && plain[0] != markEnd) ||
		len(sc.buf)+len(plain)-1 > maxRecord {
		sc.damageAt(seq)
		return
	}
	sc.expectSeq++
	sc.line++
	if len(sc.buf) == 0 {
		sc.recStart, sc.recLine, sc.recSeq = pos{seg, lineOff}, sc.line, seq
	}
	sc.buf = append(sc.buf, plain[1:]...)
	if plain[0] == markMore {
		return
	}
	rec, err := decodeRecord(sc.buf)
	whole := json.Valid(sc.buf)
	sc.buf = nil
	if err != nil {
		if sc.needBegin && !sc.started && !whole {
			// The journal starts inside a record (its first lines were
			// pruned): a proper tail of a record is never a JSON value, and
			// it is the rest of a pruned commit, not damage. A whole value
			// that is no record is damage.
			sc.notResume(info, seg)
			return
		}
		sc.damageAt(seq)
		return
	}
	c := rec.commitOf()
	sc.runHigh = max(sc.runHigh, c)
	info.maxCommit = max(info.maxCommit, c)
	if sc.needBegin && rec.kind != recBegin {
		// Not a resume point after all: the damaged stretch (or the pruned
		// commit) goes on.
		sc.notResume(info, seg)
		return
	}
	if sc.needBegin {
		sc.inDamage = false
		sc.started = true
	}
	sc.needBegin = false
	switch {
	case sc.cur == nil && rec.kind == recBegin:
		// Commit numbers rise by one; only a recovery commit may jump
		// ahead (its number is above every number seen, journal or files).
		if n := len(sc.res.commits); n > 0 && sc.res.commits[n-1].run == sc.res.runs-1 {
			prev := sc.res.commits[n-1].begin.Commit
			if c != prev+1 && (rec.begin.Input != inputRecovery || c <= prev) {
				sc.damageAt(seq)
				return
			}
		}
		sc.cur = &commitInfo{begin: rec.begin, seg: sc.recStart.seg, off: sc.recStart.off, firstSeq: sc.recSeq, run: sc.res.runs - 1}
		sc.curLine = sc.recLine
		if rec.begin.Time.After(info.newest) {
			info.newest = rec.begin.Time
		}
	case sc.cur == nil || c != sc.cur.begin.Commit:
		sc.damageAt(seq)
	case rec.kind == recChange:
		code := rec.change.Event.Code
		keep := isDecisionCode(code) || isNeedCode(code) || code == CodeJournalPruned
		if sc.opt.keep && c > sc.opt.after {
			keep = keep || sc.opt.limit == 0 || sc.kept < sc.opt.limit
			sc.kept++
		}
		if keep {
			sc.cur.changes = append(sc.cur.changes, rec.change)
		}
	case rec.kind == recAssign && !sc.cur.hasAssign:
		if !sc.opt.noDelta {
			sc.cur.delta = rec.assign
		}
		sc.cur.hasAssign, sc.cur.idsV1 = true, rec.assignV1
	case rec.kind == recEnd && rec.end.Records == sc.line-sc.curLine+1:
		sc.cur.end = rec.end
		for _, x := range sc.cur.begin.Sources {
			sc.res.srcBound[x.Scope] = max(sc.res.srcBound[x.Scope], x.Commit)
		}
		sc.res.commits = append(sc.res.commits, sc.cur)
		if n := len(sc.res.commits); n > 2 {
			sc.res.commits[n-3].begin.Sources, sc.res.commits[n-3].begin.Removed = nil, nil
		}
		sc.cur = nil
		sc.lastGood, sc.lastGoodSeq = pos{seg, next}, sc.expectSeq
		if sc.opt.keep && sc.opt.limit > 0 && sc.kept >= sc.opt.limit {
			sc.stop = true
		}
	default:
		sc.damageAt(seq)
	}
}

// scanJournal reads every segment in order. Anything invalid is damage,
// which ends a run (design 5.5 step 4: keep the file, stop replaying
// there): a segment whose header names another key included, since its
// caller has already proved the master key (A1Q-13). A journal whose first
// segment starts after the seq the newest prune record kept (or after seq 1
// when none) lost its head (headSeq, A1Q-1). keepChanges keeps every change
// record (for Changes); otherwise only the decision records, the prune
// records and the records that raise needs-you codes are kept.
func scanJournal(f fsys, dir string, s Sealer, store [16]byte, keepChanges bool) (*scanResult, error) {
	es, err := f.readDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	// Every entry with a segment name is a segment: one that is not a
	// regular file (a FIFO, a symbolic link) cannot be read and is damage,
	// so its name is never reused for a new segment (A1Q-11).
	var segs []segView
	for _, e := range es {
		if _, ok := parseSegName(e.Name()); ok {
			segs = append(segs, segView{name: e.Name(), size: -1})
		}
	}
	return scanSegments(f, dir, segs, s, store, scanOpts{keep: keepChanges})
}

// scanSegments scans the given segments in order (scanJournal's body).
// Changes passes a view taken under the store mutex: the segments that may
// hold a commit it asks for, each read only up to its size then, so a
// commit written meanwhile is never half read. A scan that stops early
// (opt.limit reached) returns the complete commits so far and nothing else
// is meaningful in its result.
func scanSegments(f fsys, dir string, views []segView, s Sealer, store [16]byte, opt scanOpts) (*scanResult, error) {
	res := &scanResult{srcBound: map[string]uint64{}}
	names := make([]string, len(views))
	for i, v := range views {
		names[i] = v.name
	}
	keyID := s.KeyID()
	sc := &scanner{res: res, opt: opt}
	for si, name := range names {
		if sc.stop {
			return res, nil
		}
		first, _ := parseSegName(name)
		info := segInfo{name: name, firstSeq: first}
		raw, fileInfo, err := f.readFile(filepath.Join(dir, name), SegmentMax)
		if err != nil {
			sc.damageAt(first)
			res.segs = append(res.segs, info)
			continue
		}
		if v := views[si].size; v >= 0 && int64(len(raw)) > v {
			raw = raw[:v]
		}
		info.size, info.loose = int64(len(raw)), fileInfo.Mode().Perm()&0o077 != 0
		info.identity = fileInfo
		nl := bytes.IndexByte(raw, '\n')
		h, herr := segHeader{}, error(ErrDamaged)
		if nl >= 0 {
			h, herr = decodeSegHeader(raw[:nl])
		}
		// A segment header naming another key is damage, never a key
		// change (A1Q-13): the header is plaintext and unauthenticated,
		// and by the time the journal is scanned the ID key and the
		// checkpoint have proved the master key.
		if herr != nil || h.Store != store || h.Key != keyID || h.FirstSeq != first {
			sc.damageAt(first)
			res.segs = append(res.segs, info)
			continue
		}
		seg := len(res.segs)
		info.number, info.headerLen, info.startsAtBegin = h.Segment, int64(nl+1), true
		if sc.active {
			if prev := res.segs[seg-1]; h.Segment != prev.number+1 || first != sc.expectSeq {
				sc.damageAt(first)
			} else if sc.cur == nil && len(sc.buf) == 0 {
				// A segment that starts between commits: its header is a
				// clean end too (a segment left with only its header).
				sc.lastGood, sc.lastGoodSeq = pos{seg, info.headerLen}, first
			}
		}
		atStart := !sc.active
		off, seq, n := int64(nl+1), first, 0
		if atStart && off == int64(len(raw)) {
			// A segment holding only its header (left by a cut).
			sc.resume(seg, info.headerLen, seq)
		}
		for off < int64(len(raw)) && !sc.stop {
			end := bytes.IndexByte(raw[off:], '\n')
			if end < 0 {
				// A torn line is a crash only at the very end of the
				// journal; the cut below removes it.
				if si != len(names)-1 {
					sc.damageAt(seq)
				}
				break
			}
			line, lineOff := raw[off:off+int64(end)], off
			off += int64(end) + 1
			n++
			plain, err := openLine(s, store[:], h.Segment, seq, line)
			if err != nil {
				sc.damageAt(seq)
				seq++
				continue
			}
			res.highestSeq = max(res.highestSeq, seq)
			info.lines++
			if !sc.active && n == 1 && atStart {
				sc.resume(seg, info.headerLen, seq)
			}
			if !sc.active {
				if rec, ok := wholeRecord(plain); ok {
					res.foldedHigh = max(res.foldedHigh, rec.commitOf())
				}
				seq++
				continue
			}
			if n == 1 && (sc.cur != nil || len(sc.buf) > 0) {
				info.startsAtBegin = false
			}
			sc.feed(seg, lineOff, off, seq, plain, &info)
			seq++
		}
		res.segs = append(res.segs, info)
	}
	res.damaged = !sc.active && len(res.segs) > 0
	res.nextSeq = max(sc.lastGoodSeq, 1)
	res.setHighest(!sc.active)
	if !sc.active {
		res.highestCommit = max(res.highestCommit, sc.runHigh)
	}
	if sc.active {
		lastSeg := len(res.segs) - 1
		if sc.lastGood.seg != lastSeg || sc.lastGood.off != res.segs[lastSeg].size {
			res.cut, res.cutSeg, res.cutOff = true, sc.lastGood.seg, sc.lastGood.off
		}
	}
	if want := firstKept(res.commits); len(res.segs) > 0 && res.segs[0].firstSeq > want {
		res.headSeq = want
	}
	return res, nil
}

// firstKept returns the first seq the journal must still hold (A1Q-1): the
// first_seq of the newest store.journal-pruned record among the complete
// commits, or 1 when retention never pruned. The newest prune record is
// always retained: a prune never removes the segment its own record goes
// to. A journal that starts earlier is a prune that a crash left part done.
func firstKept(commits []*commitInfo) uint64 {
	want := uint64(1)
	for _, ci := range commits {
		for _, ch := range ci.changes {
			if v := ch.Event.Counts[countFirstSeq]; ch.Event.Code == CodeJournalPruned && v > 0 {
				want = uint64(v)
			}
		}
	}
	return want
}

// journal is the store's view of its segments for writing.
type journal struct {
	f     fsys
	dir   string
	seal  Sealer
	store [16]byte
	segs  []segInfo
	// nextSeq is the next line's seq.
	nextSeq uint64
	// fresh says the next commit opens a new segment (after damage, or
	// before the first commit).
	fresh bool
	// segMax is SegmentMax (smaller in tests).
	segMax int64
}

// active returns the segment the next line goes to, or nil.
func (j *journal) active() *segInfo {
	if j.fresh || len(j.segs) == 0 {
		return nil
	}
	return &j.segs[len(j.segs)-1]
}

// nextNumber is the next segment number: above every kept one.
func (j *journal) nextNumber() uint64 {
	n := uint64(0)
	for _, s := range j.segs {
		n = max(n, s.number)
	}
	return n + 1
}

// placed is one sealed segment write of a commit.
type placed struct {
	seg   segInfo
	isNew bool
	data  []byte
	// beginsHere says the segment's first line is this commit's begin.
	beginsHere bool
}

// journalWrite is one commit's lines, sealed and placed in segments, ready
// to write.
type journalWrite struct {
	parts []placed
	// cur is the active segment before the write (truncated back to its
	// size if the write fails), or nil when the commit starts a segment.
	cur *segInfo
	// next is the seq after the commit's last line.
	next uint64
}

// place seals one commit's line plaintexts and lays them out in segments.
// Segments rotate before a commit would push the active one past segMax; a
// commit larger than one segment continues in new segments (CONS-14). It
// writes nothing.
func (j *journal) place(plains [][]byte, commit uint64, t contract.Time) (*journalWrite, error) {
	total := int64(0)
	seq := j.nextSeq
	for i, p := range plains {
		total += int64(lineLen(seq+uint64(i), len(p)))
	}
	w := &journalWrite{}
	cur := j.active()
	if cur != nil && cur.size > cur.headerLen && cur.size+total > j.segMax {
		cur = nil // rotate before the commit
	}
	var p *placed
	start := func(isNew bool, base segInfo) {
		w.parts = append(w.parts, placed{seg: base, isNew: isNew})
		p = &w.parts[len(w.parts)-1]
	}
	if cur != nil {
		c := *cur
		w.cur = &c
		start(false, c)
	}
	number := j.nextNumber()
	for i, plain := range plains {
		ll := int64(lineLen(seq, len(plain)))
		if p == nil || (p.seg.size+ll > j.segMax && p.seg.size > p.seg.headerLen) {
			h := segHeader{Store: j.store, Key: j.seal.KeyID(), Segment: number, FirstSeq: seq}
			hb := h.encode()
			start(true, segInfo{name: segName(seq), number: number, firstSeq: seq, size: int64(len(hb)),
				headerLen: int64(len(hb)), startsAtBegin: i == 0})
			p.data = append(p.data, hb...)
			p.beginsHere = i == 0
			number++
		}
		line, err := sealLine(j.seal, j.store[:], p.seg.number, seq, plain)
		if err != nil {
			return nil, err
		}
		p.data = append(p.data, line...)
		p.seg.size += int64(len(line))
		p.seg.lines++
		p.seg.maxCommit = commit
		if i == 0 && t.After(p.seg.newest) {
			p.seg.newest = t
		}
		seq++
	}
	w.next = seq
	return w, nil
}

// write writes a placed commit: the active segment's part is appended and
// synced, then each new segment is written whole to a temporary file and
// linked into place. On error it undoes what it wrote; cleanupFailed says
// the undo failed too, and the caller must stop writing (the next Open cuts
// the partial commit).
func (j *journal) write(w *journalWrite) (cleanupFailed bool, err error) {
	var written []placed
	undo := func() bool {
		ok := true
		for k := len(written) - 1; k >= 0; k-- {
			if pw := written[k]; pw.isNew {
				// Only a segment this write linked into place: a name that
				// was taken already is never removed (A1Q-11).
				if e := j.f.remove(filepath.Join(j.dir, pw.seg.name)); e != nil && !errors.Is(e, fs.ErrNotExist) {
					ok = false
				}
			}
		}
		if w.cur != nil {
			if e := j.f.truncate(filepath.Join(j.dir, w.cur.name), w.cur.size); e != nil {
				ok = false
			}
		}
		return !ok
	}
	for _, pw := range w.parts {
		var err error
		linked := true
		if pw.isNew {
			linked, err = j.writeNew(pw)
		} else {
			err = j.appendTo(pw)
		}
		if linked {
			written = append(written, pw)
		}
		if err != nil {
			return undo(), err
		}
	}
	// The new view of the journal.
	for _, pw := range w.parts {
		pw.data = nil
		if pw.isNew {
			j.segs = append(j.segs, pw.seg)
		} else {
			j.segs[len(j.segs)-1] = pw.seg
		}
	}
	j.fresh = false
	j.nextSeq = w.next
	return false, nil
}

// writeNew writes a new segment whole and links it into place; linked says
// whether the segment's name now holds what this write linked.
func (j *journal) writeNew(w placed) (linked bool, err error) {
	tmp, err := writeTemp(j.f, j.dir, w.data)
	if err != nil {
		return false, err
	}
	name := filepath.Join(j.dir, w.seg.name)
	if err := j.f.link(tmp, name); err != nil {
		_ = j.f.remove(tmp)
		return false, err
	}
	if err := j.f.remove(tmp); err != nil {
		return true, err
	}
	return true, j.f.syncDir(j.dir)
}

func (j *journal) appendTo(w placed) error {
	af, err := j.f.openAppend(filepath.Join(j.dir, w.seg.name))
	if err != nil {
		return err
	}
	if _, err := af.Write(w.data); err != nil {
		_ = af.Close()
		return err
	}
	if err := af.Sync(); err != nil {
		_ = af.Close()
		return err
	}
	return af.Close()
}

// cutAt removes everything from p on: later segments first (newest first,
// so a crash in between never leaves a segment that starts mid-commit),
// then the segment at p is truncated (or removed when p is its header's
// end and it is not the only segment left).
func cutAt(f fsys, dir string, segs []segInfo, p pos) ([]segInfo, error) {
	for k := len(segs) - 1; k > p.seg; k-- {
		if err := f.remove(filepath.Join(dir, segs[k].name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return segs, err
		}
		segs = segs[:k]
	}
	if p.seg < 0 || p.seg >= len(segs) {
		return segs, nil
	}
	if err := f.truncate(filepath.Join(dir, segs[p.seg].name), p.off); err != nil {
		return segs, err
	}
	if err := f.syncDir(dir); err != nil {
		return segs, err
	}
	segs[p.seg].size = p.off
	return segs, nil
}

// prunable returns how many of the oldest segments retention removes
// (design 5.4): whole segments whose newest record is older than
// JournalKeep, or while the journal is over JournalMax, oldest first; never
// the active (last) segment, never one holding a commit newer than the
// checkpoint, and only up to a segment that starts at a begin record. The
// segments go in groups: a segment and those that continue its last commit
// (CONS-14 lets a commit span segments). The group's age is its newest
// begin; a group with none (a leading fragment whose begin was pruned, or a
// segment holding only its header) holds nothing to keep.
func prunable(segs []segInfo, checkpoint uint64, t contract.Time, keep, maxBytes int64) int {
	total := int64(0)
	for _, s := range segs {
		total += s.size
	}
	n := 0
	for k := 0; k < len(segs)-1; {
		e := k + 1
		for e < len(segs) && !segs[e].startsAtBegin {
			e++
		}
		if e > len(segs)-1 {
			break // the group runs into the active segment
		}
		var newest contract.Time
		var size int64
		ok := true
		for _, s := range segs[k:e] {
			ok = ok && s.maxCommit <= checkpoint
			if s.newest.After(newest) {
				newest = s.newest
			}
			size += s.size
		}
		old := newest.IsZero() || t.Unix()-newest.Unix() > keep
		if !ok || (!old && total <= maxBytes) {
			break
		}
		total -= size
		n, k = e, e
	}
	return n
}
