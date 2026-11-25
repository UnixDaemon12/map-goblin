package contract

import (
	"fmt"
	"reflect"
	"strings"
	"time"
)

// WalkOutcome is how a paged fetch ended, in the stale rules' terms
// (contract.md "The walk").
type WalkOutcome string

// Walk outcomes.
const (
	// WalkComplete: every page carried one snapshot and `complete: true`.
	WalkComplete WalkOutcome = "complete"
	// WalkIncomplete: the data is usable but partial; items absent from it
	// go stale, never toward deletion.
	WalkIncomplete WalkOutcome = "incomplete"
	// WalkFailed: nothing from the walk is used; the last good copy stays.
	WalkFailed WalkOutcome = "failed"
)

// The reasons a walk gives itself (contract.md "The walk"). Two end it
// incomplete; the rest fail it. A failed walk's reason is otherwise a
// handler code of this rev, a pairing answer or a document refusal code:
// the walk's result holds only the reader's own vocabulary, never a peer's
// reason bytes.
const (
	// WalkReasonPageIncomplete: a page said complete: false.
	WalkReasonPageIncomplete = "page-incomplete"
	// WalkReasonSnapshotChanged: a page carried another snapshot than the
	// first; delivery ends before that page, which is never used.
	WalkReasonSnapshotChanged = "snapshot-changed"
	// WalkReasonCursorRepeated: a page named, as its `next`, a cursor an
	// earlier page of the same attempt already named, so a provider that
	// loops is never followed round. A restart starts a new attempt, whose
	// cursors may repeat the earlier attempt's (a cursor is bound to the
	// snapshot and position, so the same snapshot may give the same
	// cursors).
	WalkReasonCursorRepeated = "cursor-repeated"
	// WalkReasonDeadline: the walk was still running at its deadline
	// (WalkDeadline). Restarts do not extend it.
	WalkReasonDeadline = "deadline"
	// WalkReasonBadStatus: the signed status and the reason disagree: a
	// handler code with another status than its row's, or an empty reason
	// with any status but 200.
	WalkReasonBadStatus = "bad-status"
	// WalkReasonUnknownReason: a reason code in the grammar that is neither
	// a handler code of this rev nor a pairing answer. The peer's code
	// itself is never kept.
	WalkReasonUnknownReason = "unknown-reason"
	// WalkReasonUnsigned: an answer without a Homelab-Response header (the
	// unsigned 401, the unknown-path answer, a proxy's own answer).
	WalkReasonUnsigned = "unsigned"
	// WalkReasonBadResponse: an answer with a Homelab-Response header that
	// fails a consumer check of pairing spec 6.3 (the content type and the
	// reason grammar of 13.2 included), or whose body runs past the read
	// bound (MaxSealedBytes).
	WalkReasonBadResponse = "bad-response"
	// WalkReasonRedirect: a 3xx status; a reader follows no redirect.
	WalkReasonRedirect = "redirect"
	// WalkReasonTimeout: no complete answer within the reader's request
	// timeout (RequestTimeout).
	WalkReasonTimeout = "timeout"
)

// WalkReasons returns the reasons a walk gives itself, in the order of the
// contract's reason list.
func WalkReasons() []string {
	return []string{WalkReasonSnapshotChanged, WalkReasonPageIncomplete, WalkReasonCursorRepeated,
		WalkReasonDeadline, WalkReasonBadStatus, WalkReasonUnknownReason, WalkReasonUnsigned,
		WalkReasonBadResponse, WalkReasonRedirect, WalkReasonTimeout}
}

// PairingAnswers returns the 14 pairing answers a walk can meet on a view
// route (pairing spec 6.2 checks 3 to 9, and 6.7; listed in 13.2). Each
// fails the walk with its own code, whatever the status. 6.5's `rotated`
// and 3.9's status words are answers of their own exchanges, never a
// walk's reason.
func PairingAnswers() []string {
	return []string{"rotated-away", "revoked", "time", "starting", "replay", "busy", "frozen", "dormant",
		"replaced", "re-pair", "address", "epoch", "no-grant", "backwards"}
}

// IsPairingAnswer reports whether s is one of PairingAnswers.
func IsPairingAnswer(s string) bool {
	for _, a := range PairingAnswers() {
		if a == s {
			return true
		}
	}
	return false
}

// ReservedCodes returns the codes no handler code may equal: the pairing
// answers, the reasons the walk gives itself and the document refusal
// codes (vocab/handler-codes.json `reserved`). `cursor-expired` is a
// handler code and, the third time it comes in one walk, the walk's
// reason; it is not reserved.
func ReservedCodes() []string {
	out := append(PairingAnswers(), WalkReasons()...)
	for _, r := range RefusalCodes() {
		out = append(out, string(r))
	}
	return out
}

// ValidReasonCode reports whether s fits the reason-code grammar of
// pairing spec 13.2: empty, or [a-z0-9-]{1,32} matched against the whole
// string. A code outside it fails the consumer checks (bad-response).
func ValidReasonCode(s string) bool { return s == "" || ValidName(s) }

// MaxSealedBytes is the read bound: the most bytes of a sealed response
// body a reader reads, the 1 MiB padding bucket plus the 16-byte AES-GCM
// tag. A reader reads one byte more to detect a longer body, and fails the
// walk (bad-response) before hashing or decrypting it; the pairing kit
// refuses it as malformed (pairing spec 13.2, MaxResponseBody).
const MaxSealedBytes = 1<<20 + 16

// RequestTimeout is the reader's documented default request timeout: no
// complete answer within it fails the walk (timeout).
const RequestTimeout = 10 * time.Second

// MaxWalkRestarts is how often a walk starts again after cursor-expired
// before it fails.
const MaxWalkRestarts = 2

// WalkPageBytes divides a view's summed byte cap into its page cap: one
// attempt of a walk reads at most MaxBytes / WalkPageBytes pages, and never
// more than MaxWalkPages (256 for graph and every 256 KiB view, 64 for
// card), over which it fails too-many. A writer never meets the page cap
// when every page body but the last is at least the view's summed byte cap
// divided by its page cap (16,384 bytes for graph, 1,024 for every other
// view; the frame excluded): the summed byte cap comes first. Bodies that
// only fill the 1 KiB bucket (986 bytes plus the 38-byte frame) can meet
// it: 257 deps pages of 986 bytes sum 253,402 bytes and fail too-many.
const WalkPageBytes = 1024

// MaxWalkPages is the most pages one attempt reads, whatever the view.
// One walk then sends at most 3 x (MaxWalkPages + 1) = 771 signed requests,
// which always fits the pairing kit's default per-key nonce cap (1,024,
// pairing spec 13.3).
const MaxWalkPages = 256

// MaxPages returns the page cap of one walk attempt under these limits.
func (l Limits) MaxPages() int { return min(MaxWalkPages, max(1, l.MaxBytes/WalkPageBytes)) }

// MaxRequests returns the most signed requests one walk sends under these
// limits: every attempt reads at most MaxPages pages and one cursor-expired
// answer, and a walk makes at most MaxWalkRestarts + 1 attempts.
func (l Limits) MaxRequests() int { return (MaxWalkRestarts + 1) * (l.MaxPages() + 1) }

// WalkDeadline returns a walk's documented default deadline: 1,800 s for
// `graph` and 300 s for every other view. A reader's admin may set it
// longer (Walk.SetDeadline), never shorter.
func WalkDeadline(view string) time.Duration {
	if view == ViewGraph {
		return 1800 * time.Second
	}
	return 300 * time.Second
}

// The provider's side of paging, which no reader can check (contract.md
// "The provider's side"):
//   - a cursor is bound to (pair, view, view_v, snapshot, position) and to
//     the canonical query minus `cursor`, and carries a MAC of at least 128
//     bits under a key kept apart from ID derivation, checked in constant
//     time; its position is a page number or encrypted, and `snapshot` and
//     `next` carry no readable data;
//   - a cursor whose MAC fails gets HandlerCursorExpired, exactly as one
//     whose snapshot is no longer served, so the reader restarts;
//   - a canonical query with a key the provider does not know, or a value
//     outside its key's grammar, gets HandlerBadQuery; a query that is not
//     canonical never reaches a handler (the suite guard's unsigned 401);
//   - a reader sends only the query keys its version floor defines;
//   - every page fits MaxPageBytes and its own largest padding bucket.

// Page is what a reader learned from one answer of a paged walk.
type Page struct {
	// Deadline is true when the walk's deadline passed before this answer
	// arrived (Walk.Expired). Add then fails the walk (deadline) before
	// any other check; AddAt sets it itself from the arrival time.
	Deadline bool
	// Transport is set when no valid signed answer arrived: one of
	// WalkReasonRedirect, WalkReasonUnsigned, WalkReasonBadResponse or
	// WalkReasonTimeout, the first that applies. Any other non-empty value
	// is read as WalkReasonBadResponse.
	Transport string
	// Status is the signed HTTP status (pairing spec 6.3, field 9). 0 means
	// the caller did not record it: Add reads it as the handler row's
	// status for a handler code and 200 for a page (the vectors' default),
	// and AddAt, the form for real exchanges, as a status that disagrees
	// (bad-status).
	Status int
	// Handler is the answer's reason code exactly as it arrived: empty for
	// a view page, else a handler code, a pairing answer or anything else.
	Handler HandlerCode
	// Refusal is set when the page's document was refused.
	Refusal RefusalCode
	// Bytes is the size of the page's body.
	Bytes int
	// Snapshot, Complete and Next are the page's header members.
	Snapshot string
	Complete bool
	Next     string
	// Members is the comparison form of the page's non-array top-level
	// body members of its view, as decoded (an absent optional member reads
	// as its default; an unknown member is never in it). PageOf fills it.
	// Every delivered page of one walk must carry the same value, or the
	// walk fails (bad-header).
	Members string
	// Entities, Edges, Items and Events count the page's own view arrays
	// before any drop (Stats.Elements; PageOf fills them). An unknown
	// top-level member counts toward no count cap.
	Entities, Edges, Items, Events int
}

// PageOf builds the Page that Walk.Add takes from one fetched page: its
// body, and what the page's decoder (DecodePage, DecodeGraphPage or a
// view's Decode*) returned for it. A refused page carries its refusal code
// (an error that is no refusal fails the page as not-json); an accepted one
// its size, its header's snapshot, complete and next, its body members of
// the view, and its element counts before any drop (Stats.Elements), so
// elements a reader dropped still count toward the summed caps. An answer
// that is no page (a reason code or a failed exchange) is built by the
// caller itself, as are Status and Deadline.
func PageOf(body []byte, d Document, st Stats, err error) Page {
	if err != nil {
		code, ok := RefusalOf(err)
		if !ok {
			code = RefuseNotJSON
		}
		return Page{Refusal: code, Bytes: len(body)}
	}
	h := d.header()
	return Page{Bytes: len(body), Snapshot: h.Snapshot, Complete: h.Complete, Next: h.Next,
		Members:  bodyMembers(d),
		Entities: st.Elements.Entities, Edges: st.Elements.Edges, Items: st.Elements.Items, Events: st.Elements.Events}
}

// bodyMembers is the comparison form of a view document's non-array
// top-level body members: every field of its Go type but the header and
// the arrays, by name, as decoded. A member the view gains is compared as
// soon as its type has the field (TestBodyMembersEveryField).
func bodyMembers(d Document) string {
	if d == nil {
		return ""
	}
	v := reflect.ValueOf(d)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return ""
	}
	v = v.Elem()
	var b strings.Builder
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if f.Anonymous || f.Type.Kind() == reflect.Slice {
			continue
		}
		fmt.Fprintf(&b, "%s=%+v;", f.Name, v.Field(i).Interface())
	}
	return b.String()
}

// Step says what the reader does after an answer.
type Step struct {
	// Done is true when the walk has ended with Outcome.
	Done    bool
	Outcome WalkOutcome
	// Reason explains an incomplete or failed outcome.
	Reason string
	// Restart is true when the reader starts again from the first page.
	Restart bool
	// Cursor is the `cursor` query value for the next page.
	Cursor string
}

// Walk applies the rules of contract.md "The walk" to the answers of one
// walk, in fetch order. Each answer is checked in this order:
//   - the deadline (Page.Deadline): a walk still running at its deadline
//     fails (deadline);
//   - the answer itself, in the order of "Handler reason codes": a failed
//     exchange (its transport reason; a reason code outside the grammar is
//     bad-response); a pairing answer (its code, whatever the status); a
//     reason that is not a handler code of this rev (unknown-reason); the
//     status and the reason disagreeing (bad-status); then the handler row:
//     cursor-expired restarts, at most MaxWalkRestarts times, and the next
//     one fails the walk; every other handler code fails it;
//   - for a page: a refused page fails the walk with its code; the page
//     ceiling (too-large); the summed byte cap (too-large); the summed
//     count caps (too-many); the page cap, Limits.MaxPages (too-many); the
//     snapshot: a page with another snapshot than the first ends the walk
//     incomplete, before that page, which is never used; the body members
//     of the view, equal on every delivered page (bad-header); then `next`:
//     one that repeats a cursor of the same attempt fails the walk
//     (cursor-repeated).
//
// The walk is complete only when every page carried the same snapshot and
// `complete: true`; it ends at the first page without `next`. Delivered
// says how many pages of the last attempt it delivers.
type Walk struct {
	lim       Limits
	restarts  int
	bytes     int
	ents      int
	edges     int
	items     int
	events    int
	pages     int
	delivered int
	snapshot  string
	members   string
	partial   bool
	// cursors holds the `next` values of this attempt's pages (at most
	// MaxPages, each a token of at most 64 bytes).
	cursors  map[string]bool
	end      *Step
	deadline time.Duration
	start    time.Time
	begun    bool
}

// NewWalk starts a walk of view under lim (zero fields take DefaultLimits),
// with the view's default deadline (WalkDeadline).
func NewWalk(view string, lim Limits) *Walk {
	return &Walk{lim: lim.withDefaults(view), deadline: WalkDeadline(view)}
}

// Restarts returns how often the walk has started again.
func (w *Walk) Restarts() int { return w.restarts }

// SetDeadline sets a longer deadline, as a reader's admin may; a shorter
// one than the view's default is ignored.
func (w *Walk) SetDeadline(d time.Duration) {
	if d > w.deadline {
		w.deadline = d
	}
}

// Deadline returns the walk's deadline.
func (w *Walk) Deadline() time.Duration { return w.deadline }

// Begin records the walk's start: the moment it sends its first request,
// which a reader sends only once its request limit allows it. That moment
// is the walk's fetch start for the stale rules, and the deadline runs from
// it; a wait before it does not count, and every wait after it does. Only
// the first call counts: a restart does not extend the deadline.
func (w *Walk) Begin(now time.Time) {
	if !w.begun {
		w.start, w.begun = now, true
	}
}

// Start returns the walk's start (Begin), or the zero time before it.
func (w *Walk) Start() time.Time { return w.start }

// Expired reports whether the walk's deadline has passed at now. A reader
// checks it before each request and when each answer arrives; once it is
// true, it ends the walk with Add(Page{Deadline: true}).
func (w *Walk) Expired(now time.Time) bool {
	return w.begun && !now.Before(w.start.Add(w.deadline))
}

// Delivered returns how many pages of the last attempt the walk delivers,
// in page order: every page of a complete walk or of one that ended
// page-incomplete, and the pages before the first page with another
// snapshot of one that ended snapshot-changed. It is 0 for a failed walk,
// which delivers nothing, and for a walk that has not ended.
func (w *Walk) Delivered() int {
	if w.end == nil || w.end.Outcome == WalkFailed {
		return 0
	}
	return w.delivered
}

// AddAt records one answer of a real exchange that arrived at now, and
// returns the next step. It is Add with the walk's own checks of what a
// real exchange always carries, so a caller that forgets to record them
// fails closed: a walk not begun (Begin) has no deadline to measure and
// fails (deadline); a walk whose deadline has passed at now fails
// (deadline), whatever the page says; and a Status of 0, which no signed
// answer carries, reads as a status that disagrees with the reason
// (bad-status) wherever the status is checked. Add, which takes Deadline
// and Status as recorded and reads Status 0 as the row's status, is the
// form the vectors use.
func (w *Walk) AddAt(now time.Time, p Page) Step {
	if w.end != nil {
		return *w.end
	}
	if !w.begun || w.Expired(now) {
		p.Deadline = true
	}
	if p.Status == 0 {
		p.Status = -1
	}
	return w.Add(p)
}

// Add records one answer and returns the next step. After the walk has
// ended, Add returns the final step again. A reader that serves real
// exchanges uses AddAt.
func (w *Walk) Add(p Page) Step {
	if w.end != nil {
		return *w.end
	}
	if p.Deadline {
		return w.finish(WalkFailed, WalkReasonDeadline)
	}
	// (1) The exchange. A reason code outside the grammar fails the
	// pairing spec's consumer checks.
	if p.Transport != "" {
		switch p.Transport {
		case WalkReasonRedirect, WalkReasonUnsigned, WalkReasonBadResponse, WalkReasonTimeout:
			return w.finish(WalkFailed, p.Transport)
		}
		return w.finish(WalkFailed, WalkReasonBadResponse)
	}
	code := string(p.Handler)
	if !ValidReasonCode(code) {
		return w.finish(WalkFailed, WalkReasonBadResponse)
	}
	// (2) A pairing answer, whatever its status.
	if IsPairingAnswer(code) {
		return w.finish(WalkFailed, code)
	}
	// (3) A reason that is not a handler code of this rev, whatever its
	// status.
	h, known := ParseHandlerCode(code)
	if code != "" && !known {
		return w.finish(WalkFailed, WalkReasonUnknownReason)
	}
	// (4) The signed status and the reason agree.
	want := 200
	if code != "" {
		want = h.Status()
	}
	if p.Status != 0 && p.Status != want {
		return w.finish(WalkFailed, WalkReasonBadStatus)
	}
	// (5) The handler row.
	if h == HandlerCursorExpired {
		if w.restarts >= MaxWalkRestarts {
			return w.finish(WalkFailed, string(HandlerCursorExpired))
		}
		w.restarts++
		w.reset()
		return Step{Restart: true}
	}
	if code != "" {
		return w.finish(WalkFailed, code)
	}
	// A view page.
	if p.Refusal != "" {
		if _, ok := refusals[p.Refusal]; !ok {
			return w.finish(WalkFailed, string(RefuseNotJSON))
		}
		return w.finish(WalkFailed, string(p.Refusal))
	}
	if p.Bytes > w.lim.MaxPageBytes {
		return w.finish(WalkFailed, string(RefuseTooLarge))
	}
	w.bytes += p.Bytes
	w.ents += p.Entities
	w.edges += p.Edges
	w.items += p.Items
	w.events += p.Events
	if w.bytes > w.lim.MaxBytes {
		return w.finish(WalkFailed, string(RefuseTooLarge))
	}
	if w.ents > w.lim.MaxEntities || w.edges > w.lim.MaxEdges || w.items > w.lim.MaxItems || w.events > w.lim.MaxEvents {
		return w.finish(WalkFailed, string(RefuseTooMany))
	}
	w.pages++
	if w.pages > w.lim.MaxPages() {
		return w.finish(WalkFailed, string(RefuseTooMany))
	}
	if w.pages == 1 {
		w.snapshot, w.members = p.Snapshot, p.Members
	} else if p.Snapshot != w.snapshot {
		return w.finish(WalkIncomplete, WalkReasonSnapshotChanged)
	} else if p.Members != w.members {
		return w.finish(WalkFailed, string(RefuseBadHeader))
	}
	w.delivered++
	if !p.Complete {
		w.partial = true
	}
	if p.Next != "" {
		if w.cursors[p.Next] {
			return w.finish(WalkFailed, WalkReasonCursorRepeated)
		}
		if w.cursors == nil {
			w.cursors = map[string]bool{}
		}
		w.cursors[p.Next] = true
		return Step{Cursor: p.Next}
	}
	if w.partial {
		return w.finish(WalkIncomplete, WalkReasonPageIncomplete)
	}
	return w.finish(WalkComplete, "")
}

func (w *Walk) reset() {
	w.bytes, w.ents, w.edges, w.items, w.events, w.pages, w.delivered = 0, 0, 0, 0, 0, 0, 0
	w.snapshot, w.members, w.partial, w.cursors = "", "", false, nil
}

func (w *Walk) finish(o WalkOutcome, reason string) Step {
	s := Step{Done: true, Outcome: o, Reason: reason}
	w.end = &s
	return s
}
