package graph

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// OutcomeKind is how one fetch of one scope ended (design 6.1).
type OutcomeKind uint8

// Outcomes.
const (
	outcomeNone OutcomeKind = iota
	// OutcomeComplete: every list answered, nothing truncated.
	OutcomeComplete
	// OutcomeIncomplete: the source or connector says partial, a peer sent
	// complete:false, the guard reclassified a complete fetch, or the
	// scope's clock went backwards.
	OutcomeIncomplete
	// OutcomePartial: the A8b node-status poll; only Asked was asked.
	OutcomePartial
	// OutcomeFailed: transport, auth, timeout, decode refusal, size cap,
	// contract mismatch, unreachable, frozen or changed peer key, or
	// over-limit; Asked set means failed(asked).
	OutcomeFailed
	// OutcomeRevoked: the pair was revoked (peer scopes).
	OutcomeRevoked
	// OutcomeRemoved: the admin removed the source (own scopes).
	OutcomeRemoved
)

var outcomeNames = [...]string{"", "complete", "incomplete", "partial", "failed", "revoked", "removed"}

// String names the outcome as the stale vectors do.
func (k OutcomeKind) String() string {
	if int(k) < len(outcomeNames) {
		return outcomeNames[k]
	}
	return ""
}

// ParseOutcomeKind reads an outcome name.
func ParseOutcomeKind(s string) (OutcomeKind, bool) {
	for i := 1; i < len(outcomeNames); i++ {
		if outcomeNames[i] == s {
			return OutcomeKind(i), true
		}
	}
	return outcomeNone, false
}

// Outcome is one fetch's result.
type Outcome struct {
	Kind OutcomeKind
	// Asked lists the source native keys asked, for a partial poll or a
	// failed(asked) poll. A failed outcome without Asked failed for all.
	Asked []string
	// Reason is a code (such as over-limit), never free text.
	Reason string
}

// Stale-rule constants (design 6.2, 6.3; documented defaults except the
// tombstone, which is a contract value).
const (
	// MissFloor is the least time between the two deciding complete misses.
	MissFloor = 60
	// TombstoneKeep is how long a tombstone stays before the purge.
	TombstoneKeep = 7 * 24 * 3600
	// GuardMin is the least number of items a complete fetch must move
	// toward Missing for the guard to trip.
	GuardMin = 5
)

// Item journal codes (design 5.3). Staleness is journaled per scope, never
// per item.
const (
	CodeAppeared    = "inventory.appeared"
	CodeReturned    = "inventory.returned"
	CodeDisappeared = "inventory.disappeared"
	CodePurged      = "inventory.purged"
	CodeLinkRemoved = "link.removed"
)

// Scope journal codes (design 5.3).
const (
	CodeSourceStale      = "source.stale"
	CodeSourceFresh      = "source.fresh"
	CodeSourceIncomplete = "source.incomplete"
	CodeSourceSuspect    = "source.suspect"
	CodeSourceOverLimit  = "source.over-limit"
	CodeSourceRevoked    = "source.revoked"
	CodeSourceRemoved    = "source.removed"
	// CodeSourceClockBack is raised when a full fetch (not a poll) started
	// before its scope's clock floor, the latest start of a full fetch; a
	// complete one is then applied as incomplete (Needs you: "the clock
	// went backwards").
	CodeSourceClockBack = "source.clock-back"
)

// Transition is one item's change in an ingest.
type Transition struct {
	// Native is the facet native key.
	Native string
	From   ItemState
	// To is the new state; Purged means the item left the section.
	To     ItemState
	New    bool
	Purged bool
	// Code is the item journal code, or "" for a move that is journaled
	// per scope (Live to Stale, to Missing).
	Code string
	// EdgesRemoved counts the item's edges removed with a tombstone.
	EdgesRemoved int
}

// IngestInput is one commit of one scope's fetch.
type IngestInput struct {
	// Prev is the scope's section before the fetch; nil for a new scope.
	Prev *Section
	// Scope names the scope when Prev and Batch are both nil.
	Scope Scope
	// Batch holds what the fetch read; nil reads as empty (an empty 200).
	Batch   *Batch
	Outcome Outcome
	// T is the fetch's start on Atlas's clock.
	T contract.Time
	// AcceptDrop says an accept-drop decision is pending for the scope: a
	// complete fetch passes the guard and uses it up.
	AcceptDrop bool
}

// IngestResult is the new section and what changed.
type IngestResult struct {
	Section *Section
	// Applied is the outcome as processed: a guard trip or a clock that went
	// backwards turns complete into incomplete, an over-limit batch turns
	// into failed.
	Applied     OutcomeKind
	Transitions []Transition
	// Codes are the scope journal codes, in order.
	Codes []string
	// AcceptDropUsed says the pending accept-drop was consumed.
	AcceptDropUsed bool
	// Refused is the batch's refusal counts.
	Refused map[string]int
}

// Ingest errors; they carry no input.
var (
	ErrIngestScope   = errors.New("graph: ingest scope mismatch")
	ErrIngestTime    = errors.New("graph: ingest without a time")
	ErrIngestOutcome = errors.New("graph: bad outcome")
)

// Ingest applies one fetch outcome to a scope's section: the exact stale
// state machine of design 6.2 to 6.4 with the review's fixes (H1 guard over
// Live plus Stale with a sticky suspect state over the recorded population,
// D6 edges kept on incomplete sightings, CONS-5 partial sightings leave
// edges alone, SECU-5/CONS-4 the clock compared per scope, SECU-3 a strong
// uid change starts a new instance, and the old instance then follows the
// ordinary rules, guard included). It never changes its input. It runs in
// O(n log n) in the section and batch sizes, the edges of one item
// included (A1K-GRA-4).
//
// A refusal is never read as an absence (A1K-GRA-5): a facet the batch
// refused after reading its native key counts as sighted for the stale
// rules (its item does not go missing; a complete fetch marks it stale,
// and the refusal stays counted in Refused), and a complete fetch whose
// batch refused a facet before its key could be read is applied as
// incomplete, so no item goes missing in it. Nor does an edge to it
// (R1112-N-3): a complete sighting keeps, marked stale, an item's previous
// edge to an instance the batch holds, as an incomplete one keeps every
// previous edge.
//
// A tombstone keeps only what it is read for (R1112-N-1, Item.trimmed):
// tombstoning drops an item's label, attributes, edges and every claim but
// its strong uids, so a revocation or a removal never makes a section
// larger but by the times it sets (gone, and stale_since on an item that
// was Live).
//
// A scope's tombstones have a cap of their own, equal to its facet cap
// (A1K-GRA-1): when an outcome would leave more, the oldest (by tombstone
// time, then native key) are purged early, before TombstoneKeep; nothing
// is refused for it. The cap shrinks while the other items exceed the facet
// cap (the fetch an accept-drop lets through), so tombstones never take a
// section past twice its facet cap; under a cap lowered since, the other
// items alone may exceed that, and then no tombstone is kept. An item
// purged early leaves a stub (R1112-N-2, Stub) until TombstoneKeep after its
// tombstone time, at most the facet cap of them, oldest first, in an own
// scope whose source type has a strong uid field (keepsStubs, R13C-E-1: in
// any other scope, every peer scope included, a stub could never change
// where a reading lands, so none is made and one read back goes): pickAll
// counts it as a Tombstoned instance, so a reading of its native key with a
// disjoint strong uid still starts a new instance (SECU-3), and one whose
// uids agree appears again on its facet key (inventory.appeared) rather
// than returning; its entity's ID is the assignment's to give, as for any
// item.
//
// A scope's section is capped as its batch is (A1S-1): an outcome that
// would leave more items that are not Tombstoned (Live, Stale and Missing:
// what a build reads), or more edges on them, than the scope's batch caps,
// and more than the section held before, is refused whole as a failed
// outcome with reason over-limit (CONS-9: never "keep the first N"). Items
// absent from an incomplete fetch, or from a complete one the guard
// reclassifies, stay; without this cap a source that rotates its native
// keys grows its section without bound, and one peer could fill the peer
// budget every other peer shares. The one exception is the complete fetch
// an accept-drop lets through (the admin's single-use act): it only moves
// the old items toward deletion, so it may leave up to twice the cap until
// the next complete fetch, at least 60 s later, tombstones them; otherwise a
// source that replaced most of its items at once could never pass. Above
// twice the cap it is refused as over-limit like any other (A1V-6), and
// the accept-drop stays pending: two accept-drops within 60 s never reach
// three times the cap. A partial poll refused as over-limit stays a poll
// (A1V-7, A1W-1): failed with the items it asked for, none when it asked
// for none, so only they go stale and the floor stays put.
//
// A poll (partial, or failed with Asked) that started before the scope's
// clock floor, the latest start of a full fetch, carries nothing newer
// than that fetch: it changes no item and no scope state or timestamp,
// its failure is not counted, and it raises no code but source.over-limit
// for a refused batch. And an item is never stale since before it was
// last seen: a fetch that started before a poll saw an item stamps the
// item's stale_since with that sighting, not with its own start.
func Ingest(in IngestInput) (IngestResult, error) { return ingest(in, false) }

// ingest is Ingest. fullTombs keeps every field of a tombstone but its
// edges, as before R1112-N-1: only the equivalence test sets it, to show
// that nothing reads what a trimmed tombstone drops.
func ingest(in IngestInput, fullTombs bool) (IngestResult, error) {
	if in.T.IsZero() {
		return IngestResult{}, ErrIngestTime
	}
	scope := in.Scope
	if in.Prev != nil {
		scope = in.Prev.Scope
	}
	if in.Batch != nil {
		if in.Prev != nil && in.Batch.scope.String() != in.Prev.Scope.String() {
			return IngestResult{}, ErrIngestScope
		}
		scope = in.Batch.scope
	}
	if scope.IsZero() || scope.class == ClassDeclared {
		return IngestResult{}, ErrIngestScope
	}
	if in.Outcome.Kind < OutcomeComplete || in.Outcome.Kind > OutcomeRemoved {
		return IngestResult{}, ErrIngestOutcome
	}
	if (in.Outcome.Kind == OutcomeRevoked && scope.class != ClassPeer) ||
		(in.Outcome.Kind == OutcomeRemoved && scope.class != ClassOwn) {
		return IngestResult{}, ErrIngestOutcome
	}
	overLimit := in.Batch != nil && in.Batch.overLimit && in.Outcome.Kind <= OutcomePartial
	res := ingestOnce(in, scope, overLimit, fullTombs)
	factor := 1
	if res.AcceptDropUsed {
		factor = 2
	}
	if !overLimit && (res.Applied == OutcomeComplete || res.Applied == OutcomeIncomplete) &&
		sectionOverCap(scope, in.Prev, res.Section, factor) {
		res = ingestOnce(in, scope, true, fullTombs)
	}
	return res, nil
}

// sectionLoad counts what a section brings into a build: its items that
// are not Tombstoned, and the edges they list.
func sectionLoad(s *Section) (facets, edges int) {
	if s == nil {
		return 0, 0
	}
	for i := range s.Items {
		if it := &s.Items[i]; it.State() != StateTombstoned {
			facets++
			edges += len(it.Edges)
		}
	}
	return facets, edges
}

// sectionOverCap reports whether next grew past factor times the scope's
// batch caps (A1S-1; factor 2 for the fetch an accept-drop lets through,
// A1V-6): more facets or edges than that, and more than prev held. A
// section already over a cap (a cap lowered since) may still shrink.
func sectionOverCap(scope Scope, prev, next *Section, factor int) bool {
	pf, pe := sectionLoad(prev)
	nf, ne := sectionLoad(next)
	over := func(n, before, limit int) bool { return limit > 0 && n > factor*limit && n > before }
	return over(nf, pf, scope.maxFacets()) || over(ne, pe, scope.maxEdges())
}

// ingestOnce runs one outcome on a copy of in.Prev; refuse turns it into a
// failed outcome with reason over-limit.
func ingestOnce(in IngestInput, scope Scope, refuse, fullTombs bool) IngestResult {
	var sec *Section
	if in.Prev != nil {
		sec = in.Prev.clone()
	} else {
		sec = &Section{Scope: scope}
	}
	ing := &ingester{sec: sec, t: in.T, res: IngestResult{Section: sec}, fullTombs: fullTombs}
	var items []Item
	blind := false
	if in.Batch != nil {
		items = in.Batch.items()
		ing.res.Refused = in.Batch.Refused()
		ing.held, ing.heldEdges, blind = in.Batch.held, in.Batch.heldEdges, in.Batch.blind > 0
	}
	o := in.Outcome
	// A poll is a partial outcome, or a failed one with Asked. A refused
	// partial poll stays a poll: failed with the items it asked for, none
	// when it asked for none, never a failed full fetch (A1W-1).
	poll := o.Kind == OutcomePartial || o.Kind == OutcomeFailed && len(o.Asked) > 0
	if refuse {
		o = Outcome{Kind: OutcomeFailed, Reason: "over-limit"}
		if poll {
			o.Asked = in.Outcome.Asked
		}
		ing.code(CodeSourceOverLimit)
	}
	clockBack := !sec.State.Floor.IsZero() && in.T.Before(sec.State.Floor)
	if poll && clockBack {
		// An older poll carries nothing newer than the full fetch that set
		// the floor: the section stays as it was, with no purge, so the
		// stubs a round-13 file holds in a scope that keeps none stay
		// until the next outcome or tick (R14R-code-5).
		ing.res.Applied = o.Kind
		return ing.res
	}
	if (clockBack || blind) && o.Kind == OutcomeComplete {
		// A clock that went backwards, or a facet refused before its key
		// could be read (A1K-GRA-5): nothing in this fetch may move an item
		// toward deletion.
		o.Kind = OutcomeIncomplete
	}
	// Purge first: a tombstone older than 7 days is gone before this
	// fetch's sightings, so a thing back on day 8 appears again (its ID is
	// re-derived) rather than returning.
	ing.purge()
	switch o.Kind {
	case OutcomeRevoked, OutcomeRemoved:
		ing.tombstoneAll(o.Kind)
	case OutcomeComplete:
		ing.pickAll(items, o)
		if ing.guard(in.AcceptDrop) {
			o.Kind = OutcomeIncomplete
			ing.pickAll(items, o)
		}
		ing.apply(items, o, false)
	default:
		ing.pickAll(items, o)
		ing.apply(items, o, poll)
	}
	ing.capTombs()
	ing.scopeState(o, clockBack, poll)
	ing.res.Applied = o.Kind
	sortItems(sec.Items)
	return ing.res
}

// Tick runs the purge on a section at t, the maximum committed T (the hourly
// tick, design 5.4): tombstones and stubs older than 7 days leave the
// section.
func Tick(prev *Section, t contract.Time) (*Section, []Transition) {
	sec := prev.clone()
	ing := &ingester{sec: sec, t: t}
	ing.purge()
	return sec, ing.res.Transitions
}

type ingester struct {
	sec *Section
	t   contract.Time
	res IngestResult
	// picks holds, per batch item, the section index of the instance it
	// lands on (pickNew: a new instance; pickNone: a poll with nothing to
	// land on), and next the instance number a new one of its base takes.
	picks []int
	next  []int
	// held is the batch's held native keys (base keys, A1K-GRA-5), and
	// holds the facet native keys of the instances they hold in a complete
	// fetch: for each, the newest that is not Tombstoned (a refused facet
	// never revives or starts one). A batch item that lands on one sights
	// it, which comes first.
	held  map[string]bool
	holds map[string]bool
	// heldEdges is the batch's held link triples, by source native key
	// (links refused after their triple was read): a sighted item's
	// previous edge of such a triple is kept, marked stale.
	heldEdges map[heldEdge]bool
	// fullTombs keeps a tombstone's fields (ingest).
	fullTombs bool
}

const (
	pickNew  = -1
	pickNone = -2
)

func (g *ingester) code(c string) { g.res.Codes = append(g.res.Codes, c) }

func (g *ingester) move(it *Item, from ItemState, code string, removed int) {
	g.res.Transitions = append(g.res.Transitions, Transition{Native: it.Native, From: from, To: it.State(),
		Code: code, EdgesRemoved: removed})
}

// pickAll decides, once per fetch, the instance each batch item lands on
// (SECU-3: a native key names one instance), from one index of the section
// by base key. A scan carries uids: an item lands on the newest instance of
// its base whose strong uids agree, one that is not Tombstoned first, else
// the newest agreeing Tombstoned one (a restored VM returns), else it
// starts a new instance with its own facet key (a reused VMID is another
// thing). An instance the item does not land on is simply not sighted, so
// it follows the ordinary rules for the outcome: an incomplete or partial
// fetch, or a clock that went backwards, never deletes it, and a swap of
// many uids at once trips the guard. A partial poll carries no uids: it
// lands on the newest instance that is not Tombstoned and never revives or
// starts one (A1G-9). Items a poll did not ask about land nowhere.
//
// A stub (R1112-N-2) is a Tombstoned instance that holds no item: its
// number counts toward the next instance's, and a scan whose uids agree
// with it lands on it as on a Tombstoned instance, newest first; landing
// on a stub starts a new item on the stub's facet key (pickNew, numbered
// as the stub), which apply then drops.
func (g *ingester) pickAll(items []Item, o Outcome) {
	byBase := make(map[string][]int, len(g.sec.Items))
	for i := range g.sec.Items {
		b := g.sec.Items[i].Base
		byBase[b] = append(byBase[b], i)
	}
	stubs := make(map[string][]int, len(g.sec.Stubs))
	for i := range g.sec.Stubs {
		b := g.sec.Stubs[i].Base
		stubs[b] = append(stubs[b], i)
	}
	asked := map[string]bool{}
	for _, a := range o.Asked {
		asked[a] = true
	}
	g.picks, g.next = make([]int, len(items)), make([]int, len(items))
	for k := range items {
		b := &items[k]
		best, last := pickNew, 0
		if o.Kind == OutcomePartial {
			best = pickNone
		}
		for _, i := range byBase[b.Base] {
			it := &g.sec.Items[i]
			n := instanceOf(it.Native)
			last = max(last, n)
			tomb := it.State() == StateTombstoned
			if o.Kind == OutcomePartial && tomb || o.Kind != OutcomePartial && uidChanged(it.Claims, b.Claims) {
				continue
			}
			if best < 0 {
				best = i
				continue
			}
			bt := g.sec.Items[best].State() == StateTombstoned
			if bt && !tomb || bt == tomb && n > instanceOf(g.sec.Items[best].Native) {
				best = i
			}
		}
		next, stub := last+1, 0
		for _, i := range stubs[b.Base] {
			st := &g.sec.Stubs[i]
			n := instanceOf(st.Native)
			next = max(next, n+1)
			if o.Kind != OutcomePartial && n > stub && !uidChanged(st.UIDs, b.Claims) {
				stub = n
			}
		}
		if stub > 0 && (best < 0 || g.sec.Items[best].State() == StateTombstoned && stub > instanceOf(g.sec.Items[best].Native)) {
			best, next = pickNew, stub
		}
		if o.Kind == OutcomePartial && !asked[b.Base] {
			best = pickNone
		}
		g.picks[k], g.next[k] = best, next
	}
	g.holds = nil
	if o.Kind != OutcomeComplete && o.Kind != OutcomeIncomplete || len(g.held) == 0 {
		return
	}
	g.holds = map[string]bool{}
	for k := range g.held {
		best := -1
		for _, i := range byBase[k] {
			it := &g.sec.Items[i]
			if it.State() != StateTombstoned && (best < 0 || instanceOf(it.Native) > instanceOf(g.sec.Items[best].Native)) {
				best = i
			}
		}
		if best >= 0 {
			g.holds[g.sec.Items[best].Native] = true
		}
	}
}

// guard is the mass-disappearance guard (design 6.3 with H1). The
// population is every Live or Stale item; a complete fetch trips the guard
// when it would move more than half of them, and at least GuardMin, toward
// Missing (an item counts as moving unless the fetch lands on that very
// instance, so a mass uid swap trips it too). When it trips, the scope turns
// suspect and records its population (the facet native keys). While the
// scope is suspect, every complete fetch trips it until one lands on at
// least half of that recorded population (and passes the ordinary test),
// or accept-drop is used: items first seen while suspect never count
// toward the recorded population, so a source that answers with other
// things cannot clear it (A1G-4). An item a held refusal holds
// (A1K-GRA-5) is not moving, and does not count as landed either: a
// refusal holds an item, but it is no sign that the item is back. It
// reports whether the fetch is reclassified as incomplete.
func (g *ingester) guard(acceptDrop bool) bool {
	st := &g.sec.State
	if acceptDrop {
		g.res.AcceptDropUsed = true
		st.Suspect, st.SuspectSet = false, nil
		return false
	}
	landed := make(map[int]bool, len(g.picks))
	for _, i := range g.picks {
		if i >= 0 {
			landed[i] = true
		}
	}
	pop, moving := 0, 0
	var population []string
	for i := range g.sec.Items {
		it := &g.sec.Items[i]
		if s := it.State(); s == StateLive || s == StateStale {
			pop++
			population = append(population, it.Native)
			if !landed[i] && !g.holds[it.Native] {
				moving++
			}
		}
	}
	trip := 2*moving > pop && moving >= GuardMin
	if st.Suspect {
		returned := 0
		for i := range landed {
			if _, ok := slices.BinarySearch(st.SuspectSet, g.sec.Items[i].Native); ok {
				returned++
			}
		}
		if 2*returned < len(st.SuspectSet) {
			trip = true
		}
	}
	if !trip {
		st.Suspect, st.SuspectSet = false, nil
		return false
	}
	if !st.Suspect {
		slices.Sort(population)
		st.Suspect, st.SuspectSet = true, population
		g.code(CodeSourceSuspect)
	}
	return true
}

// apply runs the item rows of design 6.2 for a complete, incomplete,
// partial or failed outcome, with the picks of pickAll. A failed poll
// moves only the items it asked for; a failed full fetch moves every live
// item.
func (g *ingester) apply(items []Item, o Outcome, poll bool) {
	asked := map[string]bool{}
	for _, a := range o.Asked {
		asked[a] = true
	}
	sighted := map[string]bool{} // facet native keys seen now
	base := map[string]string{}  // base -> facet native of the sighted instance
	var newEdges []*Item
	if o.Kind == OutcomeComplete || o.Kind == OutcomeIncomplete || o.Kind == OutcomePartial {
		for k := range items {
			b := &items[k]
			n := g.sight(b, o.Kind, g.picks[k], g.next[k])
			if n == "" {
				continue
			}
			sighted[n] = true
			base[b.Base] = n
			if o.Kind != OutcomePartial {
				newEdges = append(newEdges, b)
			}
		}
	}
	// New instances were appended: sort once, then index by native key.
	sortItems(g.sec.Items)
	at := make(map[string]int, len(g.sec.Items))
	for i := range g.sec.Items {
		at[g.sec.Items[i].Native] = i
	}
	// A stub a sighting landed on is an item again (R1112-N-2).
	if len(g.sec.Stubs) > 0 {
		g.setStubs(slices.DeleteFunc(g.sec.Stubs, func(st Stub) bool { _, ok := at[st.Native]; return ok }))
	}
	// Map the new edges' targets (source keys) to facet natives, then set
	// each sighted item's edges by the outcome's rule.
	for _, b := range newEdges {
		it := &g.sec.Items[at[base[b.Base]]]
		for j := range it.Claims {
			if n := it.Claims[j].Net; n != "" {
				it.Claims[j].Net = base[n] // "" when the network was not kept
			}
		}
		it.Claims = mergeClaims(it.Claims)
		var fresh []ItemEdge
		for _, e := range b.Edges {
			to, ok := base[e.To]
			if !ok {
				continue
			}
			e.To = to
			e.Seen, e.StaleSince = g.t, contract.Time{}
			fresh = append(fresh, e)
		}
		from := b.Base
		dropped := func(e ItemEdge) bool {
			return g.heldEdges[heldEdge{from: from, to: baseKey(e.To), rel: e.Rel}]
		}
		it.Edges = mergeEdges(it.Edges, fresh, o.Kind, it.Unread, g.holds, dropped, g.t)
	}
	for i := range g.sec.Items {
		it := &g.sec.Items[i]
		if sighted[it.Native] {
			continue
		}
		from := it.State()
		switch o.Kind {
		case OutcomeComplete:
			if g.holds[it.Native] {
				// Refused with its key read (A1K-GRA-5): sighted for the
				// stale rules, so it never goes missing; nothing was read,
				// so it is stale.
				switch from {
				case StateLive:
					it.StaleSince = g.staleAt(it)
					g.move(it, from, "", 0)
				case StateMissing:
					it.MissedAt = contract.Time{}
					g.move(it, from, "", 0)
				}
				continue
			}
			switch from {
			case StateLive:
				it.MissedAt, it.StaleSince = g.t, g.staleAt(it)
				g.move(it, from, "", 0)
			case StateStale:
				it.MissedAt = g.t
				g.move(it, from, "", 0)
			case StateMissing:
				if g.t.Unix() >= it.MissedAt.Unix()+MissFloor {
					g.tombstone(it, CodeDisappeared)
				}
			}
		case OutcomeIncomplete:
			switch {
			case from == StateLive:
				it.StaleSince = g.staleAt(it)
				g.move(it, from, "", 0)
			case from == StateMissing && g.holds[it.Native]:
				// A readable drop is a sighting in any fetch that did not
				// fail ("Object drops"): the miss is reset, the item stale.
				it.MissedAt = contract.Time{}
				g.move(it, from, "", 0)
			}
		case OutcomePartial:
			if from == StateLive && asked[it.Base] {
				it.StaleSince = g.staleAt(it)
				g.move(it, from, "", 0)
			}
		case OutcomeFailed:
			if from == StateLive && (!poll || asked[it.Base]) {
				it.StaleSince = g.staleAt(it)
				g.move(it, from, "", 0)
			}
		}
	}
}

// staleAt is the stale_since an item that stops being Live takes now: the
// fetch's start, or the item's seen when a poll saw it after this fetch
// started (a full fetch racing a newer poll, or a clock that went
// backwards). An item is never stale since before it was last seen.
func (g *ingester) staleAt(it *Item) contract.Time {
	if it.Seen.After(g.t) {
		return it.Seen
	}
	return g.t
}

// sight records a sighting of b on the instance pickAll chose (cur, or a
// new instance numbered next) and returns its facet native key, or "" for
// a poll with nothing to land on. A new instance is appended unsorted;
// apply sorts once.
func (g *ingester) sight(b *Item, kind OutcomeKind, cur, next int) string {
	if cur == pickNone {
		return ""
	}
	if cur == pickNew {
		it := b.clone()
		it.Native = instanceNative(b.Base, next)
		it.Edges = nil
		it.Seen = g.t
		g.sec.Items = append(g.sec.Items, it)
		g.res.Transitions = append(g.res.Transitions, Transition{Native: it.Native, From: StateLive, To: StateLive,
			New: true, Code: CodeAppeared})
		return it.Native
	}
	it := &g.sec.Items[cur]
	from := it.State()
	if kind == OutcomePartial {
		if b.HasStatus {
			it.Status, it.HasStatus = b.Status, true
		}
		if from != StateLive {
			// The poll read no edge (CONS-5): an edge that was stale through
			// its item stays stale, from the item's stale_since, until a full
			// fetch reads it again (A1M-1). Otherwise the poll would make
			// edges nothing has re-read fresh and holdable.
			since := it.StaleSince
			if since.IsZero() {
				since = g.t
			}
			for j := range it.Edges {
				if it.Edges[j].StaleSince.IsZero() {
					it.Edges[j].StaleSince = since
				}
			}
		}
	} else {
		it.Kind, it.Form, it.Ref = b.Kind, b.Form, b.Ref
		it.Label, it.LabelFlags = b.Label, b.LabelFlags
		it.Attrs, it.Status, it.HasStatus = b.clone().Attrs, b.Status, b.HasStatus
		it.Claims, it.KeyFlood = slices.Clone(b.Claims), b.KeyFlood
		it.Unread = slices.Clone(b.Unread)
	}
	// seen never goes back: a full scan that started before a poll and
	// commits after it keeps the poll's time (A1M-2).
	if g.t.After(it.Seen) {
		it.Seen = g.t
	}
	it.StaleSince, it.MissedAt, it.Gone = contract.Time{}, contract.Time{}, contract.Time{}
	switch from {
	case StateTombstoned:
		g.move(it, from, CodeReturned, 0)
	case StateLive:
	default:
		g.move(it, from, "", 0)
	}
	return it.Native
}

// uidChanged reports whether the new reading's strong uids of some type
// (in claims b) share no value with the old reading's strong uids of that
// type (in claims old: an item's, or a stub's).
func uidChanged(old, b []Claim) bool {
	byType := func(cs []Claim) map[string][]string {
		m := map[string][]string{}
		for _, c := range cs {
			if c.Class == ClassUID && c.Strength == Strong {
				m[uidType(c.Value)] = append(m[uidType(c.Value)], c.Value)
			}
		}
		return m
	}
	o, n := byType(old), byType(b)
	for t, nv := range n {
		ov, ok := o[t]
		if !ok {
			continue
		}
		shared := false
		for _, v := range nv {
			if slices.Contains(ov, v) {
				shared = true
			}
		}
		if !shared {
			return true
		}
	}
	return false
}

// mergeEdges is the edge rule of a sighting: complete replaces the item's
// edges by the new set, except relations in unread, edges to a facet the
// batch holds (held, by facet native key: refused after its key was read,
// R1112-N-3), and edges whose own link the batch refused after reading its
// triple (dropped: a readable dropped edge, set 2 "Object drops"), whose
// previous edges are kept and marked stale; incomplete keeps every previous
// edge missing from the new set, marked stale (D6).
// Edges already stale keep their stale_since. It merges the two lists, each
// sorted by (rel, to), in one pass (A1K-GRA-4): fresh is sorted here (its
// targets were remapped to facet native keys), and prev only when it is
// not already.
func mergeEdges(prev, fresh []ItemEdge, kind OutcomeKind, unread []contract.Rel, held map[string]bool,
	dropped func(ItemEdge) bool, t contract.Time) []ItemEdge {
	fs := slices.Clone(fresh)
	sortEdges(fs)
	ps := prev
	if !slices.IsSortedFunc(ps, compareEdge) {
		ps = slices.Clone(prev)
		sortEdges(ps)
	}
	var out []ItemEdge
	j := 0
	for _, e := range ps {
		for j < len(fs) && compareEdge(fs[j], e) < 0 {
			out = append(out, fs[j])
			j++
		}
		if j < len(fs) && compareEdge(fs[j], e) == 0 {
			continue // read again: the fresh copy replaces it
		}
		if kind == OutcomeIncomplete || slices.Contains(unread, e.Rel) || held[e.To] || dropped != nil && dropped(e) {
			if e.StaleSince.IsZero() {
				e.StaleSince = t
			}
			out = append(out, e)
		}
	}
	return append(out, fs[j:]...)
}

// tombstone moves an item to Tombstoned: out of the live graph, its edges
// removed, and trimmed to what a tombstone keeps (R1112-N-1).
func (g *ingester) tombstone(it *Item, code string) {
	from := it.State()
	n := len(it.Edges)
	it.Gone = g.t
	if it.StaleSince.IsZero() {
		it.StaleSince = g.staleAt(it)
	}
	it.Edges = nil
	if !g.fullTombs {
		*it = it.trimmed()
	}
	g.move(it, from, code, n)
}

// tombstoneAll tombstones every item at once (revocation or removal).
func (g *ingester) tombstoneAll(k OutcomeKind) {
	for i := range g.sec.Items {
		if it := &g.sec.Items[i]; it.State() != StateTombstoned {
			g.tombstone(it, "")
		}
	}
	if k == OutcomeRevoked {
		g.code(CodeSourceRevoked)
	} else {
		g.code(CodeSourceRemoved)
	}
}

// capTombs purges the oldest tombstones early (A1K-GRA-1): a scope keeps
// at most its facet cap of them, and fewer while its other items exceed
// that cap (the fetch an accept-drop lets through, or a cap lowered since),
// so tombstones never take the section past twice its facet cap (the other
// items alone may, under a lowered cap: then none is kept). Oldest means by
// tombstone time, then native key. A scope without a facet cap keeps every
// tombstone until the age purge. Each tombstone it purges leaves a stub
// (R1112-N-2) in a scope that keeps stubs (keepsStubs), and the scope keeps
// at most its facet cap of stubs, the oldest (by tombstone time, then
// native key) going first.
func (g *ingester) capTombs() {
	limit := g.sec.Scope.maxFacets()
	if limit <= 0 {
		return
	}
	defer g.capStubs(limit)
	stubs := g.sec.Scope.keepsStubs()
	var tombs []int
	for i := range g.sec.Items {
		if g.sec.Items[i].State() == StateTombstoned {
			tombs = append(tombs, i)
		}
	}
	keep := max(0, min(limit, 2*limit-(len(g.sec.Items)-len(tombs))))
	if len(tombs) <= keep {
		return
	}
	slices.SortFunc(tombs, func(x, y int) int {
		a, b := &g.sec.Items[x], &g.sec.Items[y]
		return cmp.Or(cmp.Compare(a.Gone.Unix(), b.Gone.Unix()), strings.Compare(a.Native, b.Native))
	})
	early := make(map[int]bool, len(tombs)-keep)
	for _, i := range tombs[:len(tombs)-keep] {
		early[i] = true
	}
	kept := g.sec.Items[:0]
	for i, it := range g.sec.Items {
		if early[i] {
			g.res.Transitions = append(g.res.Transitions, Transition{Native: it.Native, From: StateTombstoned,
				To: StateTombstoned, Purged: true, Code: CodePurged})
			if stubs {
				g.sec.Stubs = append(g.sec.Stubs, it.stub())
			}
			continue
		}
		kept = append(kept, it)
	}
	g.sec.Items = kept
}

// capStubs keeps at most limit stubs, the newest by tombstone time, then
// native key (R1112-N-2), sorted by native key.
func (g *ingester) capStubs(limit int) {
	st := g.sec.Stubs
	if len(st) > limit {
		slices.SortFunc(st, func(a, b Stub) int {
			return cmp.Or(cmp.Compare(a.Gone.Unix(), b.Gone.Unix()), strings.Compare(a.Native, b.Native))
		})
		st = st[len(st)-limit:]
	}
	slices.SortFunc(st, func(a, b Stub) int { return strings.Compare(a.Native, b.Native) })
	g.setStubs(st)
}

// setStubs sets the section's stubs, nil when there are none (as a decoded
// section's).
func (g *ingester) setStubs(st []Stub) {
	if len(st) == 0 {
		st = nil
	}
	g.sec.Stubs = st
}

// purge removes tombstones and stubs older than TombstoneKeep, and every
// stub of a scope that keeps none (keepsStubs: one a section file of round
// 13 holds, R13C-E-1).
func (g *ingester) purge() {
	kept := g.sec.Items[:0]
	for _, it := range g.sec.Items {
		if it.State() == StateTombstoned && g.t.Unix() >= it.Gone.Unix()+TombstoneKeep {
			g.res.Transitions = append(g.res.Transitions, Transition{Native: it.Native, From: StateTombstoned,
				To: StateTombstoned, Purged: true, Code: CodePurged})
			continue
		}
		kept = append(kept, it)
	}
	g.sec.Items = kept
	if len(g.sec.Stubs) > 0 {
		keep := g.sec.Scope.keepsStubs()
		g.setStubs(slices.DeleteFunc(g.sec.Stubs, func(st Stub) bool { return !keep || g.t.Unix() >= st.Gone.Unix()+TombstoneKeep }))
	}
}

// scopeState updates the scope's fetch history (design 6.4). A partial
// poll never changes it (A1M-2), its clock floor included, and a failed
// poll (failed with Asked) does not move the floor either: the floor is the
// latest start of a full fetch, so a full scan that started before a poll
// and commits after it is no clock going backwards. Nor is a poll that
// started before the latest full fetch and commits after it (the same race
// the other way round, A1V-5): a poll never raises source.clock-back and
// leaves ClockBack as the last full fetch set it. A refused partial poll is
// a failed poll, whatever it asked for (A1W-1).
func (g *ingester) scopeState(o Outcome, clockBack, poll bool) {
	k := o.Kind
	st := &g.sec.State
	if k == OutcomePartial {
		return
	}
	if !poll {
		if st.Floor.IsZero() || g.t.After(st.Floor) {
			st.Floor = g.t
		}
		st.ClockBack = clockBack
		if clockBack {
			g.code(CodeSourceClockBack)
		}
	}
	st.LastTry = g.t
	st.Removed = k == OutcomeRevoked || k == OutcomeRemoved
	switch k {
	case OutcomeFailed:
		if st.Failures == 0 {
			st.FailingSince = g.t
		}
		st.Failures++
		if st.StaleSince.IsZero() {
			st.StaleSince = g.t
			g.code(CodeSourceStale)
		}
	case OutcomeIncomplete:
		st.LastOK = g.t
		st.Failures, st.FailingSince = 0, contract.Time{}
		g.code(CodeSourceIncomplete)
		if st.StaleSince.IsZero() {
			st.StaleSince = g.t
			g.code(CodeSourceStale)
		}
	case OutcomeComplete:
		st.LastOK, st.CompleteAt = g.t, g.t
		st.Failures, st.FailingSince = 0, contract.Time{}
		if !st.StaleSince.IsZero() {
			st.StaleSince = contract.Time{}
			g.code(CodeSourceFresh)
		}
	}
}

// baseKey returns a facet native key's base: the native key without the
// instance suffix (`#k`), which a source key never holds.
func baseKey(native string) string {
	if i := strings.IndexByte(native, '#'); i >= 0 {
		return native[:i]
	}
	return native
}
