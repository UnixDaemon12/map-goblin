package graph

import (
	"slices"
	"strconv"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// ItemState is an item's display state in its scope (design 6.2).
type ItemState uint8

// Item states. Purged items are gone from the section.
const (
	// StateLive: seen at the last fetch that could see it.
	StateLive ItemState = iota
	// StateStale: stale_since set, no miss counted.
	StateStale
	// StateMissing: one complete miss counted.
	StateMissing
	// StateTombstoned: two complete misses at least 60 s apart, or revoked or
	// removed; out of the live graph, kept for 7 days.
	StateTombstoned
)

var stateNames = [...]string{"live", "stale", "missing", "tombstoned"}

// String names the state as the stale vectors do.
func (s ItemState) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return ""
}

// Item is one facet of a scope with its lifecycle (design 4.1, 6.2): what
// the source said at its last sighting, its own edges, and the lifecycle
// times, all on Atlas's clock.
type Item struct {
	// Native is the facet's native key: the source's key (Base), plus
	// "#<n>" from the second instance on (SECU-3: a strong uid change under
	// one native key starts a new instance, so a reused VMID never inherits
	// the old machine's ID, history or decisions).
	Native string
	// Base is the source's native key.
	Base string
	Kind contract.Kind
	Form string
	// Ref marks a reference to something the source names but does not
	// describe: claims only, never a label, attributes or status.
	Ref bool
	// Label is cleaned (contract.Clean) and Atlas-internal: it never appears
	// in a contract shape, ID, event, metric or log line.
	Label      string
	LabelFlags contract.CleanFlags
	Attrs      map[string]string
	Status     contract.Status
	HasStatus  bool
	// Claims are canonical, de-duplicated and sorted (class, value, net).
	Claims []Claim
	// KeyFlood says the facet went over a claim cap and lost every key.
	KeyFlood bool
	// Edges are the edges this item lists (it is their `from`), sorted by
	// (rel, to); they follow its lifecycle.
	Edges []ItemEdge
	// Unread lists the relations the item could not read at its last
	// sighting; their previous edges were kept, marked stale.
	Unread []contract.Rel
	// Seen is the start of the last fetch that saw the item.
	Seen contract.Time
	// StaleSince is set while the item is Stale or Missing; never before
	// Seen (an item is never stale since before it was last seen).
	StaleSince contract.Time
	// MissedAt is the time of the counted complete miss.
	MissedAt contract.Time
	// Gone is the tombstone time. A Tombstoned item keeps only what
	// trimmed keeps (R1112-N-1).
	Gone contract.Time
}

// trimmed returns what a tombstone keeps of the item (R1112-N-1): its
// facet native key (with the instance number in it), its base key, kind
// and status, its strong uid claims and its lifecycle times. Those are all
// anything reads a Tombstoned item for: pickAll (base, instance, strong
// uids: SECU-3), the purge and capTombs (gone), a return (seen, which never
// goes back) and a reader of item states (state and effective status). It
// drops the label, attributes, edges, every other claim and the other
// flags: a return takes all of them from its sighting, and Build reads no
// Tombstoned item. So a tombstone never holds more than its item did but
// the times tombstoning sets (gone, and stale_since when the item was
// Live), and a section's tombstones stay small whatever their items held.
func (it *Item) trimmed() Item {
	return Item{Native: it.Native, Base: it.Base, Kind: it.Kind, Status: it.Status, HasStatus: it.HasStatus,
		Claims: strongUIDs(it.Claims), Seen: it.Seen, StaleSince: it.StaleSince, MissedAt: it.MissedAt, Gone: it.Gone}
}

// stub returns the stub a tombstone leaves when capTombs purges it before
// TombstoneKeep (R1112-N-2): the fields a stub shares with the tombstone,
// without its kind, status and times but the tombstone time.
func (it *Item) stub() Stub {
	return Stub{Native: it.Native, Base: it.Base, UIDs: strongUIDs(it.Claims), Gone: it.Gone}
}

// strongUIDs returns the strong uid claims of cs, in their order and
// without a net; nil when there are none. A uid's key never depends on a
// network (netScoped), and Batch never gives one a net; the item decoder
// reads one that has a net, but the stub decoder refuses it, so a stub or
// tombstone made from such an item must drop it, or a section file that
// reads back would be written as one that does not (R13R-graph-6).
func strongUIDs(cs []Claim) []Claim {
	var out []Claim
	for _, c := range cs {
		if c.Class == ClassUID && c.Strength == Strong {
			c.Net = ""
			out = append(out, c)
		}
	}
	return out
}

// Stub is what stays of an item capTombs purged before TombstoneKeep
// (R1112-N-2), until TombstoneKeep after its tombstone time: what instance
// picking and SECU-3 read, nothing else. It is a trimmed tombstone without
// its kind, status, seen, stale and miss times: the facet native key (the
// instance number is read from it), the base key, the strong uid claims and
// the tombstone time. pickAll counts a stub as a Tombstoned instance of its
// base that holds no item: a reading whose strong uids disagree with it
// starts a new instance numbered above it, so a reused native key never
// takes the purged item's facet key, nor with it the entity ID that key
// founded; a reading whose uids agree lands on its facet key as a new item
// (inventory.appeared, never returned), which replaces the stub. Only an
// own scope whose source type has a strong uid field keeps stubs
// (Scope.keepsStubs, R13C-E-1). A scope keeps at most its facet cap of
// stubs, the oldest (by tombstone time, then native key) going first; a
// stub that goes before TombstoneKeep ends that key's separation early.
// Stubs persist in the section file ("stubs"); a file without them reads
// as none.
type Stub struct {
	// Native is the purged item's facet native key, Base its source key.
	Native string
	Base   string
	// UIDs are the item's strong uid claims, sorted as its claims were;
	// nil when it had none.
	UIDs []Claim
	// Gone is the item's tombstone time.
	Gone contract.Time
}

// ItemEdge is one edge an item lists: a relation to another facet of the
// same scope.
type ItemEdge struct {
	Rel contract.Rel
	// To is the target's facet native key in the same scope.
	To     string
	Need   contract.Need
	Reason string
	// Claimed is a peer's own confidence, kept for display only: every peer
	// evidence item is stored inferred.
	Claimed    contract.Confidence
	HasClaimed bool
	Seen       contract.Time
	StaleSince contract.Time
}

// State returns the item's display state.
func (it *Item) State() ItemState {
	switch {
	case !it.Gone.IsZero():
		return StateTombstoned
	case !it.MissedAt.IsZero():
		return StateMissing
	case !it.StaleSince.IsZero():
		return StateStale
	}
	return StateLive
}

// EffectiveStatus is the status the item reads with: its own (unknown when
// it has none), at least unknown while it is not Live (design 4.6: missing
// data never improves anything).
func (it *Item) EffectiveStatus() contract.Status {
	s := contract.StatusUnknown
	if it.HasStatus {
		s = it.Status
	}
	if it.State() != StateLive {
		s = s.StaleAtLeast()
	}
	return s
}

// ScopeState is a scope's fetch history (design 6.4). A poll that started
// before Floor changes none of it (older polls carry nothing newer).
type ScopeState struct {
	// LastTry is the last fetch of any outcome but partial.
	LastTry contract.Time
	// LastOK is the last non-failed outcome.
	LastOK contract.Time
	// CompleteAt is the last complete fetch that passed the guard.
	CompleteAt contract.Time
	// StaleSince is set by the first failed or incomplete outcome after a
	// complete one, and cleared only by the next complete one.
	StaleSince contract.Time
	// Floor is the latest T of a full fetch this scope committed: its own
	// clock floor (SECU-5, CONS-4: a fetch is compared with its own scope
	// only). A poll, partial or failed(asked), never moves it (A1M-2).
	Floor contract.Time
	// Suspect is set by the mass-disappearance guard (6.3) and stays until a
	// complete fetch lands on at least half of SuspectSet and passes the
	// guard, or accept-drop is used. SuspectSet is the population recorded
	// when Suspect was set: the facet native keys of the Live and Stale
	// items then, sorted (A1G-4).
	Suspect    bool
	SuspectSet []string
	// Failures counts consecutive failed outcomes; FailingSince is the first
	// of them.
	Failures     int
	FailingSince contract.Time
	// ClockBack says the last full fetch started before Floor. A poll,
	// partial or failed(asked), never sets or clears it (A1V-5).
	ClockBack bool
	// Removed says the scope's last outcome was a removal or revocation:
	// once its tombstones are purged it holds nothing, and the store
	// releases it (A1Q-5).
	Removed bool
}

// Released reports whether a section can be released: removed or revoked,
// with every item and every stub purged.
func (s *Section) Released() bool { return s.State.Removed && len(s.Items) == 0 && len(s.Stubs) == 0 }

// Needs-you defaults (design 6.4, documented defaults).
const (
	NeedsYouFailures = 3
	NeedsYouAfter    = 15 * 60
)

// NeedsYou reports whether the scope's failures need the admin at t: 3
// consecutive failures or 15 minutes, whichever comes first; a suspect scope
// or a clock that went backwards always does.
func (s ScopeState) NeedsYou(t contract.Time) bool {
	if s.Suspect || s.ClockBack {
		return true
	}
	if s.Failures == 0 {
		return false
	}
	return s.Failures >= NeedsYouFailures || t.Unix()-s.FailingSince.Unix() >= NeedsYouAfter
}

// Section is one scope's last good items, their lifecycle and the scope's
// state: the input file of that scope and what Build reads.
type Section struct {
	Scope Scope
	// Items is sorted by Native.
	Items []Item
	// Stubs is the instance memory of items purged before TombstoneKeep
	// (R1112-N-2), sorted by Native; no stub shares its Native with an item.
	Stubs []Stub
	State ScopeState
}

// clone returns a deep copy of s (Ingest never changes its input).
func (s *Section) clone() *Section {
	c := &Section{Scope: s.Scope, State: s.State, Items: make([]Item, len(s.Items))}
	c.State.SuspectSet = slices.Clone(s.State.SuspectSet)
	for i := range s.Items {
		c.Items[i] = s.Items[i].clone()
	}
	if s.Stubs != nil {
		c.Stubs = make([]Stub, len(s.Stubs))
		for i, st := range s.Stubs {
			st.UIDs = slices.Clone(st.UIDs)
			c.Stubs[i] = st
		}
	}
	return c
}

func (it Item) clone() Item {
	c := it
	if it.Attrs != nil {
		c.Attrs = make(map[string]string, len(it.Attrs))
		for k, v := range it.Attrs {
			c.Attrs[k] = v
		}
	}
	c.Claims = slices.Clone(it.Claims)
	c.Edges = slices.Clone(it.Edges)
	c.Unread = slices.Clone(it.Unread)
	return c
}

// find returns the index of the item with facet native key n, or -1.
func (s *Section) find(n string) int {
	i, ok := slices.BinarySearchFunc(s.Items, n, func(it Item, n string) int { return strings.Compare(it.Native, n) })
	if !ok {
		return -1
	}
	return i
}

// instanceNative returns the facet native key of instance k (1-based) of a
// base key.
func instanceNative(base string, k int) string {
	if k <= 1 {
		return base
	}
	return base + "#" + strconv.Itoa(k)
}

// instanceOf returns the instance number of a facet native key.
func instanceOf(native string) int {
	i := strings.LastIndexByte(native, '#')
	if i < 0 {
		return 1
	}
	k, err := strconv.Atoi(native[i+1:])
	if err != nil || k < 2 {
		return 1
	}
	return k
}

// sortItems sorts items by Native.
func sortItems(items []Item) {
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Native, b.Native) })
}
