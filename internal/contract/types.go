package contract

// Header is the member set every homelab/1 document starts with (design
// 1.2). View, ViewV, Snapshot and Complete are required for `type: view`;
// Atlas's private files leave them out.
type Header struct {
	// Contract is `homelab/<major>`; this package reads and writes Name.
	Contract string
	// Rev is the writer's additive revision; informational, never refused.
	Rev int64
	// Type is `view` on the wire; Atlas's files use their own types.
	Type string
	// View is the view name ([a-z0-9-]{1,32}). Each bundle carries exactly
	// one view, so it is also the bundle name (spec 6.4).
	View string
	// ViewV is the bundle version: a grant holds exactly one version per
	// (pair, bundle). A reader refuses a version below the one it asked for
	// (view-version) and reads a higher one of the same major (additive).
	ViewV int64
	// Tool is the writer's self-declared name: informational only, never a
	// trust input and never displayed (readers show the pair's name).
	Tool string
	// Generated is when the writer built this page.
	Generated Time
	// Snapshot is the provider's opaque data version; every page of one
	// logical response carries the same value.
	Snapshot string
	// Complete is false when the writer knows the data is partial.
	Complete bool
	// Next is the opaque cursor for the following page; empty on the last.
	Next string
}

// Entity is one thing a writer knows (design 1.3). There is no free-text
// member: no name, title or label travels (design K6).
type Entity struct {
	ID   ID
	Kind Kind
	// Status is StatusUnknown, the zero Status, when the writer sent none
	// or the caller set none.
	Status Status
	// Since is when Status last changed (optional).
	Since Time
	// Seen is the observed-at time on the provider's clock; required in
	// `graph`. For an entity built from several sources it is the latest
	// `seen` of its authoritative core facets. A reader never feeds it into
	// its own lifecycle.
	Seen Time
	// StaleSince, when set, says the reading is stale. For an entity built
	// from several sources it is set only when every authoritative core
	// facet is stale, to the latest of their `stale_since`.
	StaleSince Time
	// Claims are identity claims for matching, canonical and de-duplicated
	// (only in `graph`). The member is `claims`; it holds no credential.
	Claims []Claim
	// Attrs holds only the kind's allowlisted keys with clean values.
	Attrs map[string]string
}

// Claim is one identity claim (design 1.4). V is canonical (see NormClaim).
type Claim struct {
	T ClaimType
	V string
	// Net is the ID of a `network` entity in the delivered pages of one walk; only for
	// `ip` claims, optional.
	Net ID
}

// Edge is a directed relation from the dependent to what it needs (design
// 1.5). It is identified by (From, Rel, To) and has no ID.
type Edge struct {
	From     ID
	Rel      Rel
	To       ID
	Evidence []Evidence
}

// Derive returns what design 1.6 derives per edge, never written beside it:
// the confidence is the best among the non-stale evidence, or among all of
// it when every item is stale; the need is that of the chosen evidence (the
// items at that confidence), each resolved with EffectiveNeed, hard winning
// a tie; stale is true when every item is stale. An edge without evidence
// derives (inferred, its relation's default need, true).
func (e Edge) Derive() (conf Confidence, need Need, stale bool) {
	stale = true
	for _, ev := range e.Evidence {
		if ev.StaleSince.IsZero() {
			stale = false
		}
	}
	if len(e.Evidence) == 0 {
		return ConfidenceInferred, EffectiveNeed(e.Rel, NeedNone), true
	}
	use := func(ev Evidence) bool { return stale || ev.StaleSince.IsZero() }
	for _, ev := range e.Evidence {
		if use(ev) && ev.Confidence > conf {
			conf = ev.Confidence
		}
	}
	need = NeedNone
	for _, ev := range e.Evidence {
		if !use(ev) || ev.Confidence != conf {
			continue
		}
		switch n := EffectiveNeed(e.Rel, ev.Need); {
		case n == NeedHard:
			need = NeedHard
		case n == NeedSoft && need == NeedNone:
			need = NeedSoft
		}
	}
	return conf, need, stale
}

// Evidence is one reason an edge exists (design 1.6).
type Evidence struct {
	// Scope is the writer's own label, display only; trust comes from the
	// transport.
	Scope      string
	Confidence Confidence
	// Reason is a fixed code such as `docker.container-on-host`.
	Reason string
	// Need is NeedNone when absent: the relation's default applies.
	Need       Need
	Seen       Time
	StaleSince Time
}

// Event is one thing that happened (design 1.7). No member holds free text
// or a URL. The type and state values, the families, the `app` values and
// the event rules (the window, recording order, since, the lifecycle) are
// provisional until the Orbit project agrees.
type Event struct {
	// ID is stable across resends and replays, unique per provider, never
	// reused, including after a data restore. One ID names one event from
	// its first delivery to its last: a problem keeps it from open to
	// resolved. Readers de-duplicate on (pair ID, ID), never on ID alone.
	ID ID
	// Tool has the header grammar; informational, never displayed.
	Tool     string
	Type     EventType
	State    EventState
	Severity Status
	// Code is `<family>.<detail>`; see CodeFamily.
	Code string
	// Entity is the zero ID for a tool-wide event. When set it is always an
	// ID the event's writer issued; readers key event state by (pair, ID).
	Entity ID
	// App is the app the event concerns, from vocab/apps.json; empty when
	// the event names no app. A reader drops a non-string or a value outside
	// [a-z0-9-]{1,32} alone (attr-dropped) and reads any other value outside
	// the vocabulary as AppOther (unknown).
	App    App
	Counts map[string]int64
	// Time is when it happened, not when it was sent.
	Time Time
}

// GraphView is the `graph` view: a peer's entities and edges (Gluarr to
// Atlas). Both arrays are optional; absent means empty.
type GraphView struct {
	Header
	Entities []Entity
	Edges    []Edge
}

// EventsView is the `events` view: the writer's window (contract.md "Event
// rules"): every open event, the resolutions within the resolution window
// or at or after `since`, and the held once-events, within the summed caps.
// Truncated counts the admitted events the caps cut and, where Atlas
// serves, the events the linked set kept out (0 when none); provisional
// until the Orbit project agrees.
type EventsView struct {
	Header
	Events    []Event
	Truncated int64
}

// DepsView is the `deps` view (Atlas to Orbit). Provisional until the Orbit
// project agrees (design 10.2).
type DepsView struct {
	Header
	Subject ID
	// Current is set when the request named an absorbed ID whose survivor
	// is in the pair's linked set: the survivor's ID (re-link to it). It is
	// never an unlinked ID.
	Current ID
	Items   []DepsItem
	Counts  DepsCounts
	// Truncated is true when items were cut at the reader cap; counts stay
	// exact.
	Truncated bool
}

// DepsItem is one linked entity the subject needs (forward closure) or is
// needed by (reverse closure), at most once per (entity, dir).
type DepsItem struct {
	Entity ID
	Kind   Kind
	Status Status
	Seen   Time
	Stale  bool
	// Rel is the relation of the hop next to the subject on a fewest-edge
	// chain at the item's reported confidence (the smallest relation, then
	// entity ID), so it never names a hop weaker than Confidence (VG-1).
	Rel Rel
	Dir Dir
	// Depth is the length of that chain in edges, from 1: an edge between
	// two facets of one entity counts as a step, an identity join does not.
	Depth      int64
	Confidence Confidence
	// Holdable is the hold predicate of design 7.3 over the whole chain,
	// identity joins included.
	Holdable bool
}

// DepsCounts counts the entities outside the pair's linked set.
type DepsCounts struct {
	NeedsUnlinked    int64
	NeededByUnlinked int64
}

// ImpactView is the `impact` view (Atlas to Orbit). Provisional until the
// Orbit project agrees.
type ImpactView struct {
	Header
	Root ID
	// Current is as in DepsView.
	Current   ID
	Mode      Mode
	Items     []ImpactItem
	Counts    ImpactCounts
	Truncated bool
	// Incomplete is true when Atlas's answer reached the round cap
	// (graph.MaxImpactRounds): effects and counts are then lower bounds.
	// Absent means false; a writer writes it only as true (provisional).
	Incomplete bool
	// Withheld counts the linked entities that the full derivation affects,
	// over its whole order with its round cap (graph.MaxImpactRounds)
	// included, and that the granted derivation, over its whole order with
	// no cut, does not list, for any reason the grant causes (contract
	// "Top-level body members"). The item and byte caps place the cut, and
	// the cut is never a reason, so a full answer's Withheld is 0. It is
	// exact and equal on every page. Absent means 0; a writer writes it
	// only above 0, and a 0 reads as absent, uncounted. A reader uses it
	// for display and for one latch end, never to start or keep a hold
	// (provisional).
	Withheld int64
}

// ImpactItem is one linked affected entity.
type ImpactItem struct {
	Entity ID
	Kind   Kind
	Effect Effect
	// Firm is EffectNone when absent: no firmer lower bound than Effect.
	Firm       Effect
	Confidence Confidence
	Holdable   bool
	Stale      bool
}

// ImpactCounts counts every affected entity, linked or not.
type ImpactCounts struct {
	Stop    int64
	Cutoff  int64
	Degrade int64
	Unknown int64
}

// EntityStateView is the `entity-state` view (Orbit to Atlas). Provisional
// until the Orbit project agrees.
type EntityStateView struct {
	Header
	Items []EntityStateItem
}

// EntityStateItem is Orbit's status for one linked Atlas entity. Atlas drops
// and counts items for IDs outside the relationship's linked set; a peer
// payload never grows that set.
type EntityStateItem struct {
	Entity ID
	Status Status
	Since  Time
	Seen   Time
}

// PlacementView is the `placement` view (Atlas to Gluarr). Provisional
// until the Gluarr project agrees. Placement never supports an alert hold:
// every answer crosses the inferred confirm join.
type PlacementView struct {
	Header
	// Current is as in DepsView.
	Current ID
	Items   []PlacementItem
}

// PlacementItem says where one of the reader's own things runs.
type PlacementItem struct {
	// Subject is the reader's own ID for the thing.
	Subject ID
	// Entity is the Atlas ID of the subject's confirmed entity (zero when
	// absent).
	Entity ID
	// Kind is Entity's kind, present only with it (empty when absent); any
	// other value reads KindUnknown, counted unknown.
	Kind Kind
	// Status, Run and Seen are the subject entity's own state; Status is
	// StatusUnknown and Run RunUnknown when absent.
	Status Status
	Run    Run
	Seen   Time
	Stale  bool
	// Host is the nearest runs-on target of the subject's entity; HasHost
	// is false when Atlas knows none.
	Host    PlacementHost
	HasHost bool
	// Storage lists the storage reached from Entity, or from an entity on
	// its runs-on chain up to Host, by stored-on steps alone, through to and
	// including the first storage whose form is `pool` (or the chain's end),
	// nearest first, at most MaxStorage: the 16 nearest are the view's
	// definition.
	Storage []PlacementStorage
	// StorageTruncated is true when the chain held more than MaxStorage
	// entries (written only as true; provisional).
	StorageTruncated bool
}

// PlacementHost is the host a subject runs on.
type PlacementHost struct {
	Entity ID
	Kind   Kind
	Status Status
	Seen   Time
	// Run is RunUnknown when absent.
	Run   Run
	Stale bool
	// Form is one of HostForms (empty when absent; any other value reads
	// `other`, counted unknown).
	Form string
}

// PlacementStorage is one storage a subject uses.
type PlacementStorage struct {
	Entity ID
	Status Status
	Seen   Time
	// FillPct is 0 to 100, meaningful only when HasFill is true (the zero
	// value is "no reading", never "empty").
	FillPct int64
	HasFill bool
	Stale   bool
	// Form is one of StorageForms (empty when absent; any other value reads
	// `other`, counted unknown), so the pool is recognisable.
	Form string
}

// HoldEligible reports whether an item a reader read may support an alert
// hold (contract.md "Hold eligibility", provisional until the Orbit
// project agrees). Only an ImpactItem ever may, and only when, as read,
// Holdable is true, Confidence is observed or declared, Stale is false,
// Effect is stop, cutoff or degrade, and the reader's copy of it is live
// (copyLive: the answer it came from is live under the stale rules and the
// latest such answer carried the item), and that carrying answer ended
// complete (fromComplete). An incomplete answer keeps a carried item live
// for display but cannot support a hold. A DepsItem never starts, keeps or
// ends a hold or a latch, and a PlacementItem never supports one; any other value is not an item.
// Rooting the answer at the firing parent, and which alerts a degrade may
// hold, are the reader's own hold design.
func HoldEligible(item any, copyLive, fromComplete bool) bool {
	it, ok := item.(ImpactItem)
	if !ok || !copyLive || !fromComplete {
		return false
	}
	switch it.Effect {
	case EffectStop, EffectCutoff, EffectDegrade:
	default:
		return false
	}
	return it.Holdable && !it.Stale && (it.Confidence == ConfidenceObserved || it.Confidence == ConfidenceDeclared)
}
