package contract

import (
	"slices"
	"strings"
)

// Kind is what an entity is (design 1.9). An unrecognised value reads as
// KindUnknown: never auto-merged, part of impact only through its edges.
type Kind string

// Rev-1 kinds.
const (
	KindHost      Kind = "host"
	KindContainer Kind = "container"
	KindService   Kind = "service"
	KindShare     Kind = "share"
	KindStorage   Kind = "storage"
	KindNetwork   Kind = "network"
	KindDevice    Kind = "device"
	KindRoute     Kind = "route"
	KindUnknown   Kind = "unknown"
)

var kindList = []Kind{KindHost, KindContainer, KindService, KindShare, KindStorage, KindNetwork, KindDevice, KindRoute}

// deniedKinds are refused for ever in homelab/1 (design K6): an entity with
// one of these kinds is dropped (DropDeniedKind), never read as unknown.
var deniedKinds = []string{"title", "download"}

// reservedKinds are kept for a later rev; until then they read as unknown.
var reservedKinds = []string{"certificate"}

// Kinds returns the rev-1 kinds in their vocabulary order.
func Kinds() []Kind { return append([]Kind(nil), kindList...) }

// ParseKind reads a kind; anything not in the rev-1 list is KindUnknown.
// Call DeniedKind first: a denied kind drops its object.
func ParseKind(s string) Kind {
	for _, k := range kindList {
		if string(k) == s {
			return k
		}
	}
	return KindUnknown
}

// DeniedKind reports whether s is a kind homelab/1 refuses for ever
// (`title`, `download`).
func DeniedKind(s string) bool {
	for _, d := range deniedKinds {
		if d == s {
			return true
		}
	}
	return false
}

// Rel is the relation an edge states, pointing from the dependent to what it
// needs (design 1.5, 1.9). An unrecognised value reads as RelUnknown, which
// in impact raises only the `unknown` flag.
type Rel string

// Rev-1 relations.
const (
	RelRunsOn       Rel = "runs-on"
	RelStoredOn     Rel = "stored-on"
	RelDependsOn    Rel = "depends-on"
	RelServedBy     Rel = "served-by"
	RelProxiesTo    Rel = "proxies-to"
	RelConnectedVia Rel = "connected-via"
	RelMemberOf     Rel = "member-of"
	RelUnknown      Rel = "unknown"
)

var relList = []Rel{RelRunsOn, RelStoredOn, RelDependsOn, RelServedBy, RelProxiesTo, RelConnectedVia, RelMemberOf}

// Rels returns the rev-1 relations in their vocabulary order.
func Rels() []Rel { return append([]Rel(nil), relList...) }

// ParseRel reads a relation; anything not in the rev-1 list is RelUnknown.
func ParseRel(s string) Rel {
	for _, r := range relList {
		if string(r) == s {
			return r
		}
	}
	return RelUnknown
}

// DefaultNeed is the need an edge of this relation has when its evidence
// names none: hard for runs-on, stored-on, served-by and proxies-to, soft
// for depends-on, and NeedNone for the relations that carry no need.
func (r Rel) DefaultNeed() Need {
	switch r {
	case RelRunsOn, RelStoredOn, RelServedBy, RelProxiesTo:
		return NeedHard
	case RelDependsOn:
		return NeedSoft
	}
	return NeedNone
}

// NeedFixed reports whether the relation's need is always hard, whatever
// the evidence says (runs-on, served-by, proxies-to).
func (r Rel) NeedFixed() bool {
	return r == RelRunsOn || r == RelServedBy || r == RelProxiesTo
}

// AnyOf reports whether the relation's targets are alternatives (a route
// stops only when every upstream is down): proxies-to.
func (r Rel) AnyOf() bool { return r == RelProxiesTo }

// Reach reports whether the relation is decided by reachability to roots
// rather than by a per-edge step: connected-via.
func (r Rel) Reach() bool { return r == RelConnectedVia }

// Step is the effect one dependency step passes on (design 1.9): the
// dependent's effect when the target has effect target, for an edge of this
// relation with need n (resolve it with EffectiveNeed first). capped says the
// step's confidence is capped at inferred. flag says the step raises only the
// `unknown` flag (an unknown relation). Reach relations (connected-via) and
// member-of pass nothing here: connected-via is decided by reachability.
// For proxies-to the value is per upstream; the any-of rule combines them.
func (r Rel) Step(n Need, target Effect) (eff Effect, capped, flag bool) {
	if target == EffectNone || target == EffectUnknown {
		return EffectNone, false, false
	}
	switch r {
	case RelRunsOn:
		return target, false, false
	case RelStoredOn, RelDependsOn:
		if n == NeedSoft {
			switch target {
			case EffectStop:
				return EffectDegrade, false, false
			case EffectCutoff:
				return EffectDegrade, true, false
			}
			return EffectNone, false, false
		}
		switch target {
		case EffectStop:
			return EffectStop, false, false
		case EffectCutoff:
			return EffectStop, true, false
		}
		return EffectDegrade, false, false
	case RelServedBy:
		switch target {
		case EffectStop, EffectCutoff:
			return EffectStop, false, false
		}
		return EffectDegrade, false, false
	case RelProxiesTo:
		switch target {
		case EffectStop:
			return EffectStop, false, false
		case EffectCutoff:
			return EffectStop, true, false
		}
		return EffectDegrade, false, false
	case RelConnectedVia, RelMemberOf:
		return EffectNone, false, false
	}
	return EffectNone, false, true
}

// Need says whether a dependency is hard (the dependent stops) or soft (it
// degrades). NeedNone is an absent need.
type Need string

// Needs.
const (
	NeedNone Need = ""
	NeedHard Need = "hard"
	NeedSoft Need = "soft"
)

// ParseNeed reads a present need; an unrecognised value is NeedHard, so
// impact leans toward "stops".
func ParseNeed(s string) Need {
	if s == string(NeedSoft) {
		return NeedSoft
	}
	return NeedHard
}

// EffectiveNeed is the need an edge of relation r has given its evidence's
// need n: hard for fixed relations; none for the relations that carry no
// need (connected-via, member-of and an unknown relation), whatever n says;
// else the relation's default when n is absent, else n.
func EffectiveNeed(r Rel, n Need) Need {
	if r.NeedFixed() {
		return NeedHard
	}
	if n == NeedNone || r.DefaultNeed() == NeedNone {
		return r.DefaultNeed()
	}
	return n
}

// Confidence grades evidence: observed > declared > inferred. The zero value
// is the weakest, inferred.
type Confidence uint8

// Confidences, weakest first.
const (
	ConfidenceInferred Confidence = iota
	ConfidenceDeclared
	ConfidenceObserved
)

var confidenceNames = [...]string{"inferred", "declared", "observed"}

// Confidences returns the rev-1 confidences, strongest first.
func Confidences() []Confidence {
	return []Confidence{ConfidenceObserved, ConfidenceDeclared, ConfidenceInferred}
}

// ParseConfidence reads a confidence; an unrecognised value is
// ConfidenceInferred (the weakest real level, which never holds).
func ParseConfidence(s string) Confidence {
	for i, n := range confidenceNames {
		if n == s {
			return Confidence(i)
		}
	}
	return ConfidenceInferred
}

// String returns the wire value.
func (c Confidence) String() string {
	if int(c) < len(confidenceNames) {
		return confidenceNames[c]
	}
	return "inferred"
}

// MarshalText writes the wire value, so encoding/json prints the name.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Status is a health reading: fail > warn > unknown > info > ok, written to
// metrics as 4, 3, 2, 1, 0 (design 1.9, 4.6). The zero value is
// StatusUnknown: a status nobody set reads "unknown", as an absent one does
// on the wire, and Encode writes it so, never "ok" (A1K-CON-3). The
// constants are not in severity order (unknown is 0), so compare statuses
// with Worst or Metric, never with < or >; StatusWarn and StatusFail keep
// the two top values, so s >= StatusWarn still means warn or fail.
type Status uint8

// Statuses. The zero value is StatusUnknown; Metric gives the severity.
const (
	StatusUnknown Status = iota
	StatusOk
	StatusInfo
	StatusWarn
	StatusFail
)

// statusNames holds the wire values by Status; statusMetric the metric
// values; byMetric the Status of each metric value.
var (
	statusNames  = [...]string{"unknown", "ok", "info", "warn", "fail"}
	statusMetric = [...]int{2, 0, 1, 3, 4}
	byMetric     = [...]Status{StatusOk, StatusInfo, StatusUnknown, StatusWarn, StatusFail}
)

// Statuses returns the rev-1 statuses, best first (by metric value).
func Statuses() []Status { return slices.Clone(byMetric[:]) }

// ParseStatus reads a status; an unrecognised value is StatusUnknown.
func ParseStatus(s string) Status {
	for i, n := range statusNames {
		if n == s {
			return Status(i)
		}
	}
	return StatusUnknown
}

// String returns the wire value.
func (s Status) String() string {
	if int(s) < len(statusNames) {
		return statusNames[s]
	}
	return "unknown"
}

// MarshalText writes the wire value, so encoding/json prints the name.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Metric is the value written to metrics, which is also the severity
// order: ok 0, info 1, unknown 2, warn 3, fail 4. A value outside the
// vocabulary reports 2 (unknown).
func (s Status) Metric() int {
	if int(s) >= len(statusMetric) {
		return statusMetric[StatusUnknown]
	}
	return statusMetric[s]
}

// StatusFromMetric reads a metric value; ok is false outside 0 to 4.
func StatusFromMetric(v int) (Status, bool) {
	if v < 0 || v >= len(byMetric) {
		return StatusUnknown, false
	}
	return byMetric[v], true
}

// Worst returns the worse of s and o; a value outside the vocabulary reads
// as StatusUnknown.
func (s Status) Worst(o Status) Status {
	if s > StatusFail {
		s = StatusUnknown
	}
	if o > StatusFail {
		o = StatusUnknown
	}
	if o.Metric() > s.Metric() {
		return o
	}
	return s
}

// StaleAtLeast is the effective status of a stale reading: at least unknown.
// Stale ok becomes unknown; stale fail stays fail. Missing data never
// improves anything.
func (s Status) StaleAtLeast() Status { return s.Worst(StatusUnknown) }

// Worst returns the worst of the statuses, or StatusOk for none (the identity
// of the order; callers decide what an empty set means).
func Worst(ss ...Status) Status {
	w := StatusOk
	for _, s := range ss {
		w = w.Worst(s)
	}
	return w
}

// Effect is what an outage does to a dependent: stop > cutoff > degrade >
// unknown, with EffectNone below them all (design 1.9, 7.2). EffectNone is
// not a wire value.
type Effect uint8

// Effects, weakest first.
const (
	EffectNone Effect = iota
	EffectUnknown
	EffectDegrade
	EffectCutoff
	EffectStop
)

var effectNames = [...]string{"none", "unknown", "degrade", "cutoff", "stop"}

// Effects returns the rev-1 wire effects, worst first.
func Effects() []Effect { return []Effect{EffectStop, EffectCutoff, EffectDegrade, EffectUnknown} }

// ParseEffect reads a wire effect; anything else, "none" included, is
// EffectUnknown.
func ParseEffect(s string) Effect {
	for i := int(EffectUnknown); i < len(effectNames); i++ {
		if effectNames[i] == s {
			return Effect(i)
		}
	}
	return EffectUnknown
}

// String returns the wire value ("none" for EffectNone).
func (e Effect) String() string {
	if int(e) < len(effectNames) {
		return effectNames[e]
	}
	return "unknown"
}

// MarshalText writes the wire value, so encoding/json prints the name.
func (e Effect) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// Status maps an effect to a status: stop and cutoff are fail, degrade is
// warn, unknown is unknown, none is ok.
func (e Effect) Status() Status {
	switch e {
	case EffectStop, EffectCutoff:
		return StatusFail
	case EffectDegrade:
		return StatusWarn
	case EffectNone:
		return StatusOk
	}
	return StatusUnknown
}

// EventType is what an event reports. Unknown reads as EventTypeUnknown and
// is shown as a problem.
type EventType string

// Event types.
const (
	EventProblem     EventType = "problem"
	EventChange      EventType = "change"
	EventSource      EventType = "source"
	EventSecurity    EventType = "security"
	EventTypeUnknown EventType = "unknown"
)

var eventTypeList = []EventType{EventProblem, EventChange, EventSource, EventSecurity}

// EventTypes returns the rev-1 event types.
func EventTypes() []EventType { return append([]EventType(nil), eventTypeList...) }

// ParseEventType reads an event type; anything else is EventTypeUnknown.
func ParseEventType(s string) EventType {
	for _, t := range eventTypeList {
		if string(t) == s {
			return t
		}
	}
	return EventTypeUnknown
}

// EventState is an event's lifecycle. EventStateUnknown never resolves
// anything.
type EventState string

// Event states.
const (
	EventOpen         EventState = "open"
	EventResolved     EventState = "resolved"
	EventOnce         EventState = "once"
	EventStateUnknown EventState = "unknown"
)

var eventStateList = []EventState{EventOpen, EventResolved, EventOnce}

// EventStates returns the rev-1 event states.
func EventStates() []EventState { return append([]EventState(nil), eventStateList...) }

// ParseEventState reads an event state; anything else is EventStateUnknown.
func ParseEventState(s string) EventState {
	for _, t := range eventStateList {
		if string(t) == s {
			return t
		}
	}
	return EventStateUnknown
}

// Family is the first part of an event or problem code. An unknown family
// reads as FamilyUnknown ("N problems, open in <tool>").
type Family string

// Code families (brainstorm F3 plus Atlas's own).
const (
	FamilyConnectivity Family = "connectivity"
	FamilyAuth         Family = "auth"
	FamilyStorage      Family = "storage"
	FamilyCapacity     Family = "capacity"
	FamilyStuck        Family = "stuck"
	FamilyStale        Family = "stale"
	FamilyConfig       Family = "config"
	FamilyInventory    Family = "inventory"
	FamilyLink         Family = "link"
	FamilyConflict     Family = "conflict"
	FamilyDecision     Family = "decision"
	FamilySource       Family = "source"
	FamilyUnknown      Family = "unknown"
)

var familyList = []Family{FamilyConnectivity, FamilyAuth, FamilyStorage, FamilyCapacity, FamilyStuck,
	FamilyStale, FamilyConfig, FamilyInventory, FamilyLink, FamilyConflict, FamilyDecision, FamilySource}

// Families returns the rev-1 code families.
func Families() []Family { return append([]Family(nil), familyList...) }

// CodeFamily returns the family of a code (the part before the first dot);
// an unknown family, or a code outside the grammar, is FamilyUnknown.
func CodeFamily(code string) Family {
	if !ValidCode(code) {
		return FamilyUnknown
	}
	head, _, _ := strings.Cut(code, ".")
	for _, f := range familyList {
		if string(f) == head {
			return f
		}
	}
	return FamilyUnknown
}

// Dir says which way a deps item points from the subject.
type Dir string

// Directions.
const (
	DirNeeds    Dir = "needs"
	DirNeededBy Dir = "needed-by"
	DirUnknown  Dir = "unknown"
)

// ParseDir reads a direction; anything else is DirUnknown.
func ParseDir(s string) Dir {
	switch Dir(s) {
	case DirNeeds, DirNeededBy:
		return Dir(s)
	}
	return DirUnknown
}

// Mode is the impact question: a stop (reboot, shutdown) or a cut-off (loss
// of network).
type Mode string

// Modes.
const (
	ModeStop    Mode = "stop"
	ModeCutoff  Mode = "cutoff"
	ModeUnknown Mode = "unknown"
)

// ParseMode reads a mode; anything else is ModeUnknown.
func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeStop, ModeCutoff:
		return Mode(s)
	}
	return ModeUnknown
}

// Run is a host's or container's running state.
type Run string

// Running states.
const (
	RunRunning Run = "running"
	RunStopped Run = "stopped"
	RunPaused  Run = "paused"
	RunUnknown Run = "unknown"
)

// ParseRun reads a running state; anything else is RunUnknown.
func ParseRun(s string) Run {
	switch Run(s) {
	case RunRunning, RunStopped, RunPaused:
		return Run(s)
	}
	return RunUnknown
}

// App names the application a service is, or the app an event concerns
// (vocab/apps.json). Unknown reads as AppOther. Apps replace any free-text
// name (design K6).
type App string

// AppOther is the reading of any application not in the vocabulary.
const AppOther App = "other"

// appList holds the 30 rev-1 apps, sorted, then `other`. Set 2 added
// autobrr, cleanuparr, flaresolverr, maintainerr, seerr and unpackerr,
// each with since 1 (C-033: every set-2 addition lands in rev 1 while the
// contract is DRAFT).
var appList = []App{"atlas", "autobrr", "autoscan", "bazarr", "cleanuparr", "deluge", "emby", "flaresolverr",
	"gluarr", "gluetun", "jackett", "jellyfin", "jellyseerr", "lidarr", "maintainerr", "nzbget", "orbit",
	"overseerr", "plex", "prowlarr", "qbittorrent", "radarr", "readarr", "sabnzbd", "seerr", "sonarr",
	"tautulli", "tdarr", "transmission", "unpackerr", AppOther}

// Apps returns the rev-1 applications, sorted, `other` last.
func Apps() []App { return append([]App(nil), appList...) }

// knownApp reports whether s is a value of vocab/apps.json (`other`
// included).
func knownApp(s string) bool { return slices.Contains(appList, App(s)) }

// Placement forms (contract.md "Items of the provisional views"): a
// placement host's `form` and a storage entry's `form`, so a reader can
// tell the pool from a dataset. Any other string reads `other`, counted
// unknown. They are listed in vocab/views.json beside dir, mode and run, so
// reader-core needs no attribute vocabulary; they equal the `host` and
// `storage` `form` attribute lists.
var (
	hostFormList    = []string{"physical", "vm", "lxc", "other"}
	storageFormList = []string{"pool", "dataset", "pve-storage", "disk", "volume", "other"}
)

// HostForms returns a placement host's forms, `other` included.
func HostForms() []string { return slices.Clone(hostFormList) }

// StorageForms returns a placement storage entry's forms, `other` included.
func StorageForms() []string { return slices.Clone(storageFormList) }

// NeverReturns lists, per view, the tokens for what that view's bundle never
// returns (vocab/views.json `never_returns`, provisional where its view
// is). A provider's Allow screen renders the will-never-see list (pairing
// spec 3.7) from it, each tool in its own words for each token. `card`'s
// list comes with its schema at S1 (C-048).
func NeverReturns() map[string][]string {
	return map[string][]string{
		ViewGraph:       {"title-kind", "download-kind", "keys"},
		ViewEvents:      {"titles", "release-names", "paths", "indexers", "free-text"},
		ViewDeps:        {"names", "addresses", "macs", "vlans", "full-graph"},
		ViewImpact:      {"names", "addresses", "macs", "vlans", "full-graph"},
		ViewEntityState: {"source-names", "urls", "config"},
		ViewPlacement:   {"names", "addresses", "macs", "vlans", "ancestors-beyond-host-and-pool", "full-graph"},
	}
}

// countKeyList is the display vocabulary of event count keys
// (vocab/events.json `count_keys`, provisional): a reader displays, logs
// or passes on a count only when its key is listed. Count keys stay an
// open grammar for decoding: a well-formed key outside the list is read
// and never counted (C-009).
var countKeyList = []string{"items", "retries"}

// CountKeys returns the event count keys a reader may display.
func CountKeys() []string { return slices.Clone(countKeyList) }

// CountKeyShown reports whether a reader displays a count under key: only
// a key of the display vocabulary is shown, logged or passed on.
func CountKeyShown(key string) bool { return slices.Contains(countKeyList, key) }

// ParseApp reads an application; anything else is AppOther.
func ParseApp(s string) App {
	for _, a := range appList {
		if string(a) == s {
			return a
		}
	}
	return AppOther
}

// ClaimType is the class of an identity claim (design 1.4). An unknown but
// well-formed type (ValidName) is a newer writer's claim: a reader ignores
// that claim and counts it in Stats.Unknown, never as a drop. A type outside
// the grammar drops its claim (DropBadKey).
type ClaimType string

// Claim types.
const (
	ClaimMAC      ClaimType = "mac"
	ClaimIP       ClaimType = "ip"
	ClaimFQDN     ClaimType = "fqdn"
	ClaimHostname ClaimType = "hostname"
	ClaimEndpoint ClaimType = "endpoint"
)

var claimTypeList = []ClaimType{ClaimMAC, ClaimIP, ClaimFQDN, ClaimHostname, ClaimEndpoint}

// ClaimTypes returns the rev-1 claim types.
func ClaimTypes() []ClaimType { return append([]ClaimType(nil), claimTypeList...) }

// ParseClaimType reads a claim type; ok is false for anything else.
func ParseClaimType(s string) (ClaimType, bool) {
	for _, k := range claimTypeList {
		if string(k) == s {
			return k, true
		}
	}
	return "", false
}

// RefusalCode names the only reasons to refuse a whole document (design
// 1.1). Everything else drops one object and is counted.
type RefusalCode string

// Document refusals.
const (
	RefuseNotUTF8         RefusalCode = "not-utf8"
	RefuseNotJSON         RefusalCode = "not-json"
	RefuseDuplicateMember RefusalCode = "duplicate-member"
	RefuseBadString       RefusalCode = "bad-string"
	RefuseBadNumber       RefusalCode = "bad-number"
	RefuseTooLarge        RefusalCode = "too-large"
	RefuseTooDeep         RefusalCode = "too-deep"
	RefuseTooMany         RefusalCode = "too-many"
	RefuseContractMajor   RefusalCode = "contract-major"
	RefuseBadHeader       RefusalCode = "bad-header"
	RefuseViewVersion     RefusalCode = "view-version"
)

// RefusalCodes returns every document refusal code.
func RefusalCodes() []RefusalCode {
	return []RefusalCode{RefuseNotUTF8, RefuseNotJSON, RefuseDuplicateMember, RefuseBadString, RefuseBadNumber,
		RefuseTooLarge, RefuseTooDeep, RefuseTooMany, RefuseContractMajor, RefuseBadHeader, RefuseViewVersion}
}

// Drop names why one object was dropped while the rest of its document was
// kept (design 1.1).
type Drop string

// Object drops.
const (
	// DropMissingField: a required member is absent or null, or (for a
	// name, scope, reason, code or depth) outside its grammar.
	DropMissingField Drop = "missing-field"
	// DropBadType: a required member, or the array element that should be
	// the object, has another JSON type (a number for a string, a string for
	// a boolean, ...). Booleans are only the literals true and false.
	DropBadType Drop = "bad-type"
	// DropBadID: an ID member is present but not a valid ID of its prefix.
	DropBadID Drop = "bad-id"
	// DropBadTime: a required time member is present but not a valid time.
	DropBadTime Drop = "bad-time"
	// DropBadKey: an identity claim is malformed: not an object, a type
	// outside the grammar, a missing or wrong-typed member, or a value that
	// does not normalise. Every fault inside a claim is this code.
	DropBadKey Drop = "bad-key"
	// DropDeniedKind: the kind is denied for ever (title, download).
	DropDeniedKind Drop = "denied-kind"
	// DropDuplicateID: two objects share one identity (an entity or event
	// ID, an edge triple, an item's identity); every one of them is dropped.
	DropDuplicateID Drop = "duplicate-id"
	// DropDangling: a reference names nothing of its kind in the document,
	// or an edge points at itself.
	DropDangling Drop = "dangling"
	// DropOverCap: an object's own array or map is over its per-object cap
	// (claims, attrs, evidence, counts, storage). The whole object is
	// dropped; a reader never keeps "the first N". Per-response counts are
	// the document refusal RefuseTooMany instead.
	DropOverCap Drop = "over-cap"
	// DropConfined: a peer policy does not allow the object. The graph
	// package raises it at batch ingest; the decoder never does.
	DropConfined Drop = "confined"
)

// DropCodes returns every object drop code.
func DropCodes() []Drop {
	return []Drop{DropMissingField, DropBadType, DropBadID, DropBadTime, DropBadKey, DropDeniedKind, DropDuplicateID,
		DropDangling, DropOverCap, DropConfined}
}

// HandlerCode is a view handler's reason code in the signed response body
// (pairing spec 6.3). An ID outside the pair's linked set always gets
// HandlerNotLinked, whether or not it exists. The codes other than
// HandlerCursorExpired are provisional until the Orbit project agrees.
//
// A reader handles each answer in the order of contract.md "Handler reason
// codes" (Walk.Add): the exchange, a pairing answer, a reason that is not
// a handler code of this rev (unknown-reason), the status and the reason
// agreeing (bad-status), then the code's row. Reason-coded bodies are
// empty, except HandlerGone, whose body is `{"since": <time>}`
// (DecodeGone). Every signed answer's content type is ContentType; the
// media type names a document and is never sent. No handler code equals a
// pairing answer, a reason the walk gives itself or a document refusal
// code (ReservedCodes).
type HandlerCode string

// Handler reason codes.
const (
	HandlerNotFound      HandlerCode = "not-found"
	HandlerGone          HandlerCode = "gone"
	HandlerNotLinked     HandlerCode = "not-linked"
	HandlerCursorExpired HandlerCode = "cursor-expired"
	HandlerBadQuery      HandlerCode = "bad-query"
)

// HandlerCodes returns every handler reason code.
func HandlerCodes() []HandlerCode {
	return []HandlerCode{HandlerNotFound, HandlerGone, HandlerNotLinked, HandlerCursorExpired, HandlerBadQuery}
}

// ParseHandlerCode reads a reason code; ok is false for anything else (a
// walk fails such a code with unknown-reason, or bad-response outside the
// grammar, and never keeps it).
func ParseHandlerCode(s string) (HandlerCode, bool) {
	for _, h := range HandlerCodes() {
		if string(h) == s {
			return h, true
		}
	}
	return "", false
}

// Status returns the HTTP status a handler answers its code with (signed
// field 9 of pairing spec 6.3): not-found, gone and not-linked all 404, so
// a proxy that sees statuses cannot tell why an ID was refused (it still
// sees which IDs were asked for and which were answered with a page);
// cursor-expired 409; bad-query 400. 0 for a value outside the vocabulary.
func (h HandlerCode) Status() int {
	switch h {
	case HandlerNotFound, HandlerGone, HandlerNotLinked:
		return 404
	case HandlerCursorExpired:
		return 409
	case HandlerBadQuery:
		return 400
	}
	return 0
}

// ValidName reports whether s is a bundle, view or tool name:
// [a-z0-9-]{1,32}.
func ValidName(s string) bool {
	return len(s) >= 1 && len(s) <= 32 && allBytes(s, func(c byte) bool { return lowerDigit(c) || c == '-' })
}

// ValidToken reports whether s is a snapshot token or cursor:
// [A-Za-z0-9_-]{1,64}.
func ValidToken(s string) bool {
	return len(s) >= 1 && len(s) <= 64 && allBytes(s, func(c byte) bool {
		return lowerDigit(c) || (c >= 'A' && c <= 'Z') || c == '_' || c == '-'
	})
}

// ValidScope reports whether s is an evidence scope label: [a-z0-9.-]{1,64}.
func ValidScope(s string) bool {
	return len(s) >= 1 && len(s) <= 64 && allBytes(s, func(c byte) bool { return lowerDigit(c) || c == '.' || c == '-' })
}

// ValidCode reports whether s is a reason or event code:
// [a-z0-9-]{1,24}(\.[a-z0-9-]{1,24}){1,2}.
func ValidCode(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if len(p) < 1 || len(p) > 24 || !allBytes(p, func(c byte) bool { return lowerDigit(c) || c == '-' }) {
			return false
		}
	}
	return true
}

// ValidCountKey reports whether s is an event count key:
// [a-z][a-z0-9_]{0,31}.
func ValidCountKey(s string) bool {
	if len(s) < 1 || len(s) > 32 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	return allBytes(s, func(c byte) bool { return lowerDigit(c) || c == '_' })
}

// ValidAttrKey reports whether s is a well-formed attribute key:
// [a-z][a-z0-9_]{0,31}. A well-formed key outside the kind's allowlist is a
// newer writer's attribute (ignored, counted as unknown); a key outside this
// grammar is malformed (dropped, counted as attr-dropped).
func ValidAttrKey(s string) bool { return ValidCountKey(s) }

// The known* helpers report whether s is a rev-1 wire value of its
// vocabulary. A decoder reads any other string as the vocabulary's safe
// reading and counts it in Stats.Unknown: a newer writer's value is never a
// drop and never a "contract mismatch" (design 1.10.2, K5).
func knownKind(s string) bool       { return slices.Contains(kindList, Kind(s)) }
func knownRel(s string) bool        { return slices.Contains(relList, Rel(s)) }
func knownStatus(s string) bool     { return ParseStatus(s).String() == s }
func knownConfidence(s string) bool { return ParseConfidence(s).String() == s }
func knownNeed(s string) bool       { return s == string(NeedHard) || s == string(NeedSoft) }
func knownEffect(s string) bool     { return ParseEffect(s).String() == s }
func knownEventType(s string) bool  { return slices.Contains(eventTypeList, EventType(s)) }
func knownEventState(s string) bool {
	return slices.Contains(eventStateList, EventState(s))
}
func knownDir(s string) bool  { return s == string(DirNeeds) || s == string(DirNeededBy) }
func knownMode(s string) bool { return s == string(ModeStop) || s == string(ModeCutoff) }
func knownRun(s string) bool  { return ParseRun(s) == Run(s) }

func lowerDigit(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }

func allBytes(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}
