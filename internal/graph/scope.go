package graph

import (
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Class is a scope's trust class (design 3.1). It is internal: it never
// travels as a trust claim on the wire.
type Class uint8

// Scope classes.
const (
	// ClassNone is the zero Scope's class: it contributes nothing.
	ClassNone Class = iota
	// ClassOwn is an Atlas connector's scope, `atlas.<type>.<n>`.
	ClassOwn
	// ClassDeclared is the admin's decisions, `atlas.declared`.
	ClassDeclared
	// ClassPeer is a paired tool's scope, `peer.<32-hex pair ID>`.
	ClassPeer
)

// String names the class.
func (c Class) String() string {
	switch c {
	case ClassOwn:
		return "own"
	case ClassDeclared:
		return "declared"
	case ClassPeer:
		return "peer"
	}
	return "none"
}

// Scope is where a facet comes from and what it may contribute. It has only
// unexported fields, so a Scope exists only through OwnScope, DeclaredScope,
// PeerScope or ParseScope, each of which fails closed outside its tables.
type Scope struct {
	class Class
	name  string // the scope string
	typ   *SourceType
	pol   *peerPolicy
	view  string
	viewV int64
}

// declaredName is the declared scope's string.
const declaredName = "atlas.declared"

// ErrScope is returned for a scope outside the tables: an unregistered
// source type, a bad number, or a peer view and version the policy table
// does not list (unknown means no permissions).
var ErrScope = errors.New("graph: bad scope")

// OwnScope returns the scope `atlas.<type>.<n>` of a registered source type.
// n is the small integer assigned when the source is saved (never admin
// text), from 1.
func OwnScope(typ string, n int) (Scope, error) {
	st := lookupSourceType(typ)
	if st == nil || n < 1 || n > 1<<20 {
		return Scope{}, ErrScope
	}
	return Scope{class: ClassOwn, name: "atlas." + typ + "." + strconv.Itoa(n), typ: st}, nil
}

// DeclaredScope returns `atlas.declared`, the scope of decisions.
func DeclaredScope() Scope { return Scope{class: ClassDeclared, name: declaredName} }

// PeerScope returns the scope `peer.<32-hex pair ID>` for a granted view and
// version. The pair ID is the relationship's forward pair ID (a reverse
// record resolves through it), so key rotation keeps the scope and Replace
// starts a new one. It fails closed for a view or version outside the
// policy table.
func PeerScope(pair [16]byte, view string, viewV int64) (Scope, error) {
	pol := peerPolicyFor(view, viewV)
	if pol == nil || pair == ([16]byte{}) {
		return Scope{}, ErrScope
	}
	return Scope{class: ClassPeer, name: "peer." + hex.EncodeToString(pair[:]), pol: pol, view: view, viewV: viewV}, nil
}

// ParseScope reads a persisted scope string. A peer scope also needs the
// view and version it was granted (persisted beside it); own and declared
// scopes ignore them.
func ParseScope(s, view string, viewV int64) (Scope, error) {
	switch {
	case s == declaredName:
		return DeclaredScope(), nil
	case strings.HasPrefix(s, "atlas."):
		rest := s[len("atlas."):]
		i := strings.LastIndexByte(rest, '.')
		if i <= 0 {
			return Scope{}, ErrScope
		}
		n, err := strconv.Atoi(rest[i+1:])
		if err != nil || strconv.Itoa(n) != rest[i+1:] {
			return Scope{}, ErrScope
		}
		return OwnScope(rest[:i], n)
	case strings.HasPrefix(s, "peer."):
		b, err := hex.DecodeString(s[len("peer."):])
		if err != nil || len(b) != 16 || hex.EncodeToString(b) != s[len("peer."):] {
			return Scope{}, ErrScope
		}
		return PeerScope([16]byte(b), view, viewV)
	}
	return Scope{}, ErrScope
}

// String returns the scope string.
func (s Scope) String() string { return s.name }

// Class returns the scope's trust class.
func (s Scope) Class() Class { return s.class }

// IsZero reports whether s is the zero Scope, which contributes nothing.
func (s Scope) IsZero() bool { return s.class == ClassNone }

// View and ViewV return a peer scope's granted view and version ("" and 0
// otherwise).
func (s Scope) View() string  { return s.view }
func (s Scope) ViewV() int64  { return s.viewV }
func (s Scope) trusted() bool { return s.class == ClassOwn || s.class == ClassDeclared }

// rank is the scope's anchor precedence among trusted sources (4.5): lower
// wins; declared ranks after every connector for observed things.
func (s Scope) rank() int {
	if s.typ != nil {
		return s.typ.Rank
	}
	return declaredRank
}

// authority is the scope's attribute authority (4.5): lower wins; declared
// ranks first.
func (s Scope) authority() int {
	if s.class == ClassDeclared {
		return -1
	}
	if s.typ != nil {
		return s.typ.Authority
	}
	return 1 << 30
}

// declaredRank places declared facets after every connector type in anchor
// precedence.
const declaredRank = 1 << 20

// Strength grades a claim by who can set its value (design 4.1).
type Strength uint8

// Strengths, weakest first.
const (
	// Weak: DHCP clients, guests, labels, peers can set it.
	Weak Strength = iota
	// Medium: the host itself or any LAN device can set it.
	Medium
	// Strong: only that system's admin can set it.
	Strong
)

// String names the strength.
func (s Strength) String() string {
	switch s {
	case Strong:
		return "strong"
	case Medium:
		return "medium"
	}
	return "weak"
}

// KindRule is what a source type may say about one kind.
type KindRule struct {
	// Natives are the native-key types the kind may use (the part before
	// '/', or the whole key, such as "self").
	Natives []string
	// Forms are the allowed forms; empty allows only "".
	Forms []string
	// Attrs are the allowed attribute keys, a subset of the contract's
	// allowlist for the kind.
	Attrs []string
	// Authoritative says the source type is authoritative for this kind's
	// state: its facets carry entity status (4.6).
	Authoritative bool
	// Ref allows ref facets of this kind (references to things the source
	// names but does not describe).
	Ref bool
	// MaxNative caps the value part of an own native key, after the '/',
	// in bytes (0: 256, the contract's cap; at most 256). Batch refuses a
	// longer one, so SizeBound can count the table's real native length
	// (A2 design 5.3, 12).
	MaxNative int
}

// RelRule allows edges of one relation between two kinds, with the reason
// codes the source type may give.
type RelRule struct {
	Rel      contract.Rel
	From, To contract.Kind
	Reasons  []string
}

// FieldRule gives the claim class and strength of one connector field: the
// table, not the batch, decides how far a value is trusted.
type FieldRule struct {
	Class    ClaimClass
	Strength Strength
}

// SourceType is one connector type's table (design 3.5): allowed kinds,
// relations with kind pairs and reasons, claim fields with their strength,
// attribute keys and authoritative status kinds. A1 registers only test
// fixture types; A2 adds each connector's rows under review.
type SourceType struct {
	// Name is the type in the scope string: [a-z0-9-]{1,16}.
	Name string
	// Rank orders anchors among trusted facets (proxmox > nas > docker >
	// ssh > unifi > proxy): lower wins.
	Rank int
	// Authority orders attribute and label sources (declared > proxmox >
	// nas > docker > unifi-device > ssh > proxy > unifi-client): lower wins.
	Authority int
	// Kinds is the kinds the type may contribute.
	Kinds map[contract.Kind]KindRule
	// Rels is the edges the type may contribute.
	Rels []RelRule
	// Fields maps a connector field name to its claim class and strength.
	Fields map[string]FieldRule
	// MaxFacets caps one batch (0: DefaultMaxBatchFacets).
	MaxFacets int
	// MaxBatchClaimBytes caps the claim bytes of one batch (0:
	// DefaultMaxBatchClaimBytes, which is also the most a type may set; a
	// larger value reads as the default). Each claim of a known field costs
	// its raw length, at most its class ceiling (an over-ceiling value is
	// then dropped alone as bad-key); a claim of an unknown field costs
	// nothing and is dropped. Past the cap the batch fails whole with reason
	// over-limit, the same path as the facet cap (A2 design 5.1). Peer
	// scopes have no byte cap (Scope.maxClaimBytes).
	MaxBatchClaimBytes int
	// MaxClaimsPerFacet caps the raw claims of one facet, refused ones
	// included (0: SizeBoundClaims; at most MaxClaimsPerFacetLimit). A facet
	// over it keeps no claims (key-flood, as over MaxClaimsPerClass) and
	// none is scanned, so identity never depends on which were kept.
	MaxClaimsPerFacet int
	// ClassBudget caps the raw claims of one class on one facet (1 to
	// MaxClaimsPerClass; a class not listed is capped by MaxClaimsPerFacet
	// alone). Over it the facet keeps no claims (key-flood). SizeBound
	// counts these budgets, so a table that sets them gets a tighter, still
	// enforced, bound: a founding-set type sets ClassUID to 1.
	ClassBudget map[ClaimClass]int
	// MaxEdges caps one batch's edges (0: DefaultMaxBatchEdges, also the
	// most a type may set). Past it the batch fails whole (over-limit).
	MaxEdges int
}

// MaxClaimsPerFacetLimit is the most MaxClaimsPerFacet may be: every class
// at MaxClaimsPerClass. It is also a peer facet's raw claim cap.
const MaxClaimsPerFacetLimit = 7 * MaxClaimsPerClass

var (
	typesMu sync.RWMutex
	types   = map[string]*SourceType{}
)

// ErrSourceType is returned by RegisterSourceType for a malformed or
// duplicate table.
var ErrSourceType = errors.New("graph: bad source type")

// RegisterSourceType adds a connector type's table. It is meant for init
// functions (A1: test fixtures; A2: reviewed connectors) and refuses a
// duplicate name or a table that would allow what the contract forbids. It
// keeps a deep copy, so a later change to the caller's maps and slices can
// never bypass the validation (A1G-14: the tables are pinned like the
// route table).
func RegisterSourceType(t SourceType) error {
	t = t.clone()
	if !validTypeName(t.Name) || t.Rank < 0 || t.Rank >= declaredRank || t.Authority < 0 || t.MaxBatchClaimBytes < 0 ||
		t.MaxClaimsPerFacet < 0 || t.MaxClaimsPerFacet > MaxClaimsPerFacetLimit || t.MaxEdges < 0 {
		return ErrSourceType
	}
	for c, n := range t.ClassBudget {
		if !c.valid() || n < 1 || n > MaxClaimsPerClass {
			return ErrSourceType
		}
	}
	for k, kr := range t.Kinds {
		if !slices.Contains(contract.Kinds(), k) || len(kr.Natives) == 0 || kr.MaxNative < 0 || kr.MaxNative > 256 {
			return ErrSourceType
		}
		for _, n := range kr.Natives {
			if !validTypeName(n) {
				return ErrSourceType
			}
		}
		allowed := contract.AttrKeys(k)
		for _, a := range kr.Attrs {
			if !slices.Contains(allowed, a) || a == "form" {
				return ErrSourceType
			}
		}
	}
	for _, r := range t.Rels {
		if !slices.Contains(contract.Rels(), r.Rel) || len(r.Reasons) == 0 {
			return ErrSourceType
		}
		if _, ok := t.Kinds[r.From]; !ok {
			return ErrSourceType
		}
		if _, ok := t.Kinds[r.To]; !ok {
			return ErrSourceType
		}
		for _, c := range r.Reasons {
			if !contract.ValidCode(c) {
				return ErrSourceType
			}
		}
	}
	for f, fr := range t.Fields {
		if !validTypeName(f) || !fr.Class.valid() {
			return ErrSourceType
		}
	}
	typesMu.Lock()
	defer typesMu.Unlock()
	if _, dup := types[t.Name]; dup {
		return ErrSourceType
	}
	c := t
	types[t.Name] = &c
	return nil
}

// clone returns a deep copy of a source type's table.
func (t SourceType) clone() SourceType {
	c := t
	if t.Kinds != nil {
		c.Kinds = make(map[contract.Kind]KindRule, len(t.Kinds))
		for k, kr := range t.Kinds {
			kr.Natives, kr.Forms, kr.Attrs = slices.Clone(kr.Natives), slices.Clone(kr.Forms), slices.Clone(kr.Attrs)
			c.Kinds[k] = kr
		}
	}
	c.Rels = make([]RelRule, len(t.Rels))
	for i, r := range t.Rels {
		r.Reasons = slices.Clone(r.Reasons)
		c.Rels[i] = r
	}
	if t.ClassBudget != nil {
		c.ClassBudget = make(map[ClaimClass]int, len(t.ClassBudget))
		for k, v := range t.ClassBudget {
			c.ClassBudget[k] = v
		}
	}
	if t.Fields != nil {
		c.Fields = make(map[string]FieldRule, len(t.Fields))
		for f, fr := range t.Fields {
			c.Fields[f] = fr
		}
	}
	return c
}

func lookupSourceType(name string) *SourceType {
	typesMu.RLock()
	defer typesMu.RUnlock()
	return types[name]
}

// validTypeName is [a-z0-9-]{1,16}.
func validTypeName(s string) bool {
	if len(s) < 1 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// peerPolicy is one row of the compiled peer policy table (design 3.3).
type peerPolicy struct {
	view      string
	viewV     int64
	kinds     map[contract.Kind]KindRule
	rels      []RelRule
	fields    map[string]FieldRule
	maxFacets int
	// maxEdges caps one batch's edges (A1G-6: a peer has its own budget,
	// a small multiple of its facet cap).
	maxEdges int
}

// peerPolicies is the compiled table keyed by view and view_v. Anything not
// listed has no permissions.
var peerPolicies = []*peerPolicy{
	{
		// graph v1 (Gluarr): services only, depends-on between the peer's
		// own entities, the four claim types, all weak.
		view: contract.ViewGraph, viewV: 1,
		kinds: map[contract.Kind]KindRule{
			contract.KindService: {Natives: []string{"peer"}, Attrs: []string{"app", "instance", "port", "proto"}},
		},
		rels: []RelRule{{Rel: contract.RelDependsOn, From: contract.KindService, To: contract.KindService}},
		fields: map[string]FieldRule{
			"endpoint": {Class: ClassEndpoint, Strength: Weak},
			"ip":       {Class: ClassIP, Strength: Weak},
			"fqdn":     {Class: ClassFQDN, Strength: Weak},
			"hostname": {Class: ClassHostname, Strength: Weak},
		},
		maxFacets: 2000,
		maxEdges:  8000,
	},
	{
		// entity-state v1 (Orbit): no facets, no edges; a status overlay
		// for linked Atlas IDs only (A8b).
		view: contract.ViewEntityState, viewV: 1,
		kinds: map[contract.Kind]KindRule{}, fields: map[string]FieldRule{}, maxFacets: 0,
	},
}

func peerPolicyFor(view string, viewV int64) *peerPolicy {
	for _, p := range peerPolicies {
		if p.view == view && p.viewV == viewV {
			return p
		}
	}
	return nil
}

// kindRule returns what the scope may say about kind k.
func (s Scope) kindRule(k contract.Kind) (KindRule, bool) {
	switch {
	case s.typ != nil:
		r, ok := s.typ.Kinds[k]
		return r, ok
	case s.pol != nil:
		r, ok := s.pol.kinds[k]
		return r, ok
	}
	return KindRule{}, false
}

// field returns the claim class and strength of a connector field.
func (s Scope) field(name string) (FieldRule, bool) {
	switch {
	case s.typ != nil:
		r, ok := s.typ.Fields[name]
		return r, ok
	case s.pol != nil:
		r, ok := s.pol.fields[name]
		return r, ok
	}
	return FieldRule{}, false
}

// relAllowed reports whether the scope may state rel from kind a to kind b
// with reason (peers give no reason table: their evidence reason is checked
// against the code grammar only).
func (s Scope) relAllowed(rel contract.Rel, a, b contract.Kind, reason string) bool {
	var rules []RelRule
	switch {
	case s.typ != nil:
		rules = s.typ.Rels
	case s.pol != nil:
		rules = s.pol.rels
	}
	for _, r := range rules {
		if r.Rel != rel || r.From != a || r.To != b {
			continue
		}
		if s.pol != nil || slices.Contains(r.Reasons, reason) {
			return true
		}
	}
	return false
}

// DefaultMaxBatchFacets and DefaultMaxBatchEdges are the documented batch
// caps (design 5.2); a batch over them fails whole with reason over-limit.
const (
	DefaultMaxBatchFacets = 20000
	DefaultMaxBatchEdges  = 50000
)

// maxEdges is the batch edge cap: the peer policy's, else the type's (at
// most the default), else the default.
func (s Scope) maxEdges() int {
	switch {
	case s.pol != nil:
		return s.pol.maxEdges
	case s.typ != nil && s.typ.MaxEdges > 0:
		return min(s.typ.MaxEdges, DefaultMaxBatchEdges)
	}
	return DefaultMaxBatchEdges
}

// keepsStubs reports whether the scope makes and keeps stubs (R1112-N-2):
// only an own scope whose source type has a field of class uid and
// strength strong. pickAll tells two instances of a base apart only by
// strong uid claims, so in any other scope every reading agrees with every
// stub, and a stub never changes where a reading lands (R13C-E-1): a
// peer's claims are always weak (Batch), whatever its policy says, and an
// own type without such a field never makes a strong uid claim. It is
// decided per type, never per item: in a type with the field, a stub
// without uids still holds its instance number.
func (s Scope) keepsStubs() bool {
	if s.class != ClassOwn || s.typ == nil {
		return false
	}
	for _, fr := range s.typ.Fields {
		if fr.Class == ClassUID && fr.Strength == Strong {
			return true
		}
	}
	return false
}

// DefaultMaxBatchClaimBytes is the documented per-batch claim byte cap (A2
// design 5.1, 12): about 1,036 claims at the 253-byte fqdn ceiling. A type
// may lower it, never raise it.
const DefaultMaxBatchClaimBytes = 256 << 10

// maxClaimBytes is the batch claim byte cap, or 0 for none: in an own
// scope the type's, at most the default (0: the default). A peer scope has
// none: its claims are bounded by its policy's facet cap, the contract
// decoder's MaxClaims per entity and MaxClaimsPerFacetLimit per facet in
// Batch, and its claim scan is the A1 behaviour (homelab/1); A8 gives the
// peer policy its own byte cap.
func (s Scope) maxClaimBytes() int {
	if s.typ == nil || legacyLimitTypes[s.typ.Name] {
		return 0
	}
	if s.typ.MaxBatchClaimBytes > 0 {
		return min(s.typ.MaxBatchClaimBytes, DefaultMaxBatchClaimBytes)
	}
	return DefaultMaxBatchClaimBytes
}

// maxClaimsPerFacet is a facet's raw claim cap: the type's (0:
// SizeBoundClaims), else MaxClaimsPerFacetLimit.
func (s Scope) maxClaimsPerFacet() int {
	if s.typ == nil || legacyLimitTypes[s.typ.Name] {
		return MaxClaimsPerFacetLimit
	}
	return s.typ.maxClaims()
}

// legacyLimitTypes names the A1 test fixture types whose pinned tests
// predate the A2 claim limits: they keep the A1 behaviour (no claim byte
// cap, MaxClaimsPerFacetLimit raw claims per facet). It is a test hook:
// empty in production and written only by this package's _test files
// (TestLegacyLimitTypesTestOnly checks that no other file names it), so a
// registered type can never opt out of the limits.
var legacyLimitTypes map[string]bool

// classBudget is the raw claim cap of class c on one facet in the scope:
// the type's (classBudget), else none beyond maxClaimsPerFacet.
func (s Scope) classBudget(c ClaimClass) int {
	if s.typ == nil || legacyLimitTypes[s.typ.Name] {
		return MaxClaimsPerFacetLimit
	}
	return s.typ.classBudget(c)
}

// maxClaims is the type's per-facet raw claim cap.
func (t *SourceType) maxClaims() int {
	if t.MaxClaimsPerFacet > 0 {
		return t.MaxClaimsPerFacet
	}
	return SizeBoundClaims
}

// classBudget is the raw claim cap of class c on one facet of the type.
func (t *SourceType) classBudget(c ClaimClass) int {
	n := t.maxClaims()
	if b, ok := t.ClassBudget[c]; ok {
		n = min(n, b)
	}
	return n
}

// claimCeiling is the raw length ceiling of class c in the scope: the
// own-scope ceiling (at most what normClaim accepts), or for a peer what
// normClaim accepts, so a peer keeps every A1 length.
func (s Scope) claimCeiling(c ClaimClass) int {
	if s.class == ClassPeer {
		return maxAcceptedRaw(c)
	}
	return min(ClaimCeiling(c), maxAcceptedRaw(c))
}

// maxNative is the longest native value of kind rule kr in bytes.
func (kr KindRule) maxNative() int {
	if kr.MaxNative > 0 {
		return min(kr.MaxNative, 256)
	}
	return 256
}

func (s Scope) maxFacets() int {
	switch {
	case s.typ != nil && s.typ.MaxFacets > 0:
		return min(s.typ.MaxFacets, DefaultMaxBatchFacets)
	case s.pol != nil:
		return s.pol.maxFacets
	}
	return DefaultMaxBatchFacets
}
