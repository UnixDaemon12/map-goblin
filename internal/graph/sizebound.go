package graph

import (
	"cmp"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// SizeBoundClaims is the default per-facet claim budget (A2 design 10.3):
// a source type's MaxClaimsPerFacet when it sets none. Batch enforces the
// type's budget on raw claims (claimPrecheck), so the bound holds for any
// batch, whatever its mapper does.
const SizeBoundClaims = 24

// sizeInstanceDigits is the instance number SizeBound writes after '#' in
// a facet native key: ten digits, more than any int32 instance count.
const sizeInstanceDigits = "9999999999"

// SizeBound returns upper bounds, in bytes, on what one facet (F), one
// tombstone (T) and one stub (S) of the registered source type typ add to
// its section file, for the worst kind of the type (A2 design 5.3). Each is
// measured through the real section encoder (MarshalSection) on a built
// worst case: the longest native key the kind's MaxNative allows, with an
// instance number; a label and every allowed attribute at the value caps
// with the costliest escaping; the type's claim budget (MaxClaimsPerFacet
// and ClassBudget, both enforced by Batch) filled with the costliest
// claims at their class ceilings, the network-scoped ones carrying the
// longest network native; every unread relation, a status and every
// lifecycle time set. A tombstone and a stub keep only the strong uid
// claims, so ClassBudget[ClassUID] bounds T and S. S is 0 when the type
// keeps no stubs. F leaves out the item's edges, which EdgeSizeBound
// bounds one by one. The error is ErrSourceType for an unregistered type.
//
// The size rule the A2 tables are checked against (design 12) is
// SectionBound(typ) < 0.75 x MaxSectionBytes, where SectionBound is
// MaxFacets x max(F+T+S, 2F+S) + MaxEdges x EdgeSizeBound.
func SizeBound(typ string) (F, T, S int, err error) {
	st := lookupSourceType(typ)
	if st == nil {
		return 0, 0, 0, ErrSourceType
	}
	return sizeBound(st, st.maxClaims())
}

// SizeBoundN is SizeBound for a per-facet claim budget of claims (0 to
// MaxClaimsPerFacetLimit) in place of the type's MaxClaimsPerFacet; the
// type's ClassBudget still applies.
func SizeBoundN(typ string, claims int) (F, T, S int, err error) {
	st := lookupSourceType(typ)
	if st == nil || claims < 0 || claims > MaxClaimsPerFacetLimit {
		return 0, 0, 0, ErrSourceType
	}
	return sizeBound(st, claims)
}

// SectionBound returns the left side of the design-12 size rule for the
// registered source type typ: MaxFacets x max(F+T+S, 2F+S) + MaxEdges x E,
// with the batch caps an own scope of the type enforces (MaxFacets and
// MaxEdges, their defaults when unset) and F, T, S and E from SizeBound and
// EdgeSizeBound. The 2F term covers an accept-drop fetch. A table passes
// when it is below 0.75 x MaxSectionBytes.
func SectionBound(typ string) (int, error) {
	st := lookupSourceType(typ)
	if st == nil {
		return 0, ErrSourceType
	}
	F, T, S, err := sizeBound(st, st.maxClaims())
	if err != nil {
		return 0, err
	}
	E, err := EdgeSizeBound(typ)
	if err != nil {
		return 0, err
	}
	sc := Scope{class: ClassOwn, name: "atlas." + typ + ".1", typ: st}
	return sc.maxFacets()*max(F+T+S, 2*F+S) + sc.maxEdges()*E, nil
}

func sizeBound(st *SourceType, claims int) (F, T, S int, err error) {
	sc := Scope{class: ClassOwn, name: "atlas." + st.Name + ".1", typ: st}
	netNative := worstNative(st, contract.KindNetwork)
	fcs := worstClaims(st, netNative, false, claims)
	ucs := worstClaims(st, "", true, claims)
	for k, kr := range st.Kinds {
		it := worstItem(k, kr, fcs)
		f, err := itemBytes(sc, it)
		if err != nil {
			return 0, 0, 0, err
		}
		tomb := worstItem(k, kr, ucs)
		tomb = tomb.trimmed()
		t, err := itemBytes(sc, tomb)
		if err != nil {
			return 0, 0, 0, err
		}
		F, T = max(F, f), max(T, t)
		if sc.keepsStubs() {
			w := worstItem(k, kr, ucs)
			stub := w.stub()
			s, err := stubBytes(sc, stub)
			if err != nil {
				return 0, 0, 0, err
			}
			S = max(S, s)
		}
	}
	return F, T, S, nil
}

// EdgeSizeBound returns an upper bound, in bytes, on what one edge listed
// by an item of the registered source type typ adds to its section file:
// the longest relation, reason and target native key of the type's table,
// a need, a claimed confidence and both times set.
func EdgeSizeBound(typ string) (int, error) {
	st := lookupSourceType(typ)
	if st == nil {
		return 0, ErrSourceType
	}
	sc := Scope{class: ClassOwn, name: "atlas." + typ + ".1", typ: st}
	to := ""
	for k := range st.Kinds {
		if n := worstNative(st, k); len(n) > len(to) {
			to = n
		}
	}
	e := ItemEdge{To: to, Need: contract.NeedHard, Claimed: longestConfidence(), HasClaimed: true,
		Seen: sizeTime, StaleSince: sizeTime}
	for _, r := range st.Rels {
		if len(r.Rel) > len(e.Rel) {
			e.Rel = r.Rel
		}
		for _, c := range r.Reasons {
			if len(c) > len(e.Reason) {
				e.Reason = c
			}
		}
	}
	base := Item{Native: "x", Base: "x", Kind: contract.KindHost}
	one, two := base, base
	one.Edges = []ItemEdge{e}
	two.Edges = []ItemEdge{e, e}
	a, err := sizeOfSection(&Section{Scope: sc, Items: []Item{one}})
	if err != nil {
		return 0, err
	}
	b, err := sizeOfSection(&Section{Scope: sc, Items: []Item{two}})
	if err != nil {
		return 0, err
	}
	return b - a, nil
}

// sizeTime is a set time; every contract time has the same encoded length.
var sizeTime = contract.UnixTime(253402300799)

// worstEscape is a printable byte the encoder writes as two.
const worstEscape = `"`

// worstNative returns the longest facet native key kind k of st can have:
// its longest native type, a value of the kind's MaxNative bytes at its
// costliest escaping, and an instance number. "" when st has no such kind.
func worstNative(st *SourceType, k contract.Kind) string {
	kr, ok := st.Kinds[k]
	if !ok {
		return ""
	}
	typ := ""
	for _, n := range kr.Natives {
		if len(n) > len(typ) {
			typ = n
		}
	}
	return typ + "/" + worstClean(kr.maxNative()) + "#" + sizeInstanceDigits
}

// worstClean returns the clean value (contract.Clean keeps it: at most
// contract.MaxValueRunes runes) of at most maxBytes bytes that the encoder
// writes longest: a mix of escaped bytes and four-byte runes, found by
// trying every count of escaped bytes.
func worstClean(maxBytes int) string {
	best, bestN := "", -1
	for a := 0; a <= min(contract.MaxValueRunes, maxBytes); a++ {
		r := min(contract.MaxValueRunes-a, (maxBytes-a)/4)
		rem := maxBytes - a - 4*r
		tail := ""
		if contract.MaxValueRunes-a-r > 0 {
			tail = [...]string{"", "a", "\u00e9", "\u20ac"}[min(rem, 3)]
		}
		if n := 2*a + 4*r + len(tail); n > bestN {
			best = strings.Repeat(worstEscape, a) + strings.Repeat("\U0001F600", r) + tail
			bestN = n
		}
	}
	return best
}

// worstValue returns a value of class c at least as long, encoded, as any
// canonical value Batch keeps for a raw value within the class ceiling.
// Canonical forms are never longer than their raw value but for a MAC
// (17 bytes, the ceiling) and an IPv6 address (at most 39 bytes, 41
// bracketed, at most two more than written), so the bounds below hold;
// uid values and share paths may hold bytes the encoder escapes.
func worstValue(c ClaimClass) string {
	switch c {
	case ClassUID:
		// type (at most 16) ':' value (at most 128 printable bytes).
		return strings.Repeat("a", 16) + ":" + strings.Repeat(worstEscape, 128)
	case ClassMAC:
		return strings.Repeat("a", CeilingMAC)
	case ClassIP:
		return strings.Repeat("a", CeilingIP)
	case ClassEndpoint:
		// A bracketed IPv6 host can grow by up to two bytes.
		return strings.Repeat("a", CeilingEndpoint+2)
	case ClassShare:
		// proto ':' host ':' path, at most the ceiling plus an IPv6 host's
		// growth of two. Only escaped path bytes encode longer than they
		// are, and a clean path holds at most MaxValueRunes runes, '/'
		// first: so the worst is 127 escaped bytes after the rest plain.
		p := "/" + strings.Repeat(worstEscape, contract.MaxValueRunes-1)
		return strings.Repeat("a", CeilingShare+2-len(p)) + p
	case ClassFQDN:
		// The canonical form drops the one trailing dot CeilingFQDN allows.
		return strings.Repeat("a", CeilingFQDN-1)
	case ClassHostname:
		return strings.Repeat("a", CeilingHostname)
	}
	return ""
}

// worstClaims returns the costliest claims, encoded, that one facet of st
// can keep within a budget of claims: for each class the costliest field
// (with uidOnly, strong uid fields only, what tombstones and stubs keep,
// and no net; else every field, with net as the network of the classes
// that can be network-scoped), repeated up to the class's budget (the
// smaller of claims and its ClassBudget), the costliest first, at most
// claims in all. The claims need not be distinct: the encoder does not
// care, and a real facet's distinct claims are no longer.
func worstClaims(st *SourceType, net string, uidOnly bool, claims int) []Claim {
	type cand struct {
		c Claim
		n int
	}
	best := map[ClaimClass]cand{}
	for _, fr := range st.Fields {
		if uidOnly && (fr.Class != ClassUID || fr.Strength != Strong) {
			continue
		}
		c := Claim{Class: fr.Class, Value: worstValue(fr.Class), Strength: fr.Strength}
		if !uidOnly && (fr.Class == ClassIP || fr.Class == ClassMAC || fr.Class == ClassEndpoint) {
			c.Net = net
		}
		w := graphWriter{}
		w.claims([]Claim{c})
		if b, ok := best[fr.Class]; !ok || len(w.b) > b.n {
			best[fr.Class] = cand{c, len(w.b)}
		}
	}
	var all []cand
	for class, b := range best {
		k := claims
		if v, ok := st.ClassBudget[class]; ok {
			k = min(k, v)
		}
		for range k {
			all = append(all, b)
		}
	}
	slices.SortStableFunc(all, func(a, b cand) int {
		return cmp.Or(cmp.Compare(b.n, a.n), cmp.Compare(a.c.Class, b.c.Class))
	})
	out := make([]Claim, 0, min(len(all), claims))
	for _, a := range all[:min(len(all), claims)] {
		out = append(out, a.c)
	}
	return out
}

// worstItem builds the worst-case item of kind k carrying the claims cs.
func worstItem(k contract.Kind, kr KindRule, cs []Claim) Item {
	typ := ""
	for _, n := range kr.Natives {
		if len(n) > len(typ) {
			typ = n
		}
	}
	base := typ + "/" + worstClean(kr.maxNative())
	it := Item{Native: base + "#" + sizeInstanceDigits, Base: base, Kind: k, Ref: kr.Ref,
		Label:      strings.Repeat("\U0001F600", contract.MaxValueRunes),
		LabelFlags: contract.CleanTruncated | contract.CleanNonASCII | contract.CleanMixedScript,
		Status:     contract.StatusUnknown, HasStatus: true, KeyFlood: true, Unread: contract.Rels(),
		Seen: sizeTime, StaleSince: sizeTime, MissedAt: sizeTime, Gone: sizeTime}
	for _, f := range kr.Forms {
		if len(f) > len(it.Form) {
			it.Form = f
		}
	}
	if len(kr.Attrs) > 0 {
		it.Attrs = make(map[string]string, len(kr.Attrs))
		for _, a := range kr.Attrs {
			it.Attrs[a] = worstAttr(k, a)
		}
	}
	if len(cs) > 0 {
		it.Claims = slices.Clone(cs)
	}
	return it
}

// maxShortAttr bounds the encoded length of an attribute value that is not
// free text: enumerations, integers, CIDR prefixes (43 bytes at most) and
// statuses.
const maxShortAttr = 64

// worstAttr returns the costliest value attribute a of kind k may hold: a
// free-text attribute (one that keeps 128 four-byte runes) at the value
// caps, any other at maxShortAttr plain bytes.
func worstAttr(k contract.Kind, a string) string {
	long := strings.Repeat("\U0001F600", contract.MaxValueRunes)
	if contract.ValidAttr(k, a, long) {
		return long
	}
	return strings.Repeat("a", maxShortAttr)
}

// longestConfidence returns the confidence with the longest wire name.
func longestConfidence() contract.Confidence {
	var best contract.Confidence
	for c := contract.Confidence(0); c < 16; c++ {
		if len(c.String()) > len(best.String()) {
			best = c
		}
	}
	return best
}

// itemBytes returns what one more copy of it adds to a section of sc.
func itemBytes(sc Scope, it Item) (int, error) {
	a, err := sizeOfSection(&Section{Scope: sc, Items: []Item{it}})
	if err != nil {
		return 0, err
	}
	b, err := sizeOfSection(&Section{Scope: sc, Items: []Item{it, it}})
	if err != nil {
		return 0, err
	}
	return b - a, nil
}

// stubBytes returns what one more copy of st adds to a section of sc.
func stubBytes(sc Scope, st Stub) (int, error) {
	a, err := sizeOfSection(&Section{Scope: sc, Stubs: []Stub{st}})
	if err != nil {
		return 0, err
	}
	b, err := sizeOfSection(&Section{Scope: sc, Stubs: []Stub{st, st}})
	if err != nil {
		return 0, err
	}
	return b - a, nil
}

func sizeOfSection(s *Section) (int, error) {
	b, err := MarshalSection(s, 1, sizeTime)
	return len(b), err
}
