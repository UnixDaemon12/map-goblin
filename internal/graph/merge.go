package graph

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Rule names what backs an identity join (design 4.2).
type Rule uint8

// Join rules, in tie-break order.
const (
	_ Rule = iota // no rule: the zero value
	// RuleUID (R1): strong uid = strong uid; observed.
	RuleUID
	// RuleMAC (R2): mac with a strong endpoint; strong-strong observed,
	// strong-medium inferred.
	RuleMAC
	// RuleMACIP (R3): medium mac and the same medium IP@scope, both fresh;
	// inferred.
	RuleMACIP
	// RuleIPName (R4): medium IP@scope and the same fqdn or hostname, both
	// fresh; inferred.
	RuleIPName
	// RuleRef (R5): a ref facet and a facet of the same kind sharing a
	// strong or medium key; inferred.
	RuleRef
	// RuleMerge: a merge decision; declared.
	RuleMerge
	// RuleConfirm: a confirmed cross-tool join; inferred for ever.
	RuleConfirm
)

var ruleReasons = [...]string{"", "match.uid", "match.mac", "match.mac-ip", "match.ip-name", "match.ref",
	"decision.merge", "decision.confirm"}

// Reason returns the rule's reason code, shown as a join's reason.
func (r Rule) Reason() string {
	if int(r) < len(ruleReasons) {
		return ruleReasons[r]
	}
	return ""
}

// Conflict codes (design 4.3).
const (
	ConflictSameSource    = "conflict.same-source"
	ConflictContradiction = "conflict.contradiction"
	ConflictKind          = "conflict.kind"
	ConflictSplit         = "conflict.split"
	ConflictAmbiguousRef  = "conflict.ambiguous-ref"
	ConflictKeyFlood      = "conflict.key-flood"
	ConflictTooBig        = "conflict.too-big"
	ConflictDecision      = "conflict.decision"
	ConflictPeer          = "conflict.peer"
	ConflictPeerClaim     = "conflict.peer-claim-changed"
	ConflictCycle         = "conflict.cycle"
	ConflictMany          = "conflict.many"
	// ConflictBridge: medium MAC claims would bridge two strong groups that
	// no strong-strong link joins (H4); nothing in the component unions.
	ConflictBridge = "conflict.bridge"
	// ConflictSinkless: a connected-via component with no sink, so no root
	// to measure cut-offs against (SECU-9); impact reports no cut-off in it.
	ConflictSinkless = "conflict.sinkless"
	// ConflictNonIdentifying: a key value claimed by more than MaxClaimants
	// own facets, one of them a strong claimant. The value is unused, as
	// every non-identifying value is; the conflict (over its strong
	// claimants) keeps a crowd that spoofs a strong key from silently
	// removing that key's joins (A1G-11). ignore-key or accept-conflict
	// resolve it.
	ConflictNonIdentifying = "conflict.non-identifying"
)

// MaxComponent is the most facets one automatic component may union.
const MaxComponent = 64

// keyID is one key value: its class, canonical value and network scope.
type keyID struct {
	class  ClaimClass
	value  string
	kscope string
}

func compareKeyID(a, b keyID) int {
	return cmp.Or(cmp.Compare(a.class, b.class), strings.Compare(a.value, b.value), strings.Compare(a.kscope, b.kscope))
}

// claimant is one facet's claim on a key, with its effective strength.
type claimant struct {
	f int
	s Strength
}

// join is one identity join between two builder facets.
type join struct {
	a, b int
	rule Rule
	key  keyID
	conf contract.Confidence
}

// phaseOf orders the merge phases (design 4.2 step 4): networks first, so
// network scopes resolve before addresses are compared.
func phaseOf(k contract.Kind, form string) int {
	switch k {
	case contract.KindNetwork:
		return 0
	case contract.KindDevice:
		return 1
	case contract.KindStorage:
		if form == "disk" {
			return 1
		}
		return 3
	case contract.KindHost:
		return 2
	case contract.KindShare, contract.KindContainer, contract.KindService:
		return 4
	case contract.KindRoute:
		return 5
	}
	return 6
}

const phases = 7

// find returns the canonical root of facet i: the smallest facet index (and
// so the smallest facet key) of its set.
func (b *builder) find(i int) int {
	for b.parent[i] != i {
		b.parent[i] = b.parent[b.parent[i]]
		i = b.parent[i]
	}
	return i
}

// union joins the sets of a and b; the smaller root stays.
func (b *builder) union(a, c int) {
	ra, rc := b.find(a), b.find(c)
	if ra == rc {
		return
	}
	if rc < ra {
		ra, rc = rc, ra
	}
	b.parent[rc] = ra
	b.members[ra] = append(b.members[ra], b.members[rc]...)
	b.members[rc] = nil
}

// cannotLink reports whether two facets may never share an entity, and
// why: two non-ref facets of one scope (same-source), two kinds (kind), a
// split or reject (split), or strong uids of one type that share no value
// (same-source; SECU-8: a restored or cloned VM keeps its MAC).
func (b *builder) cannotLink(i, j int) (string, bool) {
	fi, fj := &b.f[i], &b.f[j]
	if fi.kind != fj.kind {
		return ConflictKind, true
	}
	if code, ok := b.cannot[pairOf(i, j)]; ok {
		return code, true
	}
	if !fi.ref && !fj.ref && fi.key.Scope == fj.key.Scope {
		return ConflictSameSource, true
	}
	if uidMismatch(fi.claims, fj.claims) {
		return ConflictSameSource, true
	}
	return "", false
}

func pairOf(i, j int) [2]int {
	if i > j {
		i, j = j, i
	}
	return [2]int{i, j}
}

// uidMismatch reports whether two claim sets hold strong uids of one type
// with no value in common. It scans the (short) claim lists in place,
// allocating nothing (P-1 of the 968d738 performance check).
func uidMismatch(a, c []Claim) bool {
	for i := range a {
		if !strongUID(a[i]) {
			continue
		}
		t := uidType(a[i].Value)
		if slices.ContainsFunc(a[:i], func(x Claim) bool { return strongUID(x) && uidType(x.Value) == t }) {
			continue // type t was decided at its first claim
		}
		inC, shared := false, false
		for _, z := range c {
			if !strongUID(z) || uidType(z.Value) != t {
				continue
			}
			inC = true
			if slices.ContainsFunc(a[i:], func(x Claim) bool { return strongUID(x) && x.Value == z.Value }) {
				shared = true
				break
			}
		}
		if inC && !shared {
			return true
		}
	}
	return false
}

func strongUID(x Claim) bool { return x.Class == ClassUID && x.Strength == Strong }

// allowedUnion checks a candidate union of root sets (design 4.2 step 5):
// no cannot-link pair inside, one kind, and, when capped, at most
// MaxComponent facets. It returns the conflict code of the first fault.
func (b *builder) allowedUnion(roots []int, capped bool) (string, bool) {
	var fs []int
	for _, r := range roots {
		fs = append(fs, b.members[r]...)
	}
	if capped && len(fs) > MaxComponent {
		return ConflictTooBig, false
	}
	worst := ""
	for x := 0; x < len(fs); x++ {
		for y := x + 1; y < len(fs); y++ {
			if b.find(fs[x]) == b.find(fs[y]) {
				continue
			}
			if code, bad := b.cannotLink(fs[x], fs[y]); bad && (worst == "" || codeRank(code) < codeRank(worst)) {
				worst = code
			}
		}
	}
	return worst, worst == ""
}

// codeRank orders conflict codes when several apply to one component.
func codeRank(code string) int {
	switch code {
	case ConflictKind:
		return 0
	case ConflictSplit:
		return 1
	case ConflictContradiction:
		return 2
	case ConflictSameSource:
		return 3
	}
	return 4
}

// facetsOf returns the sorted facets of a set of roots.
func (b *builder) facetsOf(roots []int) []int {
	var fs []int
	for _, r := range roots {
		fs = append(fs, b.members[r]...)
	}
	slices.Sort(fs)
	return fs
}

// conflict records a conflict over builder facets.
func (b *builder) conflict(code string, fs []int) {
	keys := make([]FacetKey, 0, len(fs))
	peer := false
	for _, f := range fs {
		keys = append(keys, b.f[f].key)
		peer = peer || b.f[f].peer
	}
	slices.SortFunc(keys, compareFacetKey)
	keys = slices.CompactFunc(keys, func(a, c FacetKey) bool { return a == c })
	id := b.in.Key.Conflict(code, keys)
	c := Conflict{ID: id, Code: code, Facets: keys}
	// Any conflict over a peer facet (a peer facet's conflict.key-flood
	// too, A1S-8) goes to the peer list, capped per peer scope, so a peer
	// can never push Atlas's own conflicts out (H2).
	if code == ConflictPeer || code == ConflictPeerClaim || peer {
		b.peerConflicts[id] = c
		return
	}
	b.conflicts[id] = c
}

// applyMerges applies merge decisions as all-or-nothing components (CONS-7):
// the merges whose present facets overlap form one component; if its union
// would break a cannot-link rule, every merge in it is refused with one
// conflict.decision, so which merge loses never depends on order.
func (b *builder) applyMerges(merges []Decision) {
	tmp := make([]int, len(b.f))
	for i := range tmp {
		tmp[i] = i
	}
	tfind := func(i int) int {
		for tmp[i] != i {
			tmp[i] = tmp[tmp[i]]
			i = tmp[i]
		}
		return i
	}
	var present [][]int
	for _, d := range merges {
		var fs []int
		for _, k := range d.Facets {
			if i, ok := b.byKey[k]; ok && !b.f[i].peer {
				fs = append(fs, i)
			}
		}
		slices.Sort(fs)
		present = append(present, fs)
		if len(fs) < 2 {
			continue // a dormant merge: fewer than two of its facets are present
		}
		for _, f := range fs[1:] {
			ra, rb := tfind(fs[0]), tfind(f)
			if ra != rb {
				tmp[max(ra, rb)] = min(ra, rb)
			}
		}
	}
	comps := map[int][]int{} // component root -> merge indexes
	for i, fs := range present {
		if len(fs) >= 2 {
			comps[tfind(fs[0])] = append(comps[tfind(fs[0])], i)
		}
	}
	keys := make([]int, 0, len(comps))
	for k := range comps {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		var roots []int
		for _, mi := range comps[k] {
			for _, f := range present[mi] {
				if r := b.find(f); !slices.Contains(roots, r) {
					roots = append(roots, r)
				}
			}
		}
		slices.Sort(roots)
		if _, ok := b.allowedUnion(roots, false); !ok {
			b.conflict(ConflictDecision, b.facetsOf(roots))
			continue
		}
		for _, mi := range comps[k] {
			fs := present[mi]
			for _, f := range fs[1:] {
				b.joins = append(b.joins, join{a: fs[0], b: f, rule: RuleMerge, conf: contract.ConfidenceDeclared})
				b.union(fs[0], f)
			}
		}
	}
}

// computeKeys computes each facet's keys. With nets false only the keys
// that do not depend on a network scope are made (they exist before the
// network phase); with nets true the network-scoped ones of every facet
// but networks are added. Network facets' network-scoped claims never link.
func (b *builder) computeKeys(nets bool) []keyID {
	var added []keyID
	for i := range b.f {
		f := &b.f[i]
		for j, c := range f.claims {
			if netScoped(c) != nets {
				continue
			}
			if nets && f.kind == contract.KindNetwork {
				continue
			}
			k := keyID{class: c.Class, value: c.Value}
			if nets {
				k.kscope = b.netScope(i, c)
			}
			raw := c.Strength
			if f.raw != nil {
				raw = f.raw[j]
			}
			f.keys = append(f.keys, keyClaim{k: k, s: c.Strength, raw: raw})
			cl := claimant{f: i, s: c.Strength}
			if f.peer {
				b.peerClaimants[k] = appendClaimant(b.peerClaimants[k], cl)
			} else {
				if _, ok := b.claimants[k]; !ok {
					added = append(added, k)
				}
				b.claimants[k] = appendClaimant(b.claimants[k], cl)
			}
		}
	}
	slices.SortFunc(added, compareKeyID)
	return slices.CompactFunc(added, func(a, c keyID) bool { return a == c })
}

// appendClaimant adds a claimant, keeping one entry per facet with its
// strongest strength.
func appendClaimant(cs []claimant, c claimant) []claimant {
	for i := range cs {
		if cs[i].f == c.f {
			cs[i].s = max(cs[i].s, c.s)
			return cs
		}
	}
	return append(cs, c)
}

// netScope returns the network scope of a network-scoped claim of facet i
// (design 4.1): its own network facet; else, for an IP, the smallest
// first-party vlan or subnet network containing it; else `global` for a
// public address and `unscoped-v4` or `unscoped-v6` for a private one. A
// locally administered MAC is a key only within its (scope, network).
func (b *builder) netScope(i int, c Claim) string {
	f := &b.f[i]
	net := ""
	if c.Net != "" {
		if j, ok := b.byKey[FacetKey{Scope: f.key.Scope, Native: c.Net}]; ok && b.f[j].kind == contract.KindNetwork {
			net = "n:" + b.rootKey(j)
		}
	}
	if c.Class == ClassMAC {
		if net == "" {
			net = "-"
		}
		return "l:" + f.key.Scope + "|" + net
	}
	if net != "" {
		return net
	}
	a, ok := ipOf(c)
	if !ok {
		return "global"
	}
	best, bestBits := "", -1
	for _, n := range b.nets {
		if n.prefix.Contains(a) && (n.prefix.Bits() > bestBits || n.prefix.Bits() == bestBits && n.root < best) {
			best, bestBits = n.root, n.prefix.Bits()
		}
	}
	switch {
	case best != "":
		return "n:" + best
	case a.IsPrivate() && a.Is4():
		return "unscoped-v4"
	case a.IsPrivate():
		return "unscoped-v6"
	}
	return "global"
}

// rootKey is the network scope name of a network facet's set: its root's
// facet key (scope strings hold no space).
func (b *builder) rootKey(j int) string {
	r := &b.f[b.find(j)]
	return r.key.Scope + " " + r.key.Native
}

// firstPartyNet is a trusted vlan or subnet network with a cidr.
type firstPartyNet struct {
	prefix netip.Prefix
	root   string
}

// collectNets lists the first-party networks after the network phase.
func (b *builder) collectNets() {
	seen := map[string]bool{}
	for i := range b.f {
		f := &b.f[i]
		if f.kind != contract.KindNetwork || !f.trusted || (f.form != "vlan" && f.form != "subnet") {
			continue
		}
		p, err := netip.ParsePrefix(f.attrs["cidr"])
		if err != nil {
			continue
		}
		root := b.rootKey(i)
		k := p.String() + " " + root
		if !seen[k] {
			seen[k] = true
			b.nets = append(b.nets, firstPartyNet{prefix: p, root: root})
		}
	}
	slices.SortFunc(b.nets, func(x, y firstPartyNet) int {
		return cmp.Or(strings.Compare(x.prefix.String(), y.prefix.String()), strings.Compare(x.root, y.root))
	})
}

// markOffending decides which key values never link (design 4.2 step 3, with
// H2: over non-peer claimants only) and raises their conflicts. A value
// claimed by more than MaxClaimants facets is non-identifying: unused; it
// raises conflict.non-identifying over its strong claimants when it has
// any (A1G-11), and nothing otherwise (a gateway IP, a shared VIP).
func (b *builder) markOffending(keys []keyID) {
	for _, k := range keys {
		if b.ignored(k) {
			b.offending[k] = true
			continue
		}
		cs := b.claimants[k]
		if len(cs) < 2 {
			continue
		}
		if len(cs) > MaxClaimants {
			b.offending[k] = true
			b.report.NonIdentifying++
			var strong []int
			for _, c := range cs {
				if c.s == Strong {
					strong = append(strong, c.f)
				}
			}
			if len(strong) > 0 {
				b.conflict(ConflictNonIdentifying, strong)
			}
			continue
		}
		code := ""
		consider := func(c string) {
			if code == "" || codeRank(c) < codeRank(code) {
				code = c
			}
		}
		for x := 0; x < len(cs); x++ {
			for y := x + 1; y < len(cs); y++ {
				if c, bad := b.cannotLink(cs[x].f, cs[y].f); bad {
					consider(c)
				}
			}
		}
		if k.class == ClassIP && b.contradiction(cs) {
			consider(ConflictContradiction)
		}
		if code != "" {
			b.offending[k] = true
			fs := make([]int, len(cs))
			for i, c := range cs {
				fs[i] = c.f
			}
			b.conflict(code, fs)
		}
	}
}

// contradiction reports whether one IP is bound to two different MACs: two
// claimant facets whose MAC claims share no value (the DHCP lease that
// changed hands). Weak claims count. A claimant counts while it is Live or
// Stale: a Stale facet's source could not be read, so nothing fresh says
// the contradiction is gone and the conflict stays open (design 4.3: never
// closed because data went stale, A1G-8); a Missing one was not seen by a
// complete fetch, which is fresh data that it left.
func (b *builder) contradiction(cs []claimant) bool {
	counts := func(f int) bool { s := b.f[f].state; return s == StateLive || s == StateStale }
	macs := func(f int) []string {
		var out []string
		for _, c := range b.f[f].claims {
			if c.Class == ClassMAC {
				out = append(out, c.Value)
			}
		}
		return out
	}
	for x := 0; x < len(cs); x++ {
		if !counts(cs[x].f) {
			continue
		}
		mx := macs(cs[x].f)
		if len(mx) == 0 {
			continue
		}
		for y := x + 1; y < len(cs); y++ {
			if !counts(cs[y].f) {
				continue
			}
			my := macs(cs[y].f)
			if len(my) == 0 {
				continue
			}
			shared := false
			for _, m := range mx {
				shared = shared || slices.Contains(my, m)
			}
			if !shared {
				return true
			}
		}
	}
	return false
}

// ignored reports whether an ignore-key decision names k.
func (b *builder) ignored(k keyID) bool {
	for _, ig := range b.ignores {
		if ig.Class == k.class && ig.Value == k.value && (ig.KeyScope == "" || ig.KeyScope == k.kscope) {
			return true
		}
	}
	return false
}

// usable reports whether facet i takes part in automatic linking in phase p:
// not a peer facet, in the phase, with keys.
func (b *builder) usable(i, p int) bool {
	f := &b.f[i]
	return !f.peer && f.phase == p && !f.keyFlood
}

// keyEdge is one facet-level link candidate of a tier.
type keyEdge struct {
	a, b   int
	key    keyID
	conf   contract.Confidence
	strong [2]bool // R2: which end is a strong claimant
}

// runPhase runs the tiers R1 to R5 over phase p. R3 and R4 link fresh
// facets only; after each, the same tier runs again over Live and Stale
// facets (with their claims' strengths before the stale weakening) to raise
// conflicts only, never to link: a conflict a fresh-only tier raised stays
// open while a claimant's source cannot be read, as contradiction's does
// (design 4.3 and 6.2 rule 4: never closed because data went stale; A1M-3).
func (b *builder) runPhase(p int) {
	for _, r := range []Rule{RuleUID, RuleMAC, RuleMACIP, RuleIPName, RuleRef} {
		b.runTier(r, b.tierEdges(p, r, false), true)
		if r == RuleMACIP || r == RuleIPName {
			b.runTier(r, b.tierEdges(p, r, true), false)
		}
	}
}

// tierEdges lists the link candidates of tier r in phase p. With stale set
// (R3 and R4 only), Stale facets take part too, with the strengths their
// claims had before the stale weakening: the conflict-only pass.
func (b *builder) tierEdges(p int, r Rule, stale bool) []keyEdge {
	var out []keyEdge
	switch r {
	case RuleUID, RuleMAC:
		class := ClassUID
		if r == RuleMAC {
			class = ClassMAC
		}
		for _, k := range b.sortedKeys(class) {
			var cs []claimant
			for _, c := range b.claimants[k] {
				if b.usable(c.f, p) && !b.f[c.f].ref && (c.s == Strong || r == RuleMAC && c.s == Medium) {
					cs = append(cs, c)
				}
			}
			for x := 0; x < len(cs); x++ {
				for y := x + 1; y < len(cs); y++ {
					sx, sy := cs[x].s == Strong, cs[y].s == Strong
					if r == RuleMAC && !sx && !sy {
						continue // medium-medium links only through R3 (H4)
					}
					conf := contract.ConfidenceObserved
					if r == RuleMAC && !(sx && sy) {
						conf = contract.ConfidenceInferred
					}
					out = append(out, keyEdge{a: cs[x].f, b: cs[y].f, key: k, conf: conf, strong: [2]bool{sx, sy}})
				}
			}
		}
	case RuleMACIP, RuleIPName:
		out = b.pairEdges(p, r, stale)
	case RuleRef:
		for _, class := range []ClaimClass{ClassMAC, ClassIP, ClassEndpoint, ClassShare} {
			for _, k := range b.sortedKeys(class) {
				var cs []claimant
				for _, c := range b.claimants[k] {
					if b.usable(c.f, p) && c.s >= Medium {
						cs = append(cs, c)
					}
				}
				for x := 0; x < len(cs); x++ {
					for y := x + 1; y < len(cs); y++ {
						if !b.f[cs[x].f].ref && !b.f[cs[y].f].ref {
							continue
						}
						out = append(out, keyEdge{a: cs[x].f, b: cs[y].f, key: k, conf: contract.ConfidenceInferred})
					}
				}
			}
		}
	}
	return out
}

// pairEdges lists the link candidates of R3 or R4 in phase p (see
// tierEdges): two facets that both hold a key pair, (medium mac, medium ip)
// for R3 and (ip at least medium, name) for R4, with a group of 2 to
// MaxClaimants such facets per pair, give one candidate per facet pair of
// the group, keyed by the pair's first key, in (first key, second key,
// facets) order. The candidates come from the per-key claimant lists
// (A1K-GRA-3): the facet pairs that share a usable first key (at most
// MaxClaimants of them per key, or the key is offending), and of those the
// ones that also share a usable second key. The cost is linear in the
// claims (at most 28 facet pairs a key) plus the candidates, never the
// product of one facet's claims.
func (b *builder) pairEdges(p int, r Rule, stale bool) []keyEdge {
	strength := func(x keyClaim) Strength {
		if stale {
			return x.raw
		}
		return x.s
	}
	first := func(x keyClaim) bool {
		if r == RuleMACIP {
			return x.k.class == ClassMAC && strength(x) == Medium
		}
		return x.k.class == ClassIP && strength(x) >= Medium
	}
	second := func(y keyClaim) bool {
		if r == RuleMACIP {
			return y.k.class == ClassIP && strength(y) == Medium
		}
		return y.k.class.name()
	}
	// The facets holding each usable key in each role, ascending; keys no
	// other facet claims are left out (a group needs two facets).
	xs, ys := map[keyID][]int{}, map[keyID][]int{}
	var xkeys, ykeys []keyID
	add := func(m map[keyID][]int, keys *[]keyID, k keyID, i int) {
		l := m[k]
		if n := len(l); n > 0 && l[n-1] == i {
			return
		}
		if len(l) == 0 {
			*keys = append(*keys, k)
		}
		m[k] = append(l, i)
	}
	for i := range b.f {
		f := &b.f[i]
		if !b.usable(i, p) || f.ref || !(f.live || stale && f.state == StateStale) {
			continue
		}
		for _, x := range f.keys {
			isX, isY := first(x), second(x)
			if !isX && !isY || len(b.claimants[x.k]) < 2 || b.offending[x.k] {
				continue
			}
			if isX {
				add(xs, &xkeys, x.k, i)
			}
			if isY {
				add(ys, &ykeys, x.k, i)
			}
		}
	}
	// The facet pairs sharing a first key, then, for each, the second keys
	// it shares, in key order.
	pairs := map[[2]int][]keyID{}
	for _, k := range xkeys {
		fs := xs[k]
		if len(fs) > MaxClaimants {
			continue // never: markOffending made such a key offending
		}
		for x := 0; x < len(fs); x++ {
			for y := x + 1; y < len(fs); y++ {
				pairs[[2]int{fs[x], fs[y]}] = nil
			}
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	slices.SortFunc(ykeys, compareKeyID)
	for _, k := range ykeys {
		fs := ys[k]
		if len(fs) > MaxClaimants {
			continue // never, as above; such a group would be skipped
		}
		for x := 0; x < len(fs); x++ {
			for y := x + 1; y < len(fs); y++ {
				pk := [2]int{fs[x], fs[y]}
				if l, ok := pairs[pk]; ok {
					pairs[pk] = append(l, k)
				}
			}
		}
	}
	// Each first key's groups: the facets of its pairs sharing each second
	// key.
	var out []keyEdge
	slices.SortFunc(xkeys, compareKeyID)
	group := map[keyID][]int{}
	var seconds []keyID
	for _, k := range xkeys {
		fs := xs[k]
		if len(fs) > MaxClaimants {
			continue
		}
		seconds = seconds[:0]
		for x := 0; x < len(fs); x++ {
			for y := x + 1; y < len(fs); y++ {
				for _, sk := range pairs[[2]int{fs[x], fs[y]}] {
					g := group[sk]
					if len(g) == 0 {
						seconds = append(seconds, sk)
					}
					group[sk] = append(g, fs[x], fs[y])
				}
			}
		}
		slices.SortFunc(seconds, compareKeyID)
		for _, sk := range seconds {
			g := group[sk]
			delete(group, sk)
			slices.Sort(g)
			g = slices.Compact(g)
			if len(g) > MaxClaimants {
				continue
			}
			for x := 0; x < len(g); x++ {
				for y := x + 1; y < len(g); y++ {
					out = append(out, keyEdge{a: g[x], b: g[y], key: k, conf: contract.ConfidenceInferred})
				}
			}
		}
	}
	return out
}

// sortedKeys returns the non-offending keys of a class, sorted.
func (b *builder) sortedKeys(class ClaimClass) []keyID {
	var out []keyID
	for _, k := range b.keyList {
		if k.class == class && !b.offending[k] {
			out = append(out, k)
		}
	}
	return out
}

// runTier links the components of one tier, all or nothing: a component
// whose union is allowed is joined whole, with a join per key edge; any
// other raises one conflict and joins nothing. With link false it only
// raises the conflicts (R3 and R4's pass over Stale facets).
func (b *builder) runTier(r Rule, edges []keyEdge, link bool) {
	if len(edges) == 0 {
		return
	}
	// Components over current roots.
	idx := map[int]int{}
	var roots []int
	for _, e := range edges {
		for _, f := range []int{e.a, e.b} {
			if rt := b.find(f); !slicesHasKey(idx, rt) {
				idx[rt] = len(roots)
				roots = append(roots, rt)
			}
		}
	}
	comp := make([]int, len(roots))
	for i := range comp {
		comp[i] = i
	}
	cf := func(i int) int {
		for comp[i] != i {
			comp[i] = comp[comp[i]]
			i = comp[i]
		}
		return i
	}
	for _, e := range edges {
		x, y := cf(idx[b.find(e.a)]), cf(idx[b.find(e.b)])
		if x != y {
			comp[max(x, y)] = min(x, y)
		}
	}
	groups := map[int][]int{}
	for i, rt := range roots {
		groups[cf(i)] = append(groups[cf(i)], rt)
	}
	cedges := map[int][]keyEdge{}
	for _, e := range edges {
		if b.find(e.a) != b.find(e.b) {
			c := cf(idx[b.find(e.a)])
			cedges[c] = append(cedges[c], e)
		}
	}
	ckeys := make([]int, 0, len(groups))
	for c := range groups {
		ckeys = append(ckeys, c)
	}
	slices.SortFunc(ckeys, func(x, y int) int { return cmp.Compare(slices.Min(groups[x]), slices.Min(groups[y])) })
	for _, c := range ckeys {
		rs := groups[c]
		if len(rs) < 2 {
			continue
		}
		slices.Sort(rs)
		code, ok := b.allowedUnion(rs, true)
		if ok && r != RuleUID && !b.strongCore(rs, cedges[c]) {
			code, ok = ConflictBridge, false
		}
		if ok && r == RuleRef {
			n := 0
			for _, rt := range rs {
				for _, f := range b.members[rt] {
					if !b.f[f].ref {
						n++
						break
					}
				}
			}
			if n > 1 {
				code, ok = ConflictAmbiguousRef, false
			}
		}
		if !ok {
			b.conflict(code, b.facetsOf(rs))
			continue
		}
		if !link {
			continue
		}
		for _, e := range cedges[c] {
			b.joins = append(b.joins, join{a: e.a, b: e.b, rule: r, key: e.key, conf: e.conf})
		}
		for _, rt := range rs[1:] {
			b.union(rs[0], rt)
		}
	}
}

func slicesHasKey(m map[int]int, k int) bool { _, ok := m[k]; return ok }

// strongCore checks H4's rule for a component of tiers R2 to R5 (A1G-1):
// every root holding a strong claimant (holdsStrong) is linked to the other
// such roots through strong-strong edges of the component. Only R2 has
// such edges; R1 and merge decisions have already united what they link.
// Medium and ref facets attach to one strong group but never bridge two, so
// a self-reported MAC, IP or name can never pull another thing that has its
// own strong identity (a NAS, another cluster's VM) into an entity.
func (b *builder) strongCore(roots []int, edges []keyEdge) bool {
	var strongRoots []int
	for _, rt := range roots {
		if b.holdsStrong(rt) {
			strongRoots = append(strongRoots, rt)
		}
	}
	if len(strongRoots) < 2 {
		return true
	}
	adj := map[int][]int{}
	for _, e := range edges {
		if e.strong[0] && e.strong[1] {
			x, y := b.find(e.a), b.find(e.b)
			adj[x] = append(adj[x], y)
			adj[y] = append(adj[y], x)
		}
	}
	start := slices.Min(strongRoots)
	seen := map[int]bool{start: true}
	stack := []int{start}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, y := range adj[x] {
			if !seen[y] {
				seen[y] = true
				stack = append(stack, y)
			}
		}
	}
	for _, rt := range strongRoots {
		if !seen[rt] {
			return false
		}
	}
	return true
}

// holdsStrong reports whether root rt's set holds a strong claimant: a
// facet, neither ref nor peer, with a strong uid or strong MAC claim.
func (b *builder) holdsStrong(rt int) bool {
	for _, f := range b.members[rt] {
		x := &b.f[f]
		if x.ref || x.peer {
			continue
		}
		for _, c := range x.claims {
			if c.Strength == Strong && (c.Class == ClassUID || c.Class == ClassMAC) {
				return true
			}
		}
	}
	return false
}

// applyConfirms applies the peer joins of matching confirm decisions (design
// 3.4, 4.2 step 7, CONS-7). Confirms are grouped by (peer, target): the pair
// joins while any of its confirms carries the peer facet's current claim
// fingerprint, so a re-confirm after a claim change and the old confirm
// beside it give one join (A1Q-2); when none matches, the join is suspended
// (conflict.peer-claim-changed and a suggestion again). A confirm is
// refused with conflict.peer when a split or reject names the peer facet
// and any facet of the target's entity (a split always wins, A1G-2), when
// two peer facets of one scope, or two peer facets with a split or reject
// between them, would share the target's entity, or when one peer facet
// would join two entities. Every check reads the entities as the tiers left
// them, so the outcome does not depend on order, and the confinement check
// is never the first line of defence.
func (b *builder) applyConfirms(confirms []Decision) {
	type pairK struct{ peer, target int }
	match := map[pairK]bool{}
	var pairs []pairK
	for _, d := range confirms {
		pi, ok1 := b.byKey[d.Peer]
		ti, ok2 := b.byKey[d.Target]
		if !ok1 || !ok2 || !b.f[pi].peer || b.f[ti].peer {
			continue
		}
		k := pairK{pi, ti}
		if _, seen := match[k]; !seen {
			pairs = append(pairs, k)
			match[k] = false
		}
		if ClaimFingerprint(b.f[pi].kind, b.f[pi].claims) == d.Claim {
			match[k] = true
		}
	}
	slices.SortFunc(pairs, func(x, y pairK) int { return cmp.Or(cmp.Compare(x.peer, y.peer), cmp.Compare(x.target, y.target)) })
	var cands []pairK
	for _, c := range pairs {
		pi, ti := c.peer, c.target
		if !match[c] {
			b.conflict(ConflictPeerClaim, []int{pi, ti})
			b.suspended[pi] = true
			continue
		}
		tk := b.f[b.find(ti)].kind
		if b.f[pi].kind != contract.KindService || (tk != contract.KindService && tk != contract.KindContainer) {
			b.conflict(ConflictPeer, []int{pi, ti})
			continue
		}
		if b.cannotWithRoot(pi, ti) {
			b.conflict(ConflictPeer, []int{pi, ti})
			continue
		}
		cands = append(cands, c)
	}
	byPeer := map[int][]int{}
	atRoot := map[int][]int{} // target root -> peer facets confirmed onto it
	for _, c := range cands {
		r := b.find(c.target)
		if !slices.Contains(byPeer[c.peer], r) {
			byPeer[c.peer] = append(byPeer[c.peer], r)
		}
		if !slices.Contains(atRoot[r], c.peer) {
			atRoot[r] = append(atRoot[r], c.peer)
		}
	}
	clash := map[int]bool{} // target roots whose peers may not share it
	for r, ps := range atRoot {
		for x := 0; x < len(ps) && !clash[r]; x++ {
			for y := x + 1; y < len(ps); y++ {
				_, cut := b.cannot[pairOf(ps[x], ps[y])]
				if cut || b.f[ps[x]].key.Scope == b.f[ps[y]].key.Scope {
					clash[r] = true
					break
				}
			}
		}
	}
	rootOf := make([]int, len(cands)) // read before any confirm unions
	for i, c := range cands {
		rootOf[i] = b.find(c.target)
	}
	for i, c := range cands {
		r := rootOf[i]
		if len(byPeer[c.peer]) > 1 || clash[r] {
			fs := []int{c.target}
			if clash[r] {
				fs = append(fs, atRoot[r]...)
			} else {
				fs = append(fs, c.peer)
			}
			b.conflict(ConflictPeer, fs)
			continue
		}
		b.joins = append(b.joins, join{a: c.target, b: c.peer, rule: RuleConfirm, conf: contract.ConfidenceInferred})
		b.union(c.target, c.peer)
		b.confirmed[c.peer] = true
	}
}

// cannotWithRoot reports whether a split or reject names peer facet pi and
// any facet of target ti's entity.
func (b *builder) cannotWithRoot(pi, ti int) bool {
	for _, f := range b.members[b.find(ti)] {
		if _, bad := b.cannot[pairOf(pi, f)]; bad {
			return true
		}
	}
	return false
}
