// Package suggest finds Needs-you merge suggestions over a built graph (A2
// design 10.4 step 3): pairs of a Docker engine and a Proxmox guest that
// look like one machine. A suggestion is never a join: the engine's Strong
// engine-id and the guest's Strong uids keep them apart (conflict.bridge),
// and only the admin's answer commits a merge (graph.DecideMerge) or a
// split (graph.DecideSplit).
//
// It is pure: it reads the graph, the decisions and the Docker scopes'
// exporter SMBIOS values (collect.Diag.SMBIOS, never a claim) and nothing
// else. Labels in a suggestion are Atlas-internal: they go to the Needs-you
// page and the source page only, never into a log line, metric or error.
package suggest

import (
	"cmp"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/collect/types"
	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Code is the Needs-you code of a merge suggestion (collect.CodeSuggestMerge)
// and the code its ID is derived under.
const Code = "suggest.merge"

// MaxSuggestions caps one call's suggestions, strongest first.
const MaxSuggestions = 200

// Reason says why a pair is suggested, strongest first.
type Reason string

// Reasons, in the order they rank a suggestion.
const (
	// ReasonMAC: an engine host MAC equals a guest NIC MAC.
	ReasonMAC Reason = "mac"
	// ReasonIP: an IP the engine publishes a port on (so an address of the
	// engine's own host) equals a guest IP.
	ReasonIP Reason = "ip"
	// ReasonName: the engine name equals the guest name (weak alone).
	ReasonName Reason = "name"
	// ReasonSMBIOS: the exporter's SMBIOS UUID equals the guest's smbios1
	// uuid: supporting evidence only, never a suggestion alone.
	ReasonSMBIOS Reason = "smbios"
)

func (r Reason) rank() int {
	switch r {
	case ReasonMAC:
		return 0
	case ReasonIP:
		return 1
	case ReasonName:
		return 2
	}
	return 3
}

// Merge is one suggestion.
type Merge struct {
	// ID is stable: the conflict-ID derivation over Code and the two facet
	// keys, so the same pair keeps its ID across builds.
	ID     contract.ID
	Engine graph.FacetKey
	Guest  graph.FacetKey
	// EngineLabel, GuestLabel and NodeLabel are the facets' labels (the
	// guest's node by its runs-on edge), for the prompt text.
	EngineLabel, GuestLabel, NodeLabel string
	// Reasons are the pair's reasons, strongest first.
	Reasons []Reason
	// Weak says the only reason besides SMBIOS is an equal name.
	Weak bool
}

// MergeDecision is the decision a Yes commits (its ID and time are the
// store's to set).
func (m Merge) MergeDecision() graph.Decision {
	return graph.Decision{Kind: graph.DecideMerge, Facets: []graph.FacetKey{m.Engine, m.Guest}}
}

// SplitDecision is the decision a No commits.
func (m Merge) SplitDecision() graph.Decision {
	return graph.Decision{Kind: graph.DecideSplit, Left: []graph.FacetKey{m.Engine}, Right: []graph.FacetKey{m.Guest}}
}

// Input is what Merges reads.
type Input struct {
	Graph *graph.Graph
	// Key derives the suggestion IDs; Merges returns nothing without one.
	Key graph.IDKey
	// Decisions are the stored decisions: a pair a merge or a split already
	// decided is hidden.
	Decisions []graph.Decision
	// SMBIOS maps a Docker scope string to its exporter's SMBIOS value
	// (collect.Diag.SMBIOS, grouped 8-4-4-4-12).
	SMBIOS map[string]string
}

// base returns a facet native key without its instance number.
func base(native string) string {
	if i := strings.LastIndexByte(native, '#'); i >= 0 {
		return native[:i]
	}
	return native
}

func isEngine(k graph.FacetKey) bool {
	return strings.HasPrefix(k.Scope, "atlas."+types.Docker+".") && base(k.Native) == types.NativeEngine
}

func isGuest(k graph.FacetKey) bool {
	if !strings.HasPrefix(k.Scope, "atlas."+types.Proxmox+".") {
		return false
	}
	b := base(k.Native)
	return strings.HasPrefix(b, types.NativeVM+"/") || strings.HasPrefix(b, types.NativeCT+"/")
}

// guestInfo is what a guest offers for matching.
type guestInfo struct {
	facet int
	macs  []string
	ips   []string
	name  string
	smb   string
}

// Merges returns the suggestions over in.Graph, strongest first, at most
// MaxSuggestions: one per (engine facet, guest facet) pair with a MAC, IP
// or name reason, the two not already one entity, and not decided.
func Merges(in Input) []Merge {
	g := in.Graph
	if g == nil || in.Key.IsZero() {
		return nil
	}
	byMAC, byIP, byName, bySMB := map[string][]int{}, map[string][]int{}, map[string][]int{}, map[string][]int{}
	var guests []guestInfo
	var engines []int
	endpoints := map[string][]string{}
	for i := 0; i < g.NumFacets(); i++ {
		if g.FacetStale(i) {
			continue
		}
		f := g.Facet(i)
		switch {
		case isEngine(f.Key):
			engines = append(engines, i)
		case isGuest(f.Key):
			gi := guestInfo{facet: i}
			for _, c := range f.Claims {
				switch c.Class {
				case graph.ClassMAC:
					gi.macs = append(gi.macs, c.Value)
				case graph.ClassIP:
					gi.ips = append(gi.ips, c.Value)
				case graph.ClassHostname:
					gi.name = c.Value
				case graph.ClassUID:
					if v, ok := strings.CutPrefix(c.Value, types.UIDSMBIOS+":"); ok {
						gi.smb = v
					}
				}
			}
			n := len(guests)
			guests = append(guests, gi)
			for _, m := range gi.macs {
				byMAC[m] = append(byMAC[m], n)
			}
			for _, ip := range gi.ips {
				byIP[ip] = append(byIP[ip], n)
			}
			if gi.name != "" {
				byName[gi.name] = append(byName[gi.name], n)
			}
			if gi.smb != "" {
				bySMB[gi.smb] = append(bySMB[gi.smb], n)
			}
		case strings.HasPrefix(f.Key.Scope, "atlas."+types.Docker+".") && f.Kind == contract.KindService:
			for _, c := range f.Claims {
				if c.Class == graph.ClassEndpoint {
					if h, ok := endpointIP(c.Value); ok {
						endpoints[f.Key.Scope] = append(endpoints[f.Key.Scope], h)
					}
				}
			}
		}
	}
	dec := newDecided(g, in.Decisions)
	var out []Merge
	for _, ei := range engines {
		ef := g.Facet(ei)
		reasons := map[int]map[Reason]bool{}
		add := func(list []int, r Reason) {
			for _, n := range list {
				if reasons[n] == nil {
					reasons[n] = map[Reason]bool{}
				}
				reasons[n][r] = true
			}
		}
		for _, c := range ef.Claims {
			switch c.Class {
			case graph.ClassMAC:
				add(byMAC[c.Value], ReasonMAC)
			case graph.ClassIP:
				add(byIP[c.Value], ReasonIP)
			case graph.ClassHostname:
				add(byName[c.Value], ReasonName)
			}
		}
		for _, ip := range endpoints[ef.Key.Scope] {
			add(byIP[ip], ReasonIP)
		}
		if s := in.SMBIOS[ef.Key.Scope]; s != "" {
			add(bySMB[strings.ToLower(s)], ReasonSMBIOS)
		}
		for n, rs := range reasons {
			gi := guests[n]
			if !rs[ReasonMAC] && !rs[ReasonIP] && !rs[ReasonName] {
				continue
			}
			if g.FacetEntity(ei) == g.FacetEntity(gi.facet) {
				continue
			}
			gf := g.Facet(gi.facet)
			if dec.has(ei, gi.facet) {
				continue
			}
			m := Merge{Engine: ef.Key, Guest: gf.Key, EngineLabel: ef.Label, GuestLabel: gf.Label,
				NodeLabel: nodeLabel(g, gi.facet)}
			for _, r := range []Reason{ReasonMAC, ReasonIP, ReasonName, ReasonSMBIOS} {
				if rs[r] {
					m.Reasons = append(m.Reasons, r)
				}
			}
			m.Weak = !rs[ReasonMAC] && !rs[ReasonIP]
			m.ID = in.Key.Conflict(Code, []graph.FacetKey{m.Engine, m.Guest})
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b Merge) int {
		return cmp.Or(cmp.Compare(a.Reasons[0].rank(), b.Reasons[0].rank()), cmp.Compare(len(b.Reasons), len(a.Reasons)),
			strings.Compare(string(a.ID), string(b.ID)))
	})
	if len(out) > MaxSuggestions {
		out = out[:MaxSuggestions]
	}
	return out
}

// endpointIP returns the IP host of a canonical endpoint claim.
func endpointIP(v string) (string, bool) {
	i := strings.LastIndexByte(v, ':')
	if i <= 0 {
		return "", false
	}
	h := strings.TrimSuffix(strings.TrimPrefix(v[:i], "["), "]")
	c, err := contract.NormIP(h)
	return c, err == nil
}

// ident is one stable identity of a facet for matching decisions: its
// facet key, its entity in this build, one of its Strong uids, or one of
// its Strong universally administered MACs (a locally administered one
// only together with its network's entity). A guest that live-migrates
// gets a new facet key (each node is its own scope) but keeps its Strong
// uid and NIC MACs, so an answered pair stays answered while the old facet
// is kept (finding 3). The MAC matters for a guest with no uid: its MAC
// equals the engine's, so the old and new facets sit in one
// conflict.bridge group and the graph does not join them. Residual: once
// the old facet is purged, only the decision's facet key is left, as for
// the graph's own decisions.
type ident struct {
	kind  byte // 'k' key, 'e' entity, 'u' strong uid, 'm' strong universal MAC, 'n' strong local MAC in network ent
	key   graph.FacetKey
	value string
	ent   int
}

// idents returns the stable identities of the facet at key k (only the key
// when the graph does not hold it).
func idents(g *graph.Graph, k graph.FacetKey) []ident {
	out := []ident{{kind: 'k', key: k}}
	if i, ok := g.FacetIndex(k); ok {
		out = append(out, facetIdents(g, i)[1:]...)
	}
	return out
}

func facetIdents(g *graph.Graph, i int) []ident {
	f := g.Facet(i)
	out := []ident{{kind: 'k', key: f.Key}, {kind: 'e', ent: g.FacetEntity(i)}}
	for _, c := range f.Claims {
		if c.Strength != graph.Strong {
			continue
		}
		switch {
		case c.Class == graph.ClassUID:
			out = append(out, ident{kind: 'u', value: c.Value})
		case c.Class == graph.ClassMAC && !contract.MACLocal(c.Value):
			// A Strong universally administered MAC (a Proxmox nic-mac,
			// set in the guest config) names the guest wherever it runs.
			out = append(out, ident{kind: 'm', value: c.Value})
		case c.Class == graph.ClassMAC && c.Net != "":
			// A locally administered MAC (the U/L bit set) is unique only
			// inside its network: it names the guest only together with
			// that network's entity, and never with no network.
			if j, ok := g.FacetIndex(graph.FacetKey{Scope: f.Key.Scope, Native: c.Net}); ok {
				out = append(out, ident{kind: 'n', value: c.Value, ent: g.FacetEntity(j)})
			}
		}
	}
	return out
}

// side is one side of one stored decision: a merge's facets (side 0) or a
// split's left (1) or right (2).
type side struct {
	d    int
	part byte
}

// decided indexes the merge and split decisions by stable identity.
type decided struct {
	g  *graph.Graph
	by map[ident][]side
}

func newDecided(g *graph.Graph, ds []graph.Decision) decided {
	dc := decided{g: g, by: map[ident][]side{}}
	add := func(d int, part byte, ks []graph.FacetKey) {
		for _, k := range ks {
			for _, id := range idents(g, k) {
				s := side{d, part}
				if !slices.Contains(dc.by[id], s) {
					dc.by[id] = append(dc.by[id], s)
				}
			}
		}
	}
	for i, d := range ds {
		switch d.Kind {
		case graph.DecideMerge:
			add(i, 0, d.Facets)
		case graph.DecideSplit:
			add(i, 1, d.Left)
			add(i, 2, d.Right)
		}
	}
	return dc
}

// sides returns the decision sides any stable identity of facet i is on.
func (dc decided) sides(i int) map[side]bool {
	out := map[side]bool{}
	for _, id := range facetIdents(dc.g, i) {
		for _, s := range dc.by[id] {
			out[s] = true
		}
	}
	return out
}

// has reports whether a merge holds both facets or a split puts them on
// opposite sides, each matched by stable identity.
func (dc decided) has(a, b int) bool {
	if len(dc.by) == 0 {
		return false
	}
	sa, sb := dc.sides(a), dc.sides(b)
	for s := range sa {
		switch s.part {
		case 0:
			if sb[s] {
				return true
			}
		case 1:
			if sb[side{s.d, 2}] {
				return true
			}
		case 2:
			if sb[side{s.d, 1}] {
				return true
			}
		}
	}
	return false
}

// nodeLabel returns the label of the host a guest facet runs on.
func nodeLabel(g *graph.Graph, f int) string {
	for _, e := range g.Out(f) {
		from, to, rel := g.EdgeEnds(int(e))
		if from == f && rel == contract.RelRunsOn {
			if t := g.Facet(to); t.Kind == contract.KindHost {
				return t.Label
			}
		}
	}
	return ""
}

// Guest is one Proxmox guest a proxy-read engine can be placed on (the
// "Runs on" select: its choice commits graph.DecideMerge).
type Guest struct {
	Key       graph.FacetKey
	Label     string
	NodeLabel string
}

// Guests returns the live Proxmox guest facets, by scope and native key.
func Guests(g *graph.Graph) []Guest {
	if g == nil {
		return nil
	}
	var out []Guest
	for i := 0; i < g.NumFacets(); i++ {
		f := g.Facet(i)
		if !g.FacetStale(i) && isGuest(f.Key) {
			out = append(out, Guest{Key: f.Key, Label: f.Label, NodeLabel: nodeLabel(g, i)})
		}
	}
	slices.SortFunc(out, func(a, b Guest) int {
		return cmp.Or(strings.Compare(a.Key.Scope, b.Key.Scope), strings.Compare(a.Key.Native, b.Key.Native))
	})
	return out
}
