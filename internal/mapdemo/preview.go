// Package mapdemo turns one decoded node-scoped Proxmox QEMU read and an
// explicitly authored service dependency into a read-only Map preview.
//
// It cannot open a provider connection, read saved state, or request a
// power operation. Guest placement ("runs on") is observed from the read;
// the service dependency is declared by a person and never inferred from a
// VM name, tag or running state. Missing, stale or ambiguous data becomes
// unknown coverage, never "no impact". Recovery is always unknown here.
package mapdemo

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/export"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/proxmox"
)

const maxSelected = 256

// MaxReadAge is how old a read may be before the preview calls it stale.
const MaxReadAge = 15 * time.Minute

var errInput = errors.New("map preview: invalid evidence")

//go:embed fixture/nodes-qemu.json
var fixtureQEMU []byte

// Basis says where a link comes from.
const (
	BasisObserved = "observed" // listed by the node QEMU read
	BasisDeclared = "declared" // authored by a person, not discovered
)

// GuestRow describes one selected guest using a preview-local alias only.
type GuestRow struct {
	Alias    string
	Process  string // Proxmox process state, not service health
	Template bool
	Lock     string
	Observed bool
}

// NodeRow is the approved node and the selected guests the read listed on it.
type NodeRow struct {
	Alias  string
	Guests []GuestRow
}

// LinkRow is one link with its basis, so observed and declared never blur.
type LinkRow struct {
	From, Rel, To, Basis string
}

// EffectRow is one modeled stop effect.
type EffectRow struct {
	Alias, Effect, Via string
	Uncertain          bool
	Why                string
}

// Selection is what a person approved: guests to show and one declared
// dependency (a service that needs a guest).
type Selection struct {
	VMIDs      []int
	ServiceOn  int // the VMID the declared service depends on
	ServiceTag string
}

// Check refuses a selection with no guests, too many, a repeated guest, or
// a ServiceOn that is not one of the selected guests. It needs no read, so a
// caller can run it before it loads a credential or makes a request.
func (s Selection) Check() error {
	if len(s.VMIDs) == 0 || len(s.VMIDs) > maxSelected {
		return errInput
	}
	ids := slices.Clone(s.VMIDs)
	slices.Sort(ids)
	if len(slices.Compact(ids)) != len(s.VMIDs) || !slices.Contains(ids, s.ServiceOn) {
		return errInput
	}
	return nil
}

// Preview holds generated aliases and fixed vocabulary only: no node name,
// guest name, VMID or provider field. It is a model, not a recovery result.
type Preview struct {
	Source     string
	Fixture    bool
	Nodes      []NodeRow
	Unplaced   []GuestRow // selected, but not listed by the read
	Links      []LinkRow
	Target     string
	Service    string
	Effects    []EffectRow
	Gaps       []string
	Stale      bool
	Incomplete bool
	Recovery   string

	// inputs is the in-memory graph input behind the preview, for the
	// share-safe export. Unexported: never rendered or encoded.
	inputs graph.Inputs
}

// ExportSVG renders the preview's graph as a share-safe SVG. Only the
// declared scope exists here; private export is not offered.
//
// The preview records observed placement as declared edges, so the graph
// alone would draw every link as certain. A stale read makes every link
// uncertain, as it does every effect, so the export marks them all.
// Incompleteness is unknown coverage: an unlisted guest has no link to
// draw, and the links the read did list stay as certain as the read.
func (p Preview) ExportSVG() ([]byte, error) {
	if p.inputs.Decisions == nil {
		return nil, errInput
	}
	return export.ProjectSVG(p.inputs, export.Request{Scopes: []string{graph.DeclaredScope().String()}, Uncertain: p.Stale}, nil)
}

// Example decodes the embedded fictional fixture for one node and builds the
// preview. Guest 105 is selected but absent from the read on purpose.
func Example() (Preview, error) {
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	obs, err := proxmox.DecodeQEMU("fixture-node", bytes.NewReader(fixtureQEMU), at)
	if err != nil {
		return Preview{}, errInput
	}
	p, err := FromObservation(obs, Selection{VMIDs: []int{101, 102, 103, 104, 105, 9000}, ServiceOn: 101}, at.Add(time.Minute))
	p.Fixture = true
	p.Source = "Offline fixture shaped like one Proxmox node QEMU read"
	return p, err
}

// FromObservation builds the preview for the approved node in obs.
func FromObservation(obs proxmox.Observation, sel Selection, now time.Time) (Preview, error) {
	if !proxmox.ValidNode(obs.Node) || sel.Check() != nil {
		return Preview{}, errInput
	}
	ids := slices.Clone(sel.VMIDs)
	slices.Sort(ids)

	out := Preview{Source: "One Proxmox node QEMU read", Target: "Node 1", Service: "Service 1", Recovery: "unknown"}
	if !obs.Fresh(now, MaxReadAge) {
		out.Stale = true
		out.Gaps = append(out.Gaps, "The read is stale or has no usable time, so every effect below is uncertain.")
	}
	out.Gaps = append(out.Gaps,
		"Only QEMU guests on this one node, as far as the read-only credential can see. Containers, other nodes and hidden guests are outside coverage.")

	at := contract.UnixTime(100)
	scope := graph.DeclaredScope().String()
	demoKey := sha256.Sum256([]byte("map preview: preview-local keys only"))
	demoStore := sha256.Sum256([]byte("map preview: nonpersistent graph"))
	var storeID [16]byte
	copy(storeID[:], demoStore[:])
	key, err := graph.NewIDKey(demoKey, storeID)
	if err != nil {
		return Preview{}, errInput
	}
	var decisions []graph.Decision
	aliases := map[string]string{}
	facet := func(alias string, k contract.Kind, form string) graph.FacetKey {
		id := key.Decision(1, len(decisions))
		decisions = append(decisions, graph.Decision{ID: id, Kind: graph.DecideDeclareEntity, Created: at, Entity: graph.DeclaredEntity{Kind: k, Form: form}})
		aliases[string(id)] = alias
		return graph.FacetKey{Scope: scope, Native: string(id)}
	}
	link := func(from, to graph.FacetKey, rel contract.Rel, fromA, toA, basis string) {
		id := key.Decision(1, len(decisions))
		decisions = append(decisions, graph.Decision{ID: id, Kind: graph.DecideDeclareEdge, Created: at,
			Edge: graph.DeclaredEdge{From: from, To: to, Rel: rel, Need: contract.NeedHard}})
		out.Links = append(out.Links, LinkRow{From: fromA, Rel: string(rel), To: toA, Basis: basis})
	}

	node := facet(out.Target, contract.KindHost, "physical")
	out.Nodes = []NodeRow{{Alias: out.Target}}
	why := map[string]string{} // alias -> reason its effect is uncertain
	var serviceGuest graph.FacetKey
	serviceGuestAlias, servicePlaced := "", false
	for i, id := range ids {
		alias := fmt.Sprintf("VM %d", i+1)
		g, listed := obs.Guest(id)
		if !listed {
			out.Unplaced = append(out.Unplaced, GuestRow{Alias: alias})
			out.Gaps = append(out.Gaps, alias+" was selected but not listed by the read: its placement and impact are unknown, not unaffected.")
			out.Incomplete = true
			if id == sel.ServiceOn {
				serviceGuestAlias = alias
			}
			continue
		}
		row := GuestRow{Alias: alias, Process: g.Process.String(), Template: g.Template, Lock: g.Lock, Observed: true}
		out.Nodes[0].Guests = append(out.Nodes[0].Guests, row)
		if id == sel.ServiceOn {
			serviceGuestAlias = alias
		}
		if g.Template {
			// A template is stored on the node but is not a runnable guest,
			// so it is not modeled as stopped or failed.
			continue
		}
		f := facet(alias, contract.KindHost, "vm")
		link(f, node, contract.RelRunsOn, alias, out.Target, BasisObserved)
		switch {
		case g.Lock != "":
			why[alias] = "locked (" + g.Lock + "): an operation is in progress; not failed and not approved to restart"
		case g.Process == proxmox.ProcessUnknown:
			why[alias] = "process state not reported"
		case g.Process == proxmox.ProcessStopped:
			why[alias] = "already stopped at read time"
		}
		if id == sel.ServiceOn {
			serviceGuest, servicePlaced = f, true
		}
	}

	if servicePlaced {
		link(facet(out.Service, contract.KindService, ""), serviceGuest, contract.RelDependsOn, out.Service, serviceGuestAlias, BasisDeclared)
	} else {
		out.Incomplete = true
		out.Effects = append(out.Effects, EffectRow{Alias: out.Service, Effect: contract.EffectUnknown.String(), Uncertain: true,
			Why: "its declared guest " + serviceGuestAlias + " is not placed by this read (absent or a template)"})
	}

	ds, err := graph.NewDecisions(decisions)
	if err != nil {
		return Preview{}, errInput
	}
	out.inputs = graph.Inputs{Decisions: ds, Key: key, T: at}
	g, _, _, err := graph.Build(out.inputs)
	if err != nil {
		return Preview{}, errInput
	}
	byID := make(map[contract.ID]string, len(aliases))
	for i := range g.NumFacets() {
		f := g.Facet(i)
		alias, ok := aliases[f.Key.Native]
		if !ok || f.Key.Scope != scope {
			return Preview{}, errInput
		}
		byID[g.EntityAt(g.FacetEntity(i)).ID] = alias
	}
	if len(byID) != len(aliases) {
		return Preview{}, errInput
	}
	impact, err := graph.Impact(g, []graph.Seed{{Facet: node}}, contract.ModeStop, graph.ImpactOptions{})
	if err != nil {
		return Preview{}, errInput
	}
	if impact.Truncated || impact.Incomplete {
		out.Incomplete = true
	}
	for _, it := range impact.Items {
		name, ok := byID[it.Entity]
		if !ok {
			return Preview{}, errInput
		}
		via, knownVia := byID[it.Via.To]
		row := EffectRow{Alias: name, Effect: it.Effect.String(), Via: via, Why: why[name]}
		if name == out.Service && why[serviceGuestAlias] != "" {
			row.Why = "its declared guest is " + why[serviceGuestAlias]
		}
		row.Uncertain = out.Stale || impact.Truncated || impact.Incomplete || it.Stale || !it.Holdable ||
			!knownVia || it.Effect == contract.EffectUnknown || row.Why != ""
		out.Effects = append(out.Effects, row)
	}
	slices.SortFunc(out.Effects, func(a, b EffectRow) int {
		if a.Alias < b.Alias {
			return -1
		}
		if a.Alias > b.Alias {
			return 1
		}
		return 0
	})
	return out, nil
}
