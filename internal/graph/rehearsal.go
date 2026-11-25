package graph

import (
	"errors"
	"fmt"
	"slices"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Rehearsal is an offline, read-only snapshot. It grants no authority to
// reboot, suppress alerts or contact a provider. IDs remain local; reports
// contain only per-rehearsal aliases, not labels, addresses or attributes.
type Rehearsal struct {
	at         contract.Time
	snapshotAt contract.Time
	ttl        int64
	complete   bool
	nodes      []rehearsalNode
}
type rehearsalNode struct {
	id                 contract.ID
	alias, effect, via string
	uncertain          bool
}

var ErrRehearsal = errors.New("graph: invalid rehearsal input")

const MaxRehearsalEntities = 5000
const MaxRehearsalEvidence = MaxRehearsalEntities * 6

// RehearsalReport contains only generated aliases and fixed-vocabulary values.
// It is scoped to the original snapshot, not proof of absence of new dependencies.
type RehearsalReport struct {
	Phase string `json:"phase"`
	// Complete describes baseline topology coverage and freshness only.
	// Individual recovery checks may still be unknown or unavailable.
	Complete bool            `json:"complete"`
	Nodes    []RehearsalNode `json:"nodes"`
}
type RehearsalNode struct {
	Alias     string           `json:"alias"`
	Effect    string           `json:"effect"`
	Via       string           `json:"via,omitempty"`
	Uncertain bool             `json:"uncertain"`
	Outcome   string           `json:"outcome,omitempty"`
	Checks    []RehearsalCheck `json:"checks,omitempty"`
}
type RehearsalCheck struct {
	Check string `json:"check"`
	State string `json:"state"`
}

// Observation is caller-supplied offline evidence. Check identifies both the
// producer and dimension; live adapters/pairing are deliberately absent.
// Clear means clear only for this dimension and scope, never global health.
type Observation struct {
	Entity contract.ID
	Check  string
	State  string // clear, attention, unknown, unavailable
	At     contract.Time
}

var rehearsalChecks = [...]string{"atlas.topology", "orbit.availability", "gluarr.imports", "gluarr.capacity", "aegis.findings", "aegis.coverage"}

// PrepareRehearsal models loss of the requested node(s) with existing Impact
// semantics. coverageComplete is an explicit assertion by the local snapshot
// producer; ttl is seconds. It cannot be inferred just because the query completed.
func PrepareRehearsal(g *Graph, seeds []Seed, snapshotAt, now contract.Time, ttl int64, coverageComplete bool) (*Rehearsal, error) {
	if g == nil || len(seeds) == 0 || len(seeds) > 16 || ttl <= 0 || ttl > 86400 || snapshotAt.IsZero() || now.IsZero() || snapshotAt.After(now) || g.NumEntities() > MaxRehearsalEntities || g.NumFacets() > 10000 || g.NumEdges() > 20000 || g.NumJoins() > 20000 {
		return nil, ErrRehearsal
	}
	impact, err := Impact(g, seeds, contract.ModeStop, ImpactOptions{MaxItems: MaxRehearsalEntities, MaxRounds: MaxImpactRounds})
	if err != nil {
		return nil, ErrRehearsal
	}
	r := &Rehearsal{at: now, snapshotAt: snapshotAt, ttl: ttl, complete: coverageComplete && (now.Unix()-snapshotAt.Unix()) < ttl && !impact.Truncated && !impact.Incomplete}
	ids := append([]contract.ID(nil), impact.Seeds...)
	for _, item := range impact.Items {
		ids = append(ids, item.Entity)
	}
	slices.Sort(ids)
	aliases := make(map[contract.ID]string, len(ids))
	for i, id := range ids {
		aliases[id] = fmt.Sprintf("node-%04d", i+1)
	}
	byID := make(map[contract.ID]ImpactItem, len(impact.Items))
	for _, item := range impact.Items {
		byID[item.Entity] = item
	}
	for _, id := range ids {
		n := rehearsalNode{id: id, alias: aliases[id], effect: "seed", uncertain: !r.complete}
		if ent, ok := g.Entity(id); ok {
			for _, f := range ent.Facets {
				if g.FacetStale(int(f)) || !g.FacetTrusted(int(f)) {
					n.uncertain = true
				}
			}
		}
		if item, ok := byID[id]; ok {
			n.effect = item.Effect.String()
			n.via = aliases[item.Via.To]
			n.uncertain = n.uncertain || item.Stale || item.Effect == contract.EffectUnknown || !item.Holdable
		}
		r.nodes = append(r.nodes, n)
	}
	return r, nil
}

// Preview returns a fresh value; mutating it cannot change the saved snapshot.
func (r *Rehearsal) Preview() (RehearsalReport, error) {
	if r == nil || len(r.nodes) == 0 {
		return RehearsalReport{}, ErrRehearsal
	}
	out := RehearsalReport{Phase: "before", Complete: r.complete, Nodes: make([]RehearsalNode, 0, len(r.nodes))}
	for _, n := range r.nodes {
		out.Nodes = append(out.Nodes, RehearsalNode{Alias: n.alias, Effect: n.effect, Via: n.via, Uncertain: n.uncertain})
	}
	return out, nil
}

// Recover reports evidence since the rehearsal began. No observation, stale,
// pre-rehearsal, future or unavailable evidence can produce "verified".
// Duplicate entity/check evidence is refused rather than resolved by order.
// The report is read-only; "verified" means all six dimensions explicitly
// clear, fresh and complete for this baseline, not that a reboot was performed.
func (r *Rehearsal) Recover(now contract.Time, evidence []Observation) (RehearsalReport, error) {
	if r == nil || len(r.nodes) == 0 || now.IsZero() || now.Before(r.at) || len(evidence) > MaxRehearsalEvidence {
		return RehearsalReport{}, ErrRehearsal
	}
	valid := make(map[contract.ID]bool, len(r.nodes))
	for _, n := range r.nodes {
		valid[n.id] = true
	}
	type key struct {
		id    contract.ID
		check string
	}
	seen := make(map[key]Observation, len(evidence))
	for _, e := range evidence {
		known := false
		for _, check := range rehearsalChecks {
			if e.Check == check {
				known = true
				break
			}
		}
		if !valid[e.Entity] || !known || (e.State != "clear" && e.State != "attention" && e.State != "unknown" && e.State != "unavailable") {
			return RehearsalReport{}, ErrRehearsal
		}
		k := key{e.Entity, e.Check}
		if _, ok := seen[k]; ok {
			return RehearsalReport{}, ErrRehearsal
		}
		seen[k] = e
	}
	out, _ := r.Preview()
	out.Phase = "after"
	out.Complete = r.complete && (now.Unix()-r.snapshotAt.Unix()) < r.ttl
	for i, n := range r.nodes {
		item := &out.Nodes[i]
		item.Uncertain = n.uncertain || !out.Complete
		item.Outcome = "verified"
		unknown := item.Uncertain
		attention := false
		for _, check := range rehearsalChecks {
			state := "unknown"
			if e, ok := seen[key{n.id, check}]; ok {
				if !e.At.IsZero() && !e.At.Before(r.at) && !e.At.After(now) && (now.Unix()-e.At.Unix()) < r.ttl {
					state = e.State
				}
			}
			if state == "attention" {
				attention = true
			}
			if state == "unknown" || state == "unavailable" {
				unknown = true
			}
			item.Checks = append(item.Checks, RehearsalCheck{Check: check, State: state})
		}
		item.Uncertain = unknown
		if unknown {
			item.Outcome = "unknown"
		}
		if attention {
			item.Outcome = "attention"
		}
	}
	return out, nil
}
