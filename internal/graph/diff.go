package graph

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// Change codes Diff reports (design 5.3).
const (
	CodeChanged        = "inventory.changed"
	CodeMoved          = "inventory.moved"
	CodeMerged         = "inventory.merged"
	CodeSplit          = "inventory.split"
	CodeLinkAdded      = "link.added"
	CodeConflictOpened = "conflict.opened"
	CodeConflictClosed = "conflict.resolved"
)

// Change is one entity-level difference between two graphs: codes, IDs and
// field names only, so a journal record built from it holds nothing but
// what design 5.3 allows.
type Change struct {
	Code string
	// Entity is the entity the change is about.
	Entity contract.ID
	// Other is the survivor of a merge, the entity a split came from, the
	// new runs-on target of a move, or a link's target.
	Other contract.ID
	Rel   contract.Rel
	// Fields names what an inventory.changed record changed (attrs, form,
	// kind, label, status).
	Fields []string
	// Conflict is a conflict's ID.
	Conflict contract.ID
	// Code of the conflict for conflict records.
	ConflictCode string
}

// Diff returns the changes from old to new, sorted by (code, entity, other,
// rel, conflict). A nil old reads as empty. Display coalescing and collapse
// are the store's job; Diff reports every change.
func Diff(old, new *Graph) []Change {
	if old == nil {
		old = &Graph{byID: map[contract.ID]int32{}, byKey: map[FacetKey]int32{}, aliases: map[contract.ID]contract.ID{},
			tombs: map[contract.ID]contract.Time{}}
	}
	var out []Change
	moved := map[contract.ID]bool{}
	for i := range new.entities {
		ne := &new.entities[i]
		oi, ok := old.byID[ne.ID]
		if !ok {
			out = append(out, appearedChange(old, new, ne))
			continue
		}
		oe := &old.entities[oi]
		var fields []string
		if oe.Kind != ne.Kind {
			fields = append(fields, "kind")
		}
		if oe.Form != ne.Form {
			fields = append(fields, "form")
		}
		if oe.Label != ne.Label {
			fields = append(fields, "label")
		}
		if oe.Status != ne.Status {
			fields = append(fields, "status")
		}
		if !maps.Equal(oe.Attrs, ne.Attrs) {
			fields = append(fields, "attrs")
		}
		slices.Sort(fields)
		if len(fields) > 0 {
			out = append(out, Change{Code: CodeChanged, Entity: ne.ID, Fields: fields})
		}
		ot, nt := runsOn(old, int(oi)), runsOn(new, i)
		if len(ot) > 0 && len(nt) > 0 && !slices.Equal(ot, nt) {
			moved[ne.ID] = true
			out = append(out, Change{Code: CodeMoved, Entity: ne.ID, Other: nt[0], Rel: contract.RelRunsOn})
		}
	}
	for i := range old.entities {
		oe := &old.entities[i]
		if _, ok := new.byID[oe.ID]; ok {
			continue
		}
		if t, ok := new.aliases[oe.ID]; ok {
			out = append(out, Change{Code: CodeMerged, Entity: oe.ID, Other: t})
		} else {
			out = append(out, Change{Code: CodeDisappeared, Entity: oe.ID})
		}
	}
	type triple struct {
		from, to contract.ID
		rel      contract.Rel
	}
	edges := func(g *Graph) map[triple]bool {
		m := map[triple]bool{}
		for _, e := range g.eedges {
			m[triple{g.entities[e.From].ID, g.entities[e.To].ID, e.Rel}] = true
		}
		return m
	}
	oldE, newE := edges(old), edges(new)
	for k := range newE {
		if !oldE[k] && !(k.rel == contract.RelRunsOn && moved[k.from]) {
			out = append(out, Change{Code: CodeLinkAdded, Entity: k.from, Other: k.to, Rel: k.rel})
		}
	}
	for k := range oldE {
		if !newE[k] && !(k.rel == contract.RelRunsOn && moved[k.from]) {
			out = append(out, Change{Code: CodeLinkRemoved, Entity: k.from, Other: k.to, Rel: k.rel})
		}
	}
	conflicts := func(g *Graph) map[contract.ID]string {
		m := map[contract.ID]string{}
		for _, c := range g.conflicts {
			m[c.ID] = c.Code
		}
		for _, c := range g.peerConflicts {
			m[c.ID] = c.Code
		}
		return m
	}
	oc, nc := conflicts(old), conflicts(new)
	for id, code := range nc {
		if _, ok := oc[id]; !ok {
			out = append(out, Change{Code: CodeConflictOpened, Conflict: id, ConflictCode: code})
		}
	}
	for id, code := range oc {
		if _, ok := nc[id]; !ok {
			out = append(out, Change{Code: CodeConflictClosed, Conflict: id, ConflictCode: code})
		}
	}
	slices.SortFunc(out, func(x, y Change) int {
		return cmp.Or(strings.Compare(x.Code, y.Code), strings.Compare(string(x.Entity), string(y.Entity)),
			strings.Compare(string(x.Other), string(y.Other)), strings.Compare(string(x.Rel), string(y.Rel)),
			strings.Compare(string(x.Conflict), string(y.Conflict)))
	})
	return out
}

// appearedChange classifies a new ID: returned (it was an entity
// tombstone), split (some of its facets belonged to an entity that is still
// live), or appeared.
func appearedChange(old, new *Graph, ne *Entity) Change {
	if _, ok := old.tombs[ne.ID]; ok {
		return Change{Code: CodeReturned, Entity: ne.ID}
	}
	for _, fi := range ne.Facets {
		oi, ok := old.byKey[new.facets[fi].Key]
		if !ok {
			continue
		}
		from := old.entities[old.facets[oi].Entity].ID
		if _, live := new.byID[from]; live && from != ne.ID {
			return Change{Code: CodeSplit, Entity: ne.ID, Other: from}
		}
	}
	return Change{Code: CodeAppeared, Entity: ne.ID}
}

// runsOn returns the sorted runs-on targets of entity i.
func runsOn(g *Graph, i int) []contract.ID {
	var out []contract.ID
	for _, ei := range g.EntityOut(i) {
		if e := &g.eedges[ei]; e.Rel == contract.RelRunsOn {
			out = append(out, g.entities[e.To].ID)
		}
	}
	slices.Sort(out)
	return out
}
