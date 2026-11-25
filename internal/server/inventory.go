package server

// The Inventory and Map pages over the store's graph: every thing the
// sources found, its state and its sources, and each source's coverage.
// What is missing, denied or stale is shown as unknown, never as empty:
// with no store, or a source not read yet, the counts are unknown.

import (
	"net/http"
	"slices"
	"strings"
)

// maxRows caps the rows a page lists; the page says how many it left out.
const maxRows = 2000

// thingRow is one entity as listed.
type thingRow struct {
	Kind, Label, Status, State, StateClass, Seen string
	Sources                                      string
}

// linkRow is one entity edge as listed.
type linkRow struct {
	From, Rel, To, Confidence string
	Stale                     bool
}

// coverRow is one source's coverage line.
type coverRow struct {
	ID, Type, State, StateClass, LastGood string
	Known                                 bool
	Items                                 int
	Parked                                string
}

// graphData is the Inventory and Map pages' data.
type graphData struct {
	// HasSources: at least one source is configured (else the page says
	// none is set up).
	HasSources bool
	// StoreOpen: a graph store is open.
	StoreOpen bool
	// Unknown: no source has a good read yet, so what exists is unknown.
	Unknown  bool
	Coverage []coverRow
	Things   []thingRow
	Links    []linkRow
	More     int // rows not listed
	Total    int
}

// graphPageData builds the data both pages share; links says whether to
// list the entity edges.
func (s *Server) graphPageData(links bool) graphData {
	var d graphData
	if s.deps.Sources == nil {
		return d
	}
	srcs := s.deps.Sources.Sources()
	for _, src := range srcs {
		if !src.Removed {
			d.HasSources = true
		}
	}
	if !d.HasSources {
		return d
	}
	g := s.graphNow()
	d.StoreOpen = g != nil
	owners := scopeOwners(srcs)
	counts := itemCounts(g, owners)
	d.Unknown = true
	for _, src := range srcs {
		if src.Removed {
			continue
		}
		c := coverRow{ID: src.ID, Type: src.Type, State: "unknown", StateClass: "unknown"}
		if s.deps.Collector != nil {
			if st, ok := s.deps.Collector.Status(src.ID); ok {
				c.State, c.StateClass, c.Parked = st.State, stateClass(st.State), st.Parked
				c.LastGood = s.when(st.LastGood)
				c.Known = !st.LastGood.IsZero() && g != nil
			}
		}
		if c.Known {
			n := counts[src.ID]
			c.Items = n[0] + n[1] + n[2]
			d.Unknown = false
		}
		d.Coverage = append(d.Coverage, c)
	}
	if g == nil {
		return d
	}
	d.Total = g.NumEntities()
	idOf := func(scope string) string {
		if o, ok := owners[scope]; ok {
			return o[0]
		}
		return scope
	}
	for i := 0; i < g.NumEntities(); i++ {
		if len(d.Things) >= maxRows {
			d.More = g.NumEntities() - maxRows
			break
		}
		e := g.EntityAt(i)
		row := thingRow{Kind: string(e.Kind), Label: e.Label, Status: e.Status.String(), State: "live", StateClass: "ok"}
		if !e.StaleSince.IsZero() {
			row.State, row.StateClass = "stale since "+s.when(e.StaleSince.Time()), "unknown"
		}
		if !e.Seen.IsZero() {
			row.Seen = s.when(e.Seen.Time())
		}
		var ids []string
		for _, f := range e.Facets {
			id := idOf(g.Facet(int(f)).Key.Scope)
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		row.Sources = strings.Join(ids, ", ")
		d.Things = append(d.Things, row)
	}
	slices.SortStableFunc(d.Things, func(a, b thingRow) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Label, b.Label)
	})
	if links {
		d.Links = nil
		for i := 0; i < g.NumEntityEdges() && len(d.Links) < maxRows; i++ {
			e := g.EntityEdge(i)
			d.Links = append(d.Links, linkRow{From: g.EntityAt(int(e.From)).Label, Rel: string(e.Rel),
				To: g.EntityAt(int(e.To)).Label, Confidence: e.Confidence.String(), Stale: e.Stale})
		}
		if n := g.NumEntityEdges(); n > maxRows {
			d.More = max(d.More, n-maxRows)
		}
	}
	return d
}

func (s *Server) inventoryPage(w http.ResponseWriter, r *http.Request, v viewer) {
	p := page{Title: "Inventory", Nav: "inventory", CSRF: v.sess.CSRF, Data: s.graphPageData(false)}
	s.render(w, r, "inventory", http.StatusOK, p)
}
