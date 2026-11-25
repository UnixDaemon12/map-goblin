package collect

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// WriteMetrics writes the collector's metrics in Prometheus text format
// (design 11.1): counts, durations and codes only. Labels are the source
// ID, its type, an outcome or state word, a refusal class and a code;
// never a label, address, name or native key. A metric with nothing to say
// writes its HELP and TYPE only.
func (m *Manager) WriteMetrics(w io.Writer) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	help := func(name, typ, text string) { p("# HELP %s %s\n# TYPE %s %s\n", name, text, name, typ) }
	l := labelEscaper.Replace

	st := m.cfg.Store.State()
	g := m.cfg.Store.Graph()
	items := map[string]map[string]int{} // source -> state -> count
	scopeOwner := map[string]string{}

	m.mu.Lock()
	statuses := make([]*srcStatus, 0, len(m.status))
	for _, s := range m.status {
		statuses = append(statuses, s)
		for sc := range s.scopes {
			scopeOwner[sc] = s.id
		}
	}
	slices.SortFunc(statuses, func(a, b *srcStatus) int { return strings.Compare(a.id, b.id) })
	type row struct {
		id, typ  string
		fetches  map[string]int
		refused  map[string]int
		lastGood int64
		codes    []string
	}
	rows := make([]row, 0, len(statuses))
	for _, s := range statuses {
		r := row{id: s.id, typ: s.typ, fetches: maps.Clone(s.fetches), refused: maps.Clone(s.refused)}
		if !s.lastGood.IsZero() {
			r.lastGood = s.lastGood.Unix()
		}
		seen := map[string]bool{}
		for _, cm := range s.codes {
			for c := range cm {
				seen[c] = true
			}
		}
		r.codes = slices.Sorted(maps.Keys(seen))
		rows = append(rows, r)
	}
	typeSecs, typeN, scanSecs := maps.Clone(m.typeSecs), maps.Clone(m.typeN), maps.Clone(m.scanSecs)
	commitS, commitN, lastOK := m.commitS, m.commitN, m.lastOK
	now := m.cfg.Now()
	m.mu.Unlock()

	if g != nil {
		for i := 0; i < g.NumFacets(); i++ {
			f := g.Facet(i)
			id, ok := scopeOwner[f.Key.Scope]
			if !ok {
				continue
			}
			if items[id] == nil {
				items[id] = map[string]int{}
			}
			state := "live"
			if g.FacetStale(i) {
				state = "stale"
			}
			items[id][state]++
		}
	}

	help("atlas_source_fetch_total", "counter", "Committed fetch outcomes by source and outcome.")
	for _, r := range rows {
		for _, o := range slices.Sorted(maps.Keys(r.fetches)) {
			p("atlas_source_fetch_total{source=\"%s\",type=\"%s\",outcome=\"%s\"} %d\n", l(r.id), l(r.typ), l(o), r.fetches[o])
		}
	}
	help("atlas_source_fetch_seconds", "summary", "Time from stamp to commit of fetches with data, by type.")
	for _, t := range slices.Sorted(maps.Keys(typeN)) {
		p("atlas_source_fetch_seconds_sum{type=\"%s\"} %g\n", l(t), typeSecs[t])
		p("atlas_source_fetch_seconds_count{type=\"%s\"} %d\n", l(t), typeN[t])
	}
	help("atlas_source_last_success_timestamp_seconds", "gauge", "Unix time of the last good read of a source.")
	for _, r := range rows {
		if r.lastGood > 0 {
			p("atlas_source_last_success_timestamp_seconds{source=\"%s\"} %d\n", l(r.id), r.lastGood)
		}
	}
	help("atlas_source_items", "gauge", "Facets a source holds in the graph, live or stale.")
	for _, r := range rows {
		for _, s := range []string{"live", "stale"} {
			if n, ok := items[r.id][s]; ok {
				p("atlas_source_items{source=\"%s\",state=\"%s\"} %d\n", l(r.id), s, n)
			}
		}
	}
	help("atlas_source_refused_total", "counter", "Items, claims or attributes the graph refused, by class.")
	for _, r := range rows {
		for _, c := range slices.Sorted(maps.Keys(r.refused)) {
			p("atlas_source_refused_total{source=\"%s\",class=\"%s\"} %d\n", l(r.id), l(c), r.refused[c])
		}
	}
	help("atlas_source_code_active", "gauge", "1 for each code a source has raised and not cleared.")
	for _, r := range rows {
		for _, c := range r.codes {
			p("atlas_source_code_active{source=\"%s\",code=\"%s\"} 1\n", l(r.id), l(c))
		}
	}
	help("atlas_source_claim_scan_seconds_total", "counter", "Time spent scanning claims, by type.")
	for _, t := range slices.Sorted(maps.Keys(scanSecs)) {
		p("atlas_source_claim_scan_seconds_total{type=\"%s\"} %g\n", l(t), scanSecs[t])
	}
	help("atlas_store_commit_seconds", "summary", "Time the graph store took to commit.")
	p("atlas_store_commit_seconds_sum %g\natlas_store_commit_seconds_count %d\n", commitS, commitN)
	help("atlas_store_needs", "gauge", "1 for each condition the graph store asks the admin to look at.")
	for _, c := range st.Needs {
		p("atlas_store_needs{code=\"%s\"} 1\n", l(c))
	}
	if st.Held != "" {
		p("atlas_store_needs{code=\"%s\"} 1\n", l(st.Held))
	}
	help("atlas_collector_inflight", "gauge", "Fetches reading now.")
	p("atlas_collector_inflight %d\n", m.inflight.Load())
	help("atlas_snapshot_age_seconds", "gauge", "Seconds since the graph store last took a commit.")
	if !lastOK.IsZero() {
		p("atlas_snapshot_age_seconds %d\n", int64(now.Sub(lastOK).Seconds()))
	}
}
