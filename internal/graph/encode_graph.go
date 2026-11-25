package graph

import (
	"crypto/sha256"
	"maps"
	"slices"
	"strconv"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// canonicalGraph is the hash input of a graph (Atlas-internal, never a
// contract shape): facets once with their keys, then entities, edges,
// joins and entity edges by index (indexes follow the canonical sort, so
// they are canonical too), with short member names. The writer's output is
// already canonical for the strings a graph holds (cleaned, valid UTF-8, no
// U+FFFD), so it is not re-parsed; TestCanonicalGraphIsCanonical and
// FuzzBuild check that contract.Canonical leaves it unchanged.
func canonicalGraph(g *Graph) ([]byte, error) {
	w := graphWriter{}
	w.graph(g)
	return w.b, nil
}

// hashGraph is the SHA-256 of canonicalGraph, written straight into the
// hash in blocks of graphFlush bytes: no value tree and no full encoding is
// made (P-2, P-3 of the 968d738 performance check). TestGraphWriterOracle
// and FuzzGraphWriter check both against the former tree writer.
func hashGraph(g *Graph) [32]byte {
	h := sha256.New()
	w := graphWriter{b: make([]byte, 0, graphFlush+graphFlush/4), out: h}
	w.graph(g)
	h.Write(w.b)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// graphFlush is the block the writer hands to the hash.
const graphFlush = 64 << 10

// graphWriter writes a graph's canonical encoding member by member, in the
// sorted member order contract.Canonical gives, with the omission rules of
// jord.add: an empty string, a false bool and a zero time are left out, an
// integer, a list and an object are always written. With out set it hands
// full blocks to out; without, b holds the whole encoding.
type graphWriter struct {
	b   []byte
	out interface{ Write([]byte) (int, error) }
}

// flush hands b to out once it holds a full block.
func (w *graphWriter) flush() {
	if w.out != nil && len(w.b) >= graphFlush {
		w.out.Write(w.b)
		w.b = w.b[:0]
	}
}

// gobj is one object being written: n counts its members so far.
type gobj struct {
	w *graphWriter
	n int
}

func (w *graphWriter) open() gobj {
	w.b = append(w.b, '{')
	return gobj{w: w}
}

func (o *gobj) close() { o.w.b = append(o.w.b, '}') }

// key starts member k; k is one of the writer's own names or a map key.
func (o *gobj) key(k string) {
	if o.n > 0 {
		o.w.b = append(o.w.b, ',')
	}
	o.n++
	o.w.b = appendString(o.w.b, k)
	o.w.b = append(o.w.b, ':')
}

// str writes a string member, left out when empty.
func (o *gobj) str(k, v string) {
	if v != "" {
		o.key(k)
		o.w.b = appendString(o.w.b, v)
	}
}

// strAll writes a string member even when empty (a jobj or jord literal).
func (o *gobj) strAll(k, v string) {
	o.key(k)
	o.w.b = appendString(o.w.b, v)
}

// flag writes true, or leaves the member out.
func (o *gobj) flag(k string, v bool) {
	if v {
		o.key(k)
		o.w.b = append(o.w.b, "true"...)
	}
}

func (o *gobj) int(k string, v int64) {
	o.key(k)
	o.w.b = appendInt(o.w.b, v)
}

// time writes a time as its string, left out when zero.
func (o *gobj) time(k string, t contract.Time) {
	if !t.IsZero() {
		o.key(k)
		o.w.b = appendString(o.w.b, t.String())
	}
}

func appendInt(b []byte, v int64) []byte { return strconv.AppendInt(b, v, 10) }

// list writes a list of n elements, each by el, flushing between them.
func (w *graphWriter) list(n int, el func(i int)) {
	w.b = append(w.b, '[')
	for i := 0; i < n; i++ {
		if i > 0 {
			w.b = append(w.b, ',')
		}
		el(i)
		w.flush()
	}
	w.b = append(w.b, ']')
}

func (w *graphWriter) idxList(xs []int32) {
	w.b = append(w.b, '[')
	for i, x := range xs {
		if i > 0 {
			w.b = append(w.b, ',')
		}
		w.b = appendInt(w.b, int64(x))
	}
	w.b = append(w.b, ']')
}

// strMap writes a map as an object with every member, sorted by key.
func (w *graphWriter) strMap(m map[string]string) {
	o := w.open()
	for _, k := range slices.Sorted(maps.Keys(m)) {
		o.strAll(k, m[k])
	}
	o.close()
}

func (w *graphWriter) facetKey(k FacetKey) {
	o := w.open()
	o.strAll("native", k.Native)
	o.strAll("scope", k.Scope)
	o.close()
}

func (w *graphWriter) claims(cs []Claim) {
	w.list(len(cs), func(i int) {
		c := &cs[i]
		o := w.open()
		o.strAll("c", c.Class.String())
		o.str("net", c.Net)
		o.strAll("s", c.Strength.String())
		o.strAll("v", c.Value)
		o.close()
	})
}

// graph writes the top-level object; member names in sorted order.
func (w *graphWriter) graph(g *Graph) {
	o := w.open()
	o.key("assignment")
	w.assignment(g)
	o.key("conflicts")
	w.conflicts(g.conflicts)
	o.key("edges")
	w.list(len(g.edges), func(i int) { w.edge(&g.edges[i]) })
	o.key("entities")
	w.list(len(g.entities), func(i int) { w.entity(&g.entities[i]) })
	o.key("entity_edges")
	w.list(len(g.eedges), func(i int) {
		e := &g.eedges[i]
		eo := w.open()
		eo.str("c", e.Confidence.String())
		eo.int("f", int64(e.From))
		eo.str("n", string(e.Need))
		eo.str("r", string(e.Rel))
		eo.flag("s", e.Stale)
		eo.int("t", int64(e.To))
		eo.close()
	})
	o.key("facets")
	w.list(len(g.facets), func(i int) { w.facet(&g.facets[i]) })
	o.key("peer_conflicts")
	w.conflicts(g.peerConflicts)
	o.key("peer_suggestions")
	w.suggestions(g.peerSuggestions)
	o.key("sources")
	w.list(len(g.sources), func(i int) {
		so := w.open()
		so.int("n", int64(g.sources[i].Items))
		so.strAll("scope", g.sources[i].Scope)
		so.close()
	})
	o.key("suggestions")
	w.suggestions(g.suggestions)
	o.close()
}

func (w *graphWriter) facet(f *Facet) {
	o := w.open()
	if len(f.Attrs) > 0 {
		o.key("at")
		w.strMap(f.Attrs)
	}
	o.flag("au", f.Authoritative)
	if len(f.Claims) > 0 {
		o.key("c")
		w.claims(f.Claims)
	}
	o.str("cl", f.Class.String())
	o.flag("co", f.Core)
	o.int("e", int64(f.Entity))
	o.str("fm", f.Form)
	o.key("k")
	w.facetKey(f.Key)
	o.str("kd", string(f.Kind))
	o.str("lb", f.Label)
	o.flag("rf", f.Ref)
	if f.HasStatus {
		o.str("s", f.Status.String())
	}
	o.time("sn", f.Seen)
	o.time("ss", f.StaleSince)
	o.str("st", f.State.String())
	o.flag("su", f.Suspended)
	o.close()
}

func (w *graphWriter) entity(e *Entity) {
	o := w.open()
	o.int("an", int64(e.Anchor))
	if len(e.Attrs) > 0 {
		o.key("at")
		w.strMap(e.Attrs)
	}
	o.key("co")
	w.idxList(e.Core)
	o.key("f")
	w.idxList(e.Facets)
	o.str("fm", e.Form)
	o.str("id", string(e.ID))
	o.str("idn", e.Identity.String())
	o.key("j")
	w.list(len(e.Joins), func(i int) {
		x := &e.Joins[i]
		jo := w.open()
		jo.int("a", int64(x.A))
		jo.int("b", int64(x.B))
		jo.str("c", x.Confidence.String())
		jo.str("k", x.Class.String())
		jo.str("ks", x.KeyScope)
		jo.int("r", int64(x.Rule))
		jo.str("v", x.Value)
		jo.close()
	})
	o.str("kd", string(e.Kind))
	o.str("lb", e.Label)
	o.str("s", e.Status.String())
	o.time("sn", e.Seen)
	o.time("ss", e.StaleSince)
	o.close()
}

func (w *graphWriter) edge(e *FacetEdge) {
	o := w.open()
	o.str("c", e.Confidence.String())
	o.key("e")
	w.list(len(e.Evidence), func(i int) {
		x := &e.Evidence[i]
		eo := w.open()
		eo.str("c", x.Confidence.String())
		if x.HasClaimed {
			eo.str("m", x.Claimed.String())
		}
		eo.str("n", string(x.Need))
		eo.str("r", x.Reason)
		eo.str("s", x.Scope)
		eo.time("t", x.Seen)
		eo.time("x", x.StaleSince)
		eo.close()
	})
	o.int("f", int64(e.From))
	o.str("n", string(e.Need))
	o.str("r", string(e.Rel))
	o.flag("s", e.Stale)
	o.int("t", int64(e.To))
	o.close()
}

func (w *graphWriter) conflicts(cs []Conflict) {
	w.list(len(cs), func(i int) {
		c := &cs[i]
		o := w.open()
		o.flag("ac", c.Accepted)
		o.strAll("code", c.Code)
		o.key("f")
		w.list(len(c.Facets), func(j int) { w.facetKey(c.Facets[j]) })
		o.strAll("id", string(c.ID))
		if len(c.Counts) > 0 {
			o.key("n")
			co := w.open()
			for _, k := range slices.Sorted(maps.Keys(c.Counts)) {
				co.int(k, int64(c.Counts[k]))
			}
			co.close()
		}
		o.close()
	})
}

func (w *graphWriter) suggestions(ss []Suggestion) {
	w.list(len(ss), func(i int) {
		s := &ss[i]
		o := w.open()
		o.key("a")
		w.facetKey(s.A)
		o.key("b")
		w.facetKey(s.B)
		o.strAll("code", s.Code)
		o.strAll("k", s.Class.String())
		o.close()
	})
}

// assignment writes the assignment: live members by facet index (a member
// not in the graph by its key), aliases and tombstones as in state.json.
func (w *graphWriter) assignment(g *Graph) {
	a := g.assignment
	if a == nil {
		a = &Assignment{}
	}
	o := w.open()
	o.key("aliases")
	w.list(len(a.Aliases), func(i int) {
		r := &a.Aliases[i]
		ro := w.open()
		ro.key("founder")
		w.facetKey(r.Founder)
		ro.strAll("id", string(r.ID))
		ro.int("n", int64(r.N))
		ro.strAll("target", string(r.Target))
		ro.time("until", r.Until)
		ro.close()
	})
	o.key("live")
	w.list(len(a.Live), func(i int) {
		r := &a.Live[i]
		ro := w.open()
		ro.time("cr", r.Created)
		ro.key("fd")
		w.facetKey(r.Founder)
		ro.strAll("id", string(r.ID))
		ro.key("m")
		w.list(len(r.Members), func(j int) {
			if fi, ok := g.byKey[r.Members[j]]; ok {
				w.b = appendInt(w.b, int64(fi))
			} else {
				w.facetKey(r.Members[j])
			}
		})
		ro.int("n", int64(r.N))
		ro.close()
	})
	o.key("tombs")
	w.list(len(a.Tombs), func(i int) {
		r := &a.Tombs[i]
		ro := w.open()
		ro.key("founder")
		w.facetKey(r.Founder)
		ro.time("gone", r.Gone)
		ro.strAll("id", string(r.ID))
		ro.int("n", int64(r.N))
		ro.close()
	})
	o.close()
}
