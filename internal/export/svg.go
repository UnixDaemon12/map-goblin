package export

import (
	"bytes"
	"encoding/xml"
	"io"
	"math"
	"strconv"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// SVG is the first export format (chosen 2026-11-22). The file is plain text
// built only from a validated Artifact, so the whole file can be checked:
// no comments, title, desc, metadata, script, style imports, links, URLs,
// embedded data or foreign objects, and no text beyond export references,
// coarse kinds, relation codes and a fixed notice.

const (
	cellW, cellH = 140, 90
	radius       = 18
	laneGap      = 24 // control offset between edges sharing two nodes
	svgMargin    = 30
	noticeH      = 30
)

const svgStyle = `circle{fill:#eef2f7;stroke:#3b4a5c;stroke-width:1.5}` +
	`line,path{fill:none;stroke:#3b4a5c;stroke-width:1.2}.u{stroke-dasharray:5 4;stroke:#a0522d}` +
	`text{font:11px sans-serif;fill:#1d2733;text-anchor:middle;paint-order:stroke;stroke:#fff;stroke-width:3px;stroke-linejoin:round}` +
	`text.r{fill:#55606d;font-size:9px}text.n{text-anchor:start;font-size:10px}`

// The fixed notice. Share-safe output is sanitized, never claimed anonymous.
const svgNotice = "Map Goblin share-safe export. Sanitized, not anonymous. Dashed links are uncertain."

// ProjectSVG builds the share-safe projection for req and renders it.
func ProjectSVG(in graph.Inputs, req Request, rnd io.Reader) ([]byte, error) {
	a, err := Build(in, req, rnd)
	if err != nil {
		return nil, err
	}
	return RenderSVG(a)
}

// RenderSVG renders a share-safe Artifact. It re-validates the whole
// artifact first, so a hand-built or altered value can't smuggle text in.
func RenderSVG(a Artifact) ([]byte, error) {
	if err := validArtifact(a); err != nil {
		return nil, err
	}
	l, routes, anchors := plan(a)
	w, h := l.w, l.h
	ip := func(v float64) string { return strconv.Itoa(int(math.Round(v))) }

	var b bytes.Buffer
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 `)
	b.WriteString(strconv.Itoa(w) + " " + strconv.Itoa(h) + `" width="` + strconv.Itoa(w) + `" height="` + strconv.Itoa(h) + `">`)
	b.WriteString(`<style>` + svgStyle + `</style>`)
	for i, e := range a.Edges {
		r := routes[i]
		cls := ""
		if e.Uncertain {
			cls = ` class="u"`
		}
		switch {
		case r.via != nil:
			b.WriteString(`<path` + cls + ` d="M` + ip(r.p.x) + " " + ip(r.p.y))
			for _, c := range r.via {
				b.WriteString("L" + ip(c.x) + " " + ip(c.y))
			}
			b.WriteString("L" + ip(r.q.x) + " " + ip(r.q.y) + `"/>`)
		case r.bent:
			b.WriteString(`<path` + cls + ` d="M` + ip(r.p.x) + " " + ip(r.p.y) + "Q" + ip(r.c.x) + " " + ip(r.c.y) + " " + ip(r.q.x) + " " + ip(r.q.y) + `"/>`)
		default:
			b.WriteString(`<line` + cls + ` x1="` + ip(r.p.x) + `" y1="` + ip(r.p.y) + `" x2="` + ip(r.q.x) + `" y2="` + ip(r.q.y) + `"/>`)
		}
	}
	for i, nd := range a.Nodes {
		p := l.pos[i]
		b.WriteString(`<circle cx="` + ip(p.x) + `" cy="` + ip(p.y) + `" r="` + strconv.Itoa(radius) + `"/>`)
		b.WriteString(`<text x="` + ip(p.x) + `" y="` + ip(p.y+4) + `">`)
		escape(&b, nd.Ref)
		b.WriteString(`</text><text x="` + ip(p.x) + `" y="` + ip(p.y+radius+14) + `">`)
		escape(&b, nd.Kind)
		b.WriteString(`</text>`)
	}
	// Relation labels last, so no line or circle covers them.
	for i, e := range a.Edges {
		b.WriteString(`<text class="r" x="` + ip(anchors[i].x) + `" y="` + ip(anchors[i].y) + `">`)
		escape(&b, e.Rel)
		b.WriteString(`</text>`)
	}
	b.WriteString(`<text class="n" x="` + strconv.Itoa(svgMargin) + `" y="` + strconv.Itoa(h-svgMargin/2) + `">`)
	escape(&b, svgNotice)
	b.WriteString(`</text></svg>`)
	b.WriteByte('\n')
	if b.Len() > MaxBytes {
		return nil, ErrCapacity
	}
	return b.Bytes(), nil
}

// plan lays out a validated artifact: node cells, a route per edge and an
// anchor per relation label.
func plan(a Artifact) (*layout, []route, []pt) {
	idx := make(map[string]int, len(a.Nodes))
	for i, nd := range a.Nodes {
		idx[nd.Ref] = i
	}
	l := newLayout(a, idx)

	// Edges between the same two nodes take separate lanes.
	type pair struct{ a, b int }
	key := func(u, v int) pair { return pair{min(u, v), max(u, v)} }
	lanes := make(map[pair]int, len(a.Edges))
	for _, e := range a.Edges {
		lanes[key(idx[e.From], idx[e.To])]++
	}
	used := make(map[pair]int, len(lanes))
	gaps := make(map[pair]float64)
	routes := make([]route, len(a.Edges))
	for i, e := range a.Edges {
		u, v := idx[e.From], idx[e.To]
		k := key(u, v)
		gap, ok := gaps[k]
		if !ok {
			gap = l.laneGap(k.a, k.b, lanes[k])
			gaps[k] = gap
		}
		lane := (float64(used[k]) - float64(lanes[k]-1)/2) * gap
		used[k]++
		routes[i] = l.routeEdge(u, v, lane)
	}
	l.indexEdges(routes)
	anchors := make([]pt, len(a.Edges))
	for i, e := range a.Edges {
		anchors[i] = l.labelAt(i, routes[i], labelWidth(e.Rel))
	}
	return l, routes, anchors
}

func escape(b *bytes.Buffer, s string) { _ = xml.EscapeText(b, []byte(s)) }

var coarseKindSet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range coarseKinds {
		m[k] = true
	}
	return m
}()

// validArtifact accepts only what Build can produce in share-safe mode.
func validArtifact(a Artifact) error {
	if a.Format != "map-goblin-projection" || a.Version != 1 || a.Mode != ModeShareSafe || !a.Sanitized {
		return ErrInput
	}
	if len(a.Nodes) > maxNodes || len(a.Edges) > maxEdges {
		return ErrCapacity
	}
	refs := make(map[string]bool, len(a.Nodes))
	for _, nd := range a.Nodes {
		if !validRef(nd.Ref) || refs[nd.Ref] || !coarseKindSet[nd.Kind] {
			return ErrInput
		}
		refs[nd.Ref] = true
	}
	// Build never emits a self-loop: a merge that makes one drops it.
	for _, e := range a.Edges {
		if !refs[e.From] || !refs[e.To] || e.From == e.To || !relCodes[contract.Rel(e.Rel)] {
			return ErrInput
		}
	}
	return nil
}

func validRef(s string) bool {
	if len(s) < 2 || len(s) > 8 || s[0] != 'n' || s[1] == '0' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
