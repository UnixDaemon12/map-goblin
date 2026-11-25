package export

import (
	"container/heap"
	"math"
)

// The SVG layout. It reads only the validated artifact, so it can't carry
// anything the artifact doesn't, and the same artifact always lays out the
// same way. Nodes sit on a grid; each is placed, growing out from the
// best-connected node, on the free cell nearest its placed neighbours.
// Each edge is a straight line when that clears every other node, or else
// the first quadratic curve, from a fixed list of bends, that clears every
// other node and stays on the drawing, or else a gutter route: out to a
// corner of its cell, along the gaps between cells, and in from a corner
// of the other end's cell, which clears every node by construction. Each
// relation label goes on the first point of its edge that overlaps no
// node, no other edge and no earlier label.
//
// The work is bounded by counters, not by time, so the result stays
// deterministic: placement, routing and label search each have a budget
// sized so a worst-case view at the export caps renders within 250 ms on a
// development machine (about 140 ms of CPU measured). Past a budget the layout falls back to cheap choices:
// the lowest free cell, a straight edge (or its lane's curve) and a label
// at the middle of its edge. Those can overlap, but they stay on the
// drawing and carry nothing the artifact doesn't.

// node obstacle, relative to the centre: the circle and the kind label
// below it.
const (
	obsW, obsUp, obsDown = 30, radius + 4, radius + 19
	labelH               = 11
)

// bends are the curve offsets tried after the straight line, in pixels
// of the control point from the chord's midpoint (the curve's own peak is
// half that).
var bends = []float64{cellH, -cellH, 2 * cellH, -2 * cellH, 3.4 * cellH, -3.4 * cellH, 5 * cellH, -5 * cellH}

type pt struct{ x, y float64 }

type box struct{ x0, y0, x1, y1 float64 }

func (a box) overlaps(b box) bool { return a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1 }

// route is one drawn edge: from p to q through control c, straight when
// bent is false; or, when via is set, the gutter route p, via..., q in
// straight segments.
type route struct {
	p, c, q pt
	bent    bool
	via     []pt
}

// at is the point a fraction t along the route: by the curve's parameter,
// or by length on a gutter route.
func (r route) at(t float64) pt {
	if r.via != nil {
		pl := r.polyline()
		total := 0.0
		for i := 1; i < len(pl); i++ {
			total += math.Hypot(pl[i].x-pl[i-1].x, pl[i].y-pl[i-1].y)
		}
		d := t * total
		for i := 1; i < len(pl); i++ {
			s := math.Hypot(pl[i].x-pl[i-1].x, pl[i].y-pl[i-1].y)
			if d <= s && s > 0 {
				f := d / s
				return pt{pl[i-1].x + (pl[i].x-pl[i-1].x)*f, pl[i-1].y + (pl[i].y-pl[i-1].y)*f}
			}
			d -= s
		}
		return r.q
	}
	a, b, c := (1-t)*(1-t), 2*t*(1-t), t*t
	return pt{a*r.p.x + b*r.c.x + c*r.q.x, a*r.p.y + b*r.c.y + c*r.q.y}
}

type layout struct {
	// work left in each budget; see placeWork.
	placeLeft, routeLeft, labelLeft int
	// free is the lowest cell that may be free, for placement past budget.
	free int
	// ring is, per grid cell, the first ring round it that may hold a
	// free cell (placement only).
	ring       []int32
	cols, rows int
	w, h       int
	cell       []int // node index per cell, -1 free
	pos        []pt  // node centre per node index
	labels     [][]int32
	boxes      []box
	// segs indexes the drawn edges' segments by cell, so a label can avoid
	// other edges; nil past segBudget entries.
	segs    [][]int32
	segList []seg
}

type seg struct {
	a, b pt
	edge int
}

// segBudget bounds the edge index for label placement. Past it (only in
// large, dense views) labels avoid nodes and labels but not other edges.
const segBudget = 1 << 18

// Work budgets, in grid cells (and, for labels, also labels and edge
// segments) examined. A random view of 1,000 nodes and 3,000 edges uses
// well under each (TestSVGLayoutWorkIsBounded).
var (
	placeWork = 8_000_000
	routeWork = 3_000_000
	labelWork = 12_000_000
)

func newLayout(a Artifact, idx map[string]int) *layout {
	n := len(a.Nodes)
	// Four cells per node, so a node can usually sit next to its
	// neighbours and a curve can pass between them; the empty rows and
	// columns around the result are trimmed afterwards.
	cols := max(int(math.Ceil(math.Sqrt(4*float64(n)))), 1)
	rows := max((int(4*float64(n))+cols-1)/cols, 1)
	for cols*rows < n {
		rows++
	}
	l := &layout{pos: make([]pt, n), placeLeft: placeWork, routeLeft: routeWork, labelLeft: labelWork}
	l.grid(cols, rows)
	l.place(a, idx)
	l.trim()
	return l
}

func (l *layout) grid(cols, rows int) {
	l.cols, l.rows = cols, rows
	l.w, l.h = 2*svgMargin+cols*cellW, 2*svgMargin+rows*cellH+noticeH
	l.cell = make([]int, cols*rows)
	for i := range l.cell {
		l.cell[i] = -1
	}
	l.labels = make([][]int32, cols*rows)
}

// trim drops the empty rows and columns around the placed nodes.
func (l *layout) trim() {
	x0, y0, x1, y1 := l.cols, l.rows, -1, -1
	for c, v := range l.cell {
		if v >= 0 {
			x, y := c%l.cols, c/l.cols
			x0, y0, x1, y1 = min(x0, x), min(y0, y), max(x1, x), max(y1, y)
		}
	}
	if x1 < 0 {
		l.grid(1, 1)
		return
	}
	old, oc := l.cell, l.cols
	l.grid(x1-x0+1, y1-y0+1)
	for c, v := range old {
		if v >= 0 {
			nc := (c/oc-y0)*l.cols + (c%oc - x0)
			l.cell[nc], l.pos[v] = v, l.centre(nc)
		}
	}
}

func (l *layout) centre(c int) pt {
	return pt{float64(svgMargin + (c%l.cols)*cellW + cellW/2), float64(svgMargin + (c/l.cols)*cellH + cellH/2)}
}

// place puts every node on a cell: components by first node in artifact
// order, each grown from its best-connected node.
func (l *layout) place(a Artifact, idx map[string]int) {
	n := len(a.Nodes)
	if n == 0 {
		return
	}
	start := make([]int, n+1)
	for _, e := range a.Edges {
		start[idx[e.From]+1]++
		start[idx[e.To]+1]++
	}
	for i := range n {
		start[i+1] += start[i]
	}
	adj := make([]int, start[n])
	fill := make([]int, n)
	copy(fill, start[:n])
	for _, e := range a.Edges {
		f, t := idx[e.From], idx[e.To]
		adj[fill[f]], adj[fill[t]] = t, f
		fill[f]++
		fill[t]++
	}
	placed := make([]bool, n)
	comp := make([]int, n)
	for i := range comp {
		comp[i] = -1
	}
	deg := func(v int) int { return start[v+1] - start[v] }
	mid := pt{float64(l.w) / 2, float64(svgMargin + l.rows*cellH/2)}
	for s := range n {
		if comp[s] >= 0 {
			continue
		}
		// The component of s, then its best-connected node as the root.
		members := []int{s}
		comp[s] = s
		for i := 0; i < len(members); i++ {
			for _, m := range adj[start[members[i]]:start[members[i]+1]] {
				if comp[m] < 0 {
					comp[m] = s
					members = append(members, m)
				}
			}
		}
		root := s
		for _, m := range members {
			if d, best := deg(m), deg(root); d > best || d == best && m < root {
				root = m
			}
		}
		// Next is always the unplaced node with the most placed neighbours,
		// then the higher degree, then the lower index: a hub comes right
		// after its first neighbour, and its leaves gather round it.
		near := make(map[int]int)
		h := &cands{{v: root, deg: deg(root)}}
		for h.Len() > 0 {
			top := heap.Pop(h).(cand)
			v := top.v
			if placed[v] || top.near != near[v] {
				continue
			}
			target, k := pt{}, 0
			for _, m := range adj[start[v]:start[v+1]] {
				if placed[m] {
					target.x += l.pos[m].x
					target.y += l.pos[m].y
					k++
				}
			}
			if k == 0 {
				target = mid
			} else {
				target = pt{target.x / float64(k), target.y / float64(k)}
			}
			c := l.freeNear(target)
			l.cell[c], l.pos[v], placed[v] = v, l.centre(c), true
			for _, m := range adj[start[v]:start[v+1]] {
				if !placed[m] {
					near[m]++
					heap.Push(h, cand{v: m, near: near[m], deg: deg(m)})
				}
			}
		}
	}
}

// cand is a placement candidate; near is its count of placed neighbours
// when pushed, so an outdated entry is skipped.
type cand struct{ v, near, deg int }

type cands []cand

func (c cands) Len() int { return len(c) }
func (c cands) Less(i, j int) bool {
	if c[i].near != c[j].near {
		return c[i].near > c[j].near
	}
	if c[i].deg != c[j].deg {
		return c[i].deg > c[j].deg
	}
	return c[i].v < c[j].v
}
func (c cands) Swap(i, j int) { c[i], c[j] = c[j], c[i] }
func (c *cands) Push(x any)   { *c = append(*c, x.(cand)) }
func (c *cands) Pop() any {
	old := *c
	x := old[len(old)-1]
	*c = old[:len(old)-1]
	return x
}

// freeNear returns the free cell whose centre is nearest t (lowest index
// on a tie). Some cell is always free while a node is unplaced. Past the
// placement budget it returns the lowest free cell instead.
func (l *layout) freeNear(t pt) int {
	if l.placeLeft <= 0 {
		for l.cell[l.free] >= 0 {
			l.free++
		}
		return l.free
	}
	cx := min(max(int((t.x-svgMargin)/cellW), 0), l.cols-1)
	cy := min(max(int((t.y-svgMargin)/cellH), 0), l.rows-1)
	// Cells are never freed while placing, so the rings round a cell that
	// were full last time are full now: start at the first ring that had
	// a free cell. The result is the same, found with less work (a hub's
	// leaves all search round the hub).
	if l.ring == nil {
		l.ring = make([]int32, len(l.cell))
	}
	centre := cy*l.cols + cx
	best, bestD, first := -1, math.Inf(1), -1
	for r := int(l.ring[centre]); r <= max(l.cols, l.rows); r++ {
		if best >= 0 && float64(r-1)*cellH > bestD {
			break
		}
		for y := cy - r; y <= cy+r; y++ {
			if y < 0 || y >= l.rows {
				continue
			}
			step := 1
			if y != cy-r && y != cy+r {
				step = 2 * r
			}
			for x := cx - r; x <= cx+r; x += max(step, 1) {
				if x < 0 || x >= l.cols {
					continue
				}
				c := y*l.cols + x
				l.placeLeft--
				if l.cell[c] >= 0 {
					continue
				}
				if first < 0 {
					first = r
				}
				p := l.centre(c)
				if d := math.Hypot(p.x-t.x, p.y-t.y); d < bestD || d == bestD && c < best {
					best, bestD = c, d
				}
			}
		}
	}
	l.ring[centre] = int32(max(first, 0))
	return best
}

func nodeBox(p pt) box { return box{p.x - obsW, p.y - obsUp, p.x + obsW, p.y + obsDown} }

// segHits reports whether segment a-b crosses the box (Liang-Barsky).
func segHits(a, b pt, r box) bool {
	t0, t1 := 0.0, 1.0
	dx, dy := b.x-a.x, b.y-a.y
	for _, c := range [4][2]float64{{-dx, a.x - r.x0}, {dx, r.x1 - a.x}, {-dy, a.y - r.y0}, {dy, r.y1 - a.y}} {
		p, q := c[0], c[1]
		if p == 0 {
			if q < 0 {
				return false
			}
			continue
		}
		u := q / p
		if p < 0 {
			t0 = max(t0, u)
		} else {
			t1 = min(t1, u)
		}
		if t0 > t1 {
			return false
		}
	}
	return true
}

// cellsOn calls f for every grid cell segment a-b passes through, in order,
// until f returns false. Every node box lies inside its own cell, so a
// segment that crosses a box passes through that box's cell.
func (l *layout) cellsOn(a, b pt, f func(int) bool) bool {
	gx := func(x float64) float64 { return (x - svgMargin) / cellW }
	gy := func(y float64) float64 { return (y - svgMargin) / cellH }
	x0, y0, x1, y1 := gx(a.x), gy(a.y), gx(b.x), gy(b.y)
	ix, iy := int(math.Floor(x0)), int(math.Floor(y0))
	ex, ey := int(math.Floor(x1)), int(math.Floor(y1))
	dx, dy := x1-x0, y1-y0
	sx, sy := 1, 1
	if dx < 0 {
		sx = -1
	}
	if dy < 0 {
		sy = -1
	}
	next := func(v float64, i, s int, d float64) (float64, float64) {
		if d == 0 {
			return math.Inf(1), math.Inf(1)
		}
		b := float64(i)
		if s > 0 {
			b++
		}
		return (b - v) / d, float64(s) / d
	}
	tx, dtx := next(x0, ix, sx, dx)
	ty, dty := next(y0, iy, sy, dy)
	dtx, dty = math.Abs(dtx), math.Abs(dty)
	// A route stays on the drawing, at most one cell beyond the grid on
	// each side, so this bounds the walk.
	for steps := 0; steps <= l.cols+l.rows+6; steps++ {
		if ix >= 0 && ix < l.cols && iy >= 0 && iy < l.rows && !f(iy*l.cols+ix) {
			return false
		}
		if ix == ex && iy == ey {
			return true
		}
		if tx < ty {
			if tx > 1 {
				return true
			}
			ix += sx
			tx += dtx
		} else {
			if ty > 1 {
				return true
			}
			iy += sy
			ty += dty
		}
	}
	return true
}

// hits counts the nodes other than u and v whose boxes route r crosses,
// stopping once it reaches limit. Each cell examined spends routing
// budget; when the budget runs out mid-check the route counts as limit
// (unknown, so never taken as clear).
func (l *layout) hits(r route, u, v, limit int) int {
	n := 0
	r.segments(func(a, b pt) bool {
		l.cellsOn(a, b, func(c int) bool {
			if l.routeLeft--; l.routeLeft < 0 {
				n = limit
				return false
			}
			if o := l.cell[c]; o >= 0 && o != u && o != v && segHits(a, b, nodeBox(l.pos[o])) {
				n++
			}
			return n < limit
		})
		return n < limit
	})
	return n
}

// segments calls f for each straight segment of route r, in order, until
// f returns false: the line, the curve as curveSteps chords, or the gutter
// route's segments.
func (r route) segments(f func(a, b pt) bool) {
	switch {
	case r.via != nil:
		prev := r.p
		for _, c := range r.via {
			if !f(prev, c) {
				return
			}
			prev = c
		}
		f(prev, r.q)
	case r.bent:
		prev := r.p
		for i := 1; i <= curveSteps; i++ {
			cur := r.at(float64(i) / curveSteps)
			if !f(prev, cur) {
				return
			}
			prev = cur
		}
	default:
		f(r.p, r.q)
	}
}

// curveSteps is the number of chords a curve is checked and indexed as.
const curveSteps = 12

// inside reports whether a bent route stays on the drawing above the
// notice, a pixel clear of its edges. Its ends are node centres, inside;
// the curve's only other extreme per axis is where its derivative is zero.
func (l *layout) inside(r route) bool {
	in := func(p pt) bool {
		return p.x >= 1 && p.y >= 1 && p.x <= float64(l.w)-1 && p.y <= float64(l.h-noticeH)-1
	}
	if !in(r.p) || !in(r.q) {
		return false
	}
	for _, d := range [2][3]float64{{r.p.x, r.c.x, r.q.x}, {r.p.y, r.c.y, r.q.y}} {
		if den := d[0] - 2*d[1] + d[2]; den != 0 {
			if t := (d[0] - d[1]) / den; t > 0 && t < 1 && !in(r.at(t)) {
				return false
			}
		}
	}
	return true
}

// gutter is the route from u to v along the gaps between cells: from u's
// centre to the corner of its cell facing v, along the gap lines (a corner
// of v's column, then of its row), and in from the corner of v's cell
// facing u. Every node box lies strictly inside its own cell (obsW <
// cellW/2, obsUp and obsDown < cellH/2), a gap line is a cell border, and
// a centre-to-corner segment stays within its own cell, so the route
// crosses no other node's box. Corners are on the grid, so it stays on the
// drawing.
func (l *layout) gutter(u, v int) route {
	p, q := l.pos[u], l.pos[v]
	sx, sy := 1.0, -1.0
	if q.x < p.x {
		sx = -1
	}
	if q.y > p.y {
		sy = 1
	}
	tx, ty := -sx, -sy
	if q.x == p.x {
		tx = sx
	}
	if q.y == p.y {
		ty = sy
	}
	a := pt{p.x + sx*cellW/2, p.y + sy*cellH/2}
	b := pt{q.x + tx*cellW/2, q.y + ty*cellH/2}
	via := []pt{a}
	for _, c := range []pt{{b.x, a.y}, b} {
		if c != via[len(via)-1] {
			via = append(via, c)
		}
	}
	return route{p: p, q: q, via: via}
}

// laneGap is the control offset between lanes for k edges between u and
// v: laneGap*2 unless that would take the outer lanes off the drawing, and
// then smaller. A lane's curve moves linearly with its offset and the
// drawing is convex, so when both outer lanes fit, every lane does.
func (l *layout) laneGap(u, v, k int) float64 {
	gap := 2.0 * laneGap
	if k < 2 {
		return gap
	}
	for gap >= 1 {
		m := gap * float64(k-1) / 2
		if l.inside(l.laneRoute(u, v, m)) && l.inside(l.laneRoute(u, v, -m)) {
			return gap
		}
		gap *= 0.8
	}
	return 0
}

// laneRoute is the curve between u and v with control offset off.
func (l *layout) laneRoute(u, v int, off float64) route {
	p, q := l.pos[u], l.pos[v]
	a, b := p, q
	if v < u {
		a, b = q, p
	}
	dx, dy := b.x-a.x, b.y-a.y
	d := math.Hypot(dx, dy)
	if d == 0 {
		return route{p: p, c: p, q: q}
	}
	nx, ny := -dy/d, dx/d
	m := pt{(p.x + q.x) / 2, (p.y + q.y) / 2}
	return route{p: p, q: q, c: pt{math.Round(m.x + nx*off), math.Round(m.y + ny*off)}, bent: true}
}

// routeEdge picks the route for an edge between nodes u and v. lane spreads
// several edges between the same two nodes apart (0 for a single edge);
// the caller keeps its lanes on the drawing (laneGap).
func (l *layout) routeEdge(u, v int, lane float64) route {
	p, q := l.pos[u], l.pos[v]
	if p == q {
		return route{p: p, c: p, q: q}
	}
	// The bend direction is fixed per pair of nodes (laneRoute), so edges
	// both ways between them bend apart rather than cancel.
	best := route{p: p, c: pt{(p.x + q.x) / 2, (p.y + q.y) / 2}, q: q}
	if lane != 0 {
		best = l.laneRoute(u, v, lane)
	}
	if l.routeLeft <= 0 {
		return best
	}
	if l.hits(best, u, v, 1) == 0 {
		return best
	}
	for _, off := range bends {
		if r := l.laneRoute(u, v, lane+off); l.inside(r) && l.hits(r, u, v, 1) == 0 {
			return r
		}
	}
	return l.gutter(u, v)
}

// polyline is route r as straight segments.
func (r route) polyline() []pt {
	if r.via != nil {
		out := make([]pt, 0, len(r.via)+2)
		out = append(append(append(out, r.p), r.via...), r.q)
		return out
	}
	if !r.bent {
		return []pt{r.p, r.q}
	}
	out := make([]pt, 0, curveSteps+1)
	for i := 0; i <= curveSteps; i++ {
		out = append(out, r.at(float64(i)/curveSteps))
	}
	return out
}

// indexEdges records every route's segments by cell when the index fits
// segBudget entries. A counting pass first, which stops at the budget, so
// a dense view costs bounded work and no index memory.
func (l *layout) indexEdges(rs []route) {
	entries, segs := 0, 0
	each := func(f func(i int, a, b pt) bool) {
		ok := true
		for i, r := range rs {
			r.segments(func(a, b pt) bool { ok = f(i, a, b); return ok })
			if !ok {
				return
			}
		}
	}
	each(func(_ int, a, b pt) bool {
		segs++
		l.cellsOn(a, b, func(int) bool { entries++; return entries <= segBudget })
		return entries <= segBudget
	})
	if entries > segBudget {
		return
	}
	l.segs = make([][]int32, len(l.cell))
	l.segList = make([]seg, 0, segs)
	each(func(i int, a, b pt) bool {
		id := int32(len(l.segList))
		l.segList = append(l.segList, seg{a: a, b: b, edge: i})
		l.cellsOn(a, b, func(c int) bool { l.segs[c] = append(l.segs[c], id); return true })
		return true
	})
}

// labelAt places edge i's relation label of width w on route r and
// returns its text anchor (centre x, baseline y). It tries points along
// the edge, then beside it: first clear of nodes, labels and other edges,
// then clear of nodes and labels only, and else at the middle.
func (l *layout) labelAt(i int, r route, w float64) pt {
	passes := []bool{true, false}
	if l.segs == nil {
		passes = passes[1:]
	}
	if l.labelLeft <= 0 {
		passes = nil
	}
	for _, edges := range passes {
		for _, t := range [...]float64{0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8} {
			c := r.at(t)
			for _, d := range [...]pt{{0, 0}, {0, -labelH - 1}, {0, labelH + 1}, {-w/2 - 5, 0}, {w/2 + 5, 0}} {
				b := box{c.x + d.x - w/2, c.y + d.y - labelH/2, c.x + d.x + w/2, c.y + d.y + labelH/2}
				if l.labelFree(i, b, edges) {
					l.addLabel(b)
					return pt{(b.x0 + b.x1) / 2, b.y1 - 3}
				}
			}
		}
	}
	// The middle of the edge, moved onto the drawing if it hangs over.
	c := r.at(0.5)
	c.x = min(max(c.x, w/2+1), float64(l.w)-w/2-1)
	c.y = min(max(c.y, labelH/2+1), float64(l.h-noticeH)-labelH/2-1)
	b := box{c.x - w/2, c.y - labelH/2, c.x + w/2, c.y + labelH/2}
	if l.labelLeft > 0 {
		l.addLabel(b)
	}
	return pt{c.x, b.y1 - 3}
}

func (l *layout) cellRange(b box) (x0, y0, x1, y1 int) {
	x0 = min(max(int(math.Floor((b.x0-svgMargin)/cellW)), 0), l.cols-1)
	x1 = min(max(int(math.Floor((b.x1-svgMargin)/cellW)), 0), l.cols-1)
	y0 = min(max(int(math.Floor((b.y0-svgMargin)/cellH)), 0), l.rows-1)
	y1 = min(max(int(math.Floor((b.y1-svgMargin)/cellH)), 0), l.rows-1)
	return
}

// labelFree reports whether box b overlaps no node or placed label and,
// when edges is set, no segment of an edge other than edge.
func (l *layout) labelFree(edge int, b box, edges bool) bool {
	if b.x0 < 0 || b.y0 < 0 || b.x1 > float64(l.w) || b.y1 > float64(l.h-noticeH) {
		return false
	}
	x0, y0, x1, y1 := l.cellRange(b)
	for y := y0; y <= y1; y++ {
		for x := x0; x <= x1; x++ {
			c := y*l.cols + x
			if l.labelLeft -= 1 + len(l.labels[c]); edges {
				l.labelLeft -= len(l.segs[c])
			}
			if l.labelLeft < 0 {
				return false
			}
			if o := l.cell[c]; o >= 0 && b.overlaps(nodeBox(l.pos[o])) {
				return false
			}
			for _, i := range l.labels[c] {
				if b.overlaps(l.boxes[i]) {
					return false
				}
			}
			if !edges {
				continue
			}
			for _, i := range l.segs[c] {
				if sg := l.segList[i]; sg.edge != edge && segHits(sg.a, sg.b, b) {
					return false
				}
			}
		}
	}
	return true
}

func (l *layout) addLabel(b box) {
	i := int32(len(l.boxes))
	l.boxes = append(l.boxes, b)
	x0, y0, x1, y1 := l.cellRange(b)
	for y := y0; y <= y1; y++ {
		for x := x0; x <= x1; x++ {
			l.labels[y*l.cols+x] = append(l.labels[y*l.cols+x], i)
		}
	}
}

// labelWidth is a generous estimate of a 9px relation label's width.
func labelWidth(s string) float64 { return 5.6*float64(len(s)) + 4 }
