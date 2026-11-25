package graph

import (
	"cmp"
	"slices"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// precedence orders anchor candidates (design 4.5): trusted non-ref facets
// over ref facets over peer facets, then source rank, then the smallest
// facet key (the facet index, as facets are sorted by key).
func (b *builder) precedence(i, j int) int {
	cls := func(k int) int {
		f := &b.f[k]
		switch {
		case f.peer:
			return 2
		case f.ref:
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(cls(i), cls(j)), cmp.Compare(b.f[i].scope.rank(), b.f[j].scope.rank()), cmp.Compare(i, j))
}

// anchorOf returns the highest-precedence facet of a cluster.
func (b *builder) anchorOf(fs []int) int {
	best := fs[0]
	for _, f := range fs[1:] {
		if b.precedence(f, best) < 0 {
			best = f
		}
	}
	return best
}

// joinTree returns the maximum spanning tree of a cluster's joins by
// confidence (Kruskal; ties by rule order, then facet keys). It maximises
// the weakest join between every two facets, which impact needs (7.1).
func (b *builder) joinTree(fs []int, js []join) []join {
	slices.SortFunc(js, func(x, y join) int {
		xa, xb := min(x.a, x.b), max(x.a, x.b)
		ya, yb := min(y.a, y.b), max(y.a, y.b)
		return cmp.Or(cmp.Compare(y.conf, x.conf), cmp.Compare(x.rule, y.rule), cmp.Compare(xa, ya), cmp.Compare(xb, yb),
			compareKeyID(x.key, y.key))
	})
	parent := map[int]int{}
	for _, f := range fs {
		parent[f] = f
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	var tree []join
	for _, j := range js {
		ra, rb := find(j.a), find(j.b)
		if ra == rb {
			continue
		}
		parent[max(ra, rb)] = min(ra, rb)
		if j.a > j.b {
			j.a, j.b = j.b, j.a
		}
		tree = append(tree, j)
	}
	return tree
}

// coreOf returns the core facets of a cluster (design 4.5): every trusted,
// non-ref facet joined to the anchor through observed or declared joins
// only (along the join tree, which holds the strongest such path), the
// anchor included when it is trusted and non-ref. A facet joined by a
// self-reported key is "also seen as" and supplies nothing; a peer or ref
// facet is never core.
func (b *builder) coreOf(anchor int, tree []join) []int {
	adj := map[int][]int{}
	for _, j := range tree {
		if j.conf >= contract.ConfidenceDeclared {
			adj[j.a] = append(adj[j.a], j.b)
			adj[j.b] = append(adj[j.b], j.a)
		}
	}
	seen := map[int]bool{anchor: true}
	stack := []int{anchor}
	var core []int
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f := &b.f[x]; f.trusted && !f.ref {
			core = append(core, x)
		}
		for _, y := range adj[x] {
			if !seen[y] {
				seen[y] = true
				stack = append(stack, y)
			}
		}
	}
	slices.Sort(core)
	return core
}

// byAuthority sorts facets by attribute authority (declared > proxmox > nas
// > docker > unifi-device > ssh > proxy > unifi-client), ties by facet key.
func (b *builder) byAuthority(fs []int) []int {
	out := slices.Clone(fs)
	slices.SortFunc(out, func(i, j int) int {
		return cmp.Or(cmp.Compare(b.f[i].scope.authority(), b.f[j].scope.authority()), cmp.Compare(i, j))
	})
	return out
}

// derived is what an entity takes from its facets.
type derived struct {
	kind       contract.Kind
	form       string
	label      string
	attrs      map[string]string
	status     contract.Status
	seen       contract.Time
	staleSince contract.Time
	auth       []int
}

// derive computes an entity's kind, form, label, attributes, status, seen
// and stale_since from its facets (design 4.5, 4.6, CONS-11).
//
// Status comes only from authoritative core facets A, with L the live ones:
// if L is not empty, the worst of L's statuses and of A∖L's statuses that
// are warn or worse; else if A is not empty, the worst of each status
// raised to at least unknown; else unknown. So a secondary source's outage
// never turns an entity unknown, a primary outage never leaves it ok, and a
// stale warn or fail is never cleared by missing data.
//
// seen is the latest seen of the authoritative core facets; stale_since is
// set only when all of them are stale, to the latest of theirs. With no
// authoritative core facet the core facets are used, and with no core facet
// the anchor.
func (b *builder) derive(fs []int, anchor int, core []int) derived {
	var d derived
	d.kind = b.f[fs[0]].kind
	for _, f := range fs {
		if b.f[f].kind == contract.KindContainer {
			d.kind = contract.KindContainer
		}
	}
	for _, f := range b.byAuthority(core) {
		x := &b.f[f]
		if d.form == "" && x.form != "" {
			d.form = x.form
		}
		if d.label == "" && x.label != "" {
			d.label = x.label
		}
		for k, v := range x.attrs {
			if _, ok := d.attrs[k]; !ok {
				if d.attrs == nil {
					d.attrs = map[string]string{}
				}
				d.attrs[k] = v
			}
		}
	}
	for _, f := range core {
		if b.f[f].authoritative {
			d.auth = append(d.auth, f)
		}
	}
	st := func(f int) contract.Status {
		x := &b.f[f]
		if x.hasStatus {
			return x.status
		}
		return contract.StatusUnknown
	}
	switch {
	case len(d.auth) == 0:
		d.status = contract.StatusUnknown
	default:
		var live []contract.Status
		for _, f := range d.auth {
			if b.f[f].live {
				live = append(live, st(f))
			}
		}
		if len(live) > 0 {
			w := contract.Worst(live...)
			for _, f := range d.auth {
				if !b.f[f].live && st(f) >= contract.StatusWarn {
					w = w.Worst(st(f))
				}
			}
			d.status = w
		} else {
			w := contract.StatusUnknown
			for _, f := range d.auth {
				w = w.Worst(st(f).StaleAtLeast())
			}
			d.status = w
		}
	}
	over := d.auth
	if len(over) == 0 {
		over = core
	}
	if len(over) == 0 {
		over = []int{anchor}
	}
	allStale := true
	for _, f := range over {
		x := &b.f[f]
		if x.seen.After(d.seen) || d.seen.IsZero() {
			d.seen = x.seen
		}
		if x.staleSince.IsZero() {
			allStale = false
		}
	}
	if allStale {
		for _, f := range over {
			if x := &b.f[f]; x.staleSince.After(d.staleSince) || d.staleSince.IsZero() {
				d.staleSince = x.staleSince
			}
		}
	}
	return d
}
