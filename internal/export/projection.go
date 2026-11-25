// Package export builds the bounded, allowlisted projection behind a Map
// diagram export, and renders it as SVG (RenderSVG, ProjectSVG). It is
// pure: no route, file, preference or network. The JSON encoding (Project)
// is a test witness of exactly what the renderer receives, not a public
// export format; SVG is the export format.
//
// Scope comes first. The projection never filters a globally merged graph:
// it admits only the selected scopes' sections and the decisions that touch
// nothing outside them, rebuilds a graph from those alone, and only then
// projects it. So an omitted scope can't contribute a merge, an edge, an
// identity or evidence to the result. A view whose isolation can't be shown
// is refused: a split that still separates selected facets but names an
// omitted one, and any view whose rebuilt graph joins two selected facets
// that the full graph keeps apart (an omitted split, same-source pair or
// kind conflict on a shared key can be what keeps them apart there).
//
// Share-safe output holds only export-local references (n1, n2, ...), fixed
// coarse kinds, relation codes and an uncertainty flag. References are
// allocated from a fresh random order for every artifact and never derive
// from a persistent ID. Topology shape itself is kept and can still be
// correlated across files: the output is sanitized, not anonymous.
package export

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Bounds: the supported size, and the largest artifact.
const (
	MaxScopes = 64
	MaxNodes  = 5000
	MaxEdges  = 50000
	MaxBytes  = 8 << 20
)

// maxNodes and maxEdges are the bounds in force; tests lower them to probe
// the boundary without building a 5,000-entity graph.
var maxNodes, maxEdges = MaxNodes, MaxEdges

// Mode names.
const (
	ModeShareSafe = "share-safe"
	ModePrivate   = "private"
)

var (
	// ErrMode is an invalid mode. A missing mode means share-safe.
	ErrMode = errors.New("export: invalid mode")
	// ErrPrivateUnavailable is returned for private mode, which needs a
	// live whole-scope permission check this pure increment does not have.
	// It never falls back to share-safe.
	ErrPrivateUnavailable = errors.New("export: private export is not available")
	// ErrScope is an empty, oversize, duplicate or unknown scope selection.
	ErrScope = errors.New("export: invalid scope selection")
	// ErrIsolation is a view whose isolation from omitted scopes can't be
	// shown, so it is refused rather than approximated.
	ErrIsolation = errors.New("export: selected scopes are not isolated")
	// ErrCapacity is a view over a bound. No partial artifact is returned.
	ErrCapacity = errors.New("export: view exceeds export bounds")
	// ErrInput is any graph input or shape the projection refuses.
	ErrInput = errors.New("export: invalid graph input")
)

// Request is one export request. Scopes are the scope strings the viewer
// explicitly selected, the declared scope included only if named.
type Request struct {
	Scopes []string
	Mode   string
	// Uncertain marks every edge uncertain: the caller's evidence behind
	// the inputs is stale, so no link in the view is current.
	Uncertain bool
}

// Artifact is the projected value: nothing else reaches a renderer.
type Artifact struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Mode      string `json:"mode"`
	Sanitized bool   `json:"sanitized"`
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
}

// Node is an export-local reference and a coarse kind.
type Node struct {
	Ref  string `json:"ref"`
	Kind string `json:"kind"`
}

// Edge joins two export-local references.
type Edge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Rel       string `json:"rel"`
	Uncertain bool   `json:"uncertain"`
}

// ParseMode maps a request mode. "" is share-safe.
func ParseMode(m string) (string, error) {
	switch m {
	case "", ModeShareSafe:
		return ModeShareSafe, nil
	case ModePrivate:
		return "", ErrPrivateUnavailable
	}
	return "", ErrMode
}

// Project returns the encoded share-safe artifact for req over in, or an
// error and no bytes. rnd supplies alias order; nil means crypto/rand.
func Project(in graph.Inputs, req Request, rnd io.Reader) ([]byte, error) {
	a, err := Build(in, req, rnd)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(a); err != nil {
		return nil, ErrInput
	}
	if buf.Len() > MaxBytes {
		return nil, ErrCapacity
	}
	return buf.Bytes(), nil
}

// Build returns the projected value for req over in.
func Build(in graph.Inputs, req Request, rnd io.Reader) (Artifact, error) {
	mode, err := ParseMode(req.Mode)
	if err != nil {
		return Artifact{}, err
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	admitted, whole, err := admit(in, req.Scopes)
	if err != nil {
		return Artifact{}, err
	}
	g, _, _, err := graph.Build(admitted)
	if err != nil {
		return Artifact{}, ErrInput
	}
	if !whole {
		if err := refines(in, g); err != nil {
			return Artifact{}, err
		}
	}
	return project(g, mode, rnd, req.Uncertain)
}

// refines refuses a view whose rebuilt graph g joins two selected facets
// that the full graph over in keeps apart.
//
// Linking works per key: one pair of claimants that can't link (a split,
// a same-source pair, a kind mismatch) makes the whole key offending, so no
// claimant links through it. An omitted facet or decision can therefore be
// all that keeps two selected facets apart, and admission alone can't see
// that. Comparing with the full graph can: the selected facets' partition
// in g must refine their partition in the full graph. Merging less is the
// intended effect of omitting a scope; merging more is refused.
//
// Edges need no separate check. A facet edge is a section's own edge or a
// declared edge, both kept unchanged for selected facets, so every entity
// edge of g lifts a facet edge the full graph has too, and its evidence is
// a subset of that edge's.
func refines(in graph.Inputs, g *graph.Graph) error {
	// A full input that doesn't build is bad input, not a view that
	// isn't isolated: refused either way, under the honest error.
	full, _, _, err := graph.Build(in)
	if err != nil {
		return ErrInput
	}
	seen := make([]int, g.NumEntities())
	for i := range seen {
		seen[i] = -1
	}
	for i := range g.NumFacets() {
		j, ok := full.FacetIndex(g.Facet(i).Key)
		if !ok {
			return ErrIsolation
		}
		e, fe := g.FacetEntity(i), full.FacetEntity(j)
		switch seen[e] {
		case -1:
			seen[e] = fe
		case fe:
		default:
			return ErrIsolation
		}
	}
	return nil
}

// Admit returns graph inputs holding only the selected scopes: their
// sections, and the decisions that reference nothing outside them. The
// persistent ID assignment is dropped, since no ID reaches the output.
func Admit(in graph.Inputs, scopes []string) (graph.Inputs, error) {
	out, _, err := admit(in, scopes)
	return out, err
}

// admit is Admit; whole says nothing was left out (every section and every
// decision admitted), so the view is the full graph.
func admit(in graph.Inputs, scopes []string) (graph.Inputs, bool, error) {
	if len(scopes) == 0 || len(scopes) > MaxScopes {
		return graph.Inputs{}, false, ErrScope
	}
	allowed := make(map[string]bool, len(scopes))
	for _, s := range scopes {
		if s == "" || allowed[s] {
			return graph.Inputs{}, false, ErrScope
		}
		allowed[s] = true
	}
	known := map[string]bool{}
	out := graph.Inputs{Key: in.Key, T: in.T}
	for _, sec := range in.Sections {
		if sec == nil {
			return graph.Inputs{}, false, ErrInput
		}
		name := sec.Scope.String()
		if known[name] {
			return graph.Inputs{}, false, ErrInput
		}
		known[name] = true
		if allowed[name] {
			out.Sections = append(out.Sections, sec)
		}
	}
	declared := graph.DeclaredScope().String()
	known[declared] = true
	for s := range allowed {
		if !known[s] {
			return graph.Inputs{}, false, ErrScope
		}
	}
	whole := len(out.Sections) == len(in.Sections) && allowed[declared]
	if in.Decisions == nil {
		return out, whole, nil
	}
	in1 := func(k graph.FacetKey) bool { return allowed[k.Scope] }
	var kept []graph.Decision
	for _, d := range in.Decisions.List() {
		keep, err := admitDecision(d, in1, allowed[declared], allowed)
		if err != nil {
			return graph.Inputs{}, false, err
		}
		if keep {
			kept = append(kept, d)
		}
	}
	ds, err := graph.NewDecisions(kept)
	if err != nil {
		return graph.Inputs{}, false, ErrInput
	}
	out.Decisions = ds
	return out, whole && len(kept) == len(in.Decisions.List()), nil
}

// admitDecision says whether d may shape the selected view.
//   - A merge or confirm that touches an omitted facet is dropped. That
//     mostly merges less, but a dropped merge can also change which keys
//     are offending (a merged set split from a selected facet), so Build's
//     refinement check still applies.
//   - A reject that names an omitted facet is dropped: with that facet
//     absent there is nothing to keep apart.
//   - A split wholly inside is kept. One that still separates selected
//     facets on both sides but names an omitted facet is refused. One with
//     no selected facet on one side is dropped here; it can still make a
//     shared key offending in the full graph, so Build then refuses the view
//     if the rebuilt graph joins selected facets the full graph keeps apart.
//   - ignore-key is always kept: it only ever prevents a merge.
//   - Declared entities and edges need the declared scope selected, and an
//     edge needs both ends selected.
func admitDecision(d graph.Decision, in1 func(graph.FacetKey) bool, declaredOK bool, allowed map[string]bool) (bool, error) {
	all := func(ks ...graph.FacetKey) (every, none bool) {
		every, none = true, true
		for _, k := range ks {
			if in1(k) {
				none = false
			} else {
				every = false
			}
		}
		return
	}
	switch d.Kind {
	case graph.DecideMerge:
		every, _ := all(d.Facets...)
		return every, nil
	case graph.DecideConfirm:
		every, _ := all(d.Peer, d.Target)
		return every, nil
	case graph.DecideReject:
		every, _ := all(d.Peer, d.Target)
		return every, nil
	case graph.DecideSplit:
		lEvery, lNone := all(d.Left...)
		rEvery, rNone := all(d.Right...)
		switch {
		case lEvery && rEvery:
			return true, nil
		case lNone || rNone:
			return false, nil
		}
		return false, ErrIsolation
	case graph.DecideIgnoreKey:
		return true, nil
	case graph.DecideAcceptConflict:
		return false, nil
	case graph.DecideAcceptDrop:
		return allowed[d.Scope], nil
	case graph.DecideDeclareEntity:
		return declaredOK, nil
	case graph.DecideDeclareEdge:
		every, _ := all(d.Edge.From, d.Edge.To)
		return declaredOK && every, nil
	}
	return false, ErrInput
}

var coarseKinds = map[contract.Kind]string{
	contract.KindHost: "host", contract.KindContainer: "container", contract.KindService: "service",
	contract.KindShare: "share", contract.KindStorage: "storage", contract.KindNetwork: "network",
	contract.KindDevice: "device", contract.KindRoute: "route", contract.KindUnknown: "unknown",
}

var relCodes = map[contract.Rel]bool{
	contract.RelRunsOn: true, contract.RelStoredOn: true, contract.RelDependsOn: true, contract.RelServedBy: true,
	contract.RelProxiesTo: true, contract.RelConnectedVia: true, contract.RelMemberOf: true, contract.RelUnknown: true,
}

func project(g *graph.Graph, mode string, rnd io.Reader, uncertain bool) (Artifact, error) {
	n := g.NumEntities()
	if n > maxNodes {
		return Artifact{}, ErrCapacity
	}
	if g.NumEntityEdges() > maxEdges {
		return Artifact{}, ErrCapacity
	}
	// A fresh random permutation per artifact: refs never follow graph
	// order, which derives from IDs.
	perm := make([]int, n)
	for i := range perm {
		perm[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := randIntn(rnd, i+1)
		if err != nil {
			return Artifact{}, ErrInput
		}
		perm[i], perm[j] = perm[j], perm[i]
	}
	ref := make([]string, n)
	a := Artifact{Format: "map-goblin-projection", Version: 1, Mode: mode, Sanitized: true,
		Nodes: make([]Node, n), Edges: []Edge{}}
	for pos, ei := range perm {
		ref[ei] = "n" + strconv.Itoa(pos+1)
		k, ok := coarseKinds[g.EntityAt(ei).Kind]
		if !ok {
			return Artifact{}, ErrInput
		}
		a.Nodes[pos] = Node{Ref: ref[ei], Kind: k}
	}
	for i := range g.NumEntityEdges() {
		e := g.EntityEdge(i)
		if int(e.From) < 0 || int(e.From) >= n || int(e.To) < 0 || int(e.To) >= n || !relCodes[e.Rel] {
			return Artifact{}, ErrInput
		}
		a.Edges = append(a.Edges, Edge{From: ref[e.From], To: ref[e.To], Rel: string(e.Rel),
			Uncertain: uncertain || e.Stale || e.Confidence < contract.ConfidenceDeclared})
	}
	slices.SortFunc(a.Edges, func(x, y Edge) int {
		if c := cmpRef(x.From, y.From); c != 0 {
			return c
		}
		if c := cmpRef(x.To, y.To); c != 0 {
			return c
		}
		if x.Rel != y.Rel {
			if x.Rel < y.Rel {
				return -1
			}
			return 1
		}
		if x.Uncertain == y.Uncertain {
			return 0
		}
		if !x.Uncertain {
			return -1
		}
		return 1
	})
	return a, nil
}

func cmpRef(a, b string) int {
	x, _ := strconv.Atoi(a[1:])
	y, _ := strconv.Atoi(b[1:])
	return x - y
}

// randIntn draws an unbiased integer in [0, n) from r.
func randIntn(r io.Reader, n int) (int, error) {
	max := ^uint64(0) - ^uint64(0)%uint64(n)
	var b [8]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(b[:])
		if v < max {
			return int(v % uint64(n)), nil
		}
	}
}
