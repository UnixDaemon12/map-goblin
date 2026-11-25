package contract

import "fmt"

// The self-test checks (contract.md "Writers", writer/selftest.json), in
// the order SelfTest reports the first that fails.
const (
	// SelfTestNull: a `null` anywhere, as a member's value or an array
	// element. A reader reads null as absent, so only the writer's own test
	// can see it.
	SelfTestNull = "null"
	// SelfTestDrop: a dropped object or a dropped attribute or event count
	// (any contract mismatch).
	SelfTestDrop = "drop"
	// SelfTestUnknown: a value a reader read as unknown.
	SelfTestUnknown = "unknown"
	// SelfTestOptionalDropped: an invalid or wrong-typed optional member,
	// which a reader drops alone, uncounted, including false for a true-only flag.
	SelfTestOptionalDropped = "optional-dropped"
	// SelfTestZeroID: the all-zero ID in an ID member, which a reader parses
	// and no issuer mints.
	SelfTestZeroID = "zero-id"
)

// SelfTest decodes b, a document of the named view that a writer wrote, as
// a strict reader in self-test mode, and returns the first check it fails
// ("" when it passes): no `null` anywhere, zero drops, nothing unknown, no
// optional member dropped and no all-zero ID (C-021, C-047). Self-test
// mode only counts: what the document reads as is what any reader reads. A
// document the reader refuses returns the refusal as err. Every writer
// test decodes its own output this way.
func SelfTest(view string, b []byte) (string, error) {
	d, st, err := decodeAny(view, b)
	if err != nil {
		return "", err
	}
	null, err := hasNull(b)
	if err != nil {
		return "", err
	}
	switch {
	case null:
		return SelfTestNull, nil
	case st.Mismatch():
		return SelfTestDrop, nil
	case st.Unknown > 0:
		return SelfTestUnknown, nil
	case st.quiet > 0:
		return SelfTestOptionalDropped, nil
	case holdsZeroID(d):
		return SelfTestZeroID, nil
	}
	return "", nil
}

// decodeAny decodes a single-page document of the named view.
func decodeAny(view string, b []byte) (Document, Stats, error) {
	var o Options
	switch view {
	case ViewGraph:
		return wrap(DecodeGraph(b, o))
	case ViewEvents:
		return wrap(DecodeEvents(b, o))
	case ViewDeps:
		return wrap(DecodeDeps(b, o))
	case ViewImpact:
		return wrap(DecodeImpact(b, o))
	case ViewEntityState:
		return wrap(DecodeEntityState(b, o))
	case ViewPlacement:
		return wrap(DecodePlacement(b, o))
	}
	return nil, Stats{}, fmt.Errorf("homelab/1: self-test: no decoder for this view")
}

// wrap turns a typed decoder's result into a Document, nil on a refusal.
func wrap[T Document](d T, st Stats, err error) (Document, Stats, error) {
	if err != nil {
		return nil, st, err
	}
	return d, st, nil
}

// hasNull reports whether a document holds a null token anywhere.
func hasNull(b []byte) (bool, error) {
	p := newParser(b, MaxDepth)
	v, err := p.open()
	if err != nil {
		return false, err
	}
	found := false
	var walk func(v value) error
	walk = func(v value) error {
		switch v.k {
		case vNull:
			found = true
		case vArray:
			return p.elements(func() error {
				ev, err := p.open()
				if err != nil {
					return err
				}
				return walk(ev)
			})
		case vObject:
			return p.members(func(string) error {
				mv, err := p.open()
				if err != nil {
					return err
				}
				return walk(mv)
			})
		}
		return nil
	}
	if err := walk(v); err != nil {
		return false, err
	}
	return found, p.end()
}

// holdsZeroID reports whether a decoded document holds the all-zero ID in
// any ID member.
func holdsZeroID(d Document) bool {
	var ids []ID
	switch v := d.(type) {
	case *GraphView:
		for _, e := range v.Entities {
			ids = append(ids, e.ID)
			for _, c := range e.Claims {
				ids = append(ids, c.Net)
			}
		}
		for _, e := range v.Edges {
			ids = append(ids, e.From, e.To)
		}
	case *EventsView:
		for _, e := range v.Events {
			ids = append(ids, e.ID, e.Entity)
		}
	case *DepsView:
		ids = append(ids, v.Subject, v.Current)
		for _, it := range v.Items {
			ids = append(ids, it.Entity)
		}
	case *ImpactView:
		ids = append(ids, v.Root, v.Current)
		for _, it := range v.Items {
			ids = append(ids, it.Entity)
		}
	case *EntityStateView:
		for _, it := range v.Items {
			ids = append(ids, it.Entity)
		}
	case *PlacementView:
		ids = append(ids, v.Current)
		for _, it := range v.Items {
			ids = append(ids, it.Subject, it.Entity, it.Host.Entity)
			for _, s := range it.Storage {
				ids = append(ids, s.Entity)
			}
		}
	}
	for _, id := range ids {
		if allZeroID(id) {
			return true
		}
	}
	return false
}
