package contract

import (
	"cmp"
	"slices"
	"unicode/utf8"
)

// The item views (deps, impact, entity-state, placement) are provisional
// until their reader's maintainers agree. Their top-level members follow the
// header's rule: any fault in one, required or optional, refuses the
// document (bad-header); an absent `items` is empty.

// topOptID reads an optional top-level ID (`current`): absent or null is
// none; ok is false when a present value is not a valid entity ID.
func topOptID(v value) (ID, bool) {
	if !v.present() {
		return "", true
	}
	id, d := reqID(v, PrefixEntity)
	return id, d == ""
}

// readCounts reads a required top-level counts object whose members are
// all required integers; unknown members are counted in st and ignored. ok
// is false when the object or a member is missing or of the wrong type.
func readCounts(p *parser, names []string, dst []*int64, st *Stats) (bool, error) {
	v, err := p.open()
	if err != nil {
		return false, err
	}
	if v.k != vObject {
		return false, p.skipRest(v)
	}
	got := make([]bool, len(names))
	ok := true
	err = p.members(func(name string) error {
		for i, n := range names {
			if n == name {
				cv, err := p.scalar()
				if cv.k != vNumber {
					ok = false
				}
				*dst[i] = cv.n
				got[i] = true
				return err
			}
		}
		n, err := p.skipUnknown()
		st.Unknown += n
		return err
	})
	for _, g := range got {
		ok = ok && g
	}
	return ok, err
}

// ---- deps ----

// readDepsItem reads one deps item. Checks in member-table order: entity,
// kind, seen, stale, rel, dir, depth, confidence, holdable.
func readDepsItem(p *parser) (DepsItem, Stats, Drop, error) {
	var it DepsItem
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return it, dropReport(nil), d, err
	}
	var entity, kind, status, seen, stale, rel, dir, depth, conf, hold value
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "entity":
			entity, err = p.scalar()
		case "kind":
			kind, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "stale":
			stale, err = p.scalar()
		case "rel":
			rel, err = p.scalar()
		case "dir":
			dir, err = p.scalar()
		case "depth":
			depth, err = p.scalar()
		case "confidence":
			conf, err = p.scalar()
		case "holdable":
			hold, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return it, in, "", err
	}
	var dEnt, dKind, dSeen, dStale, dRel, dDir, dDepth, dConf, dHold Drop
	var rs, ds, cs string
	it.Entity, dEnt = reqID(entity, PrefixEntity)
	it.Kind, dKind = reqKind(kind)
	it.Seen, dSeen = reqTime(seen)
	it.Stale, dStale = reqBool(stale)
	rs, dRel = reqString(rel, anyString)
	ds, dDir = reqString(dir, anyString)
	it.Depth, dDepth = reqPositive(depth)
	cs, dConf = reqString(conf, anyString)
	it.Holdable, dHold = reqBool(hold)
	if d := first(dEnt, dKind, dSeen, dStale, dRel, dDir, dDepth, dConf, dHold); d != "" {
		return DepsItem{}, dropReport(depsIdent(entity, dir)), d, nil
	}
	in.unknownUnless(knownKind(kind.s))
	it.Status = effective(optStatus(status, &in), it.Stale)
	it.Rel = ParseRel(rs)
	it.Dir = ParseDir(ds)
	it.Confidence = ParseConfidence(cs)
	in.unknownUnless(knownRel(rs))
	in.unknownUnless(knownDir(ds))
	in.unknownUnless(knownConfidence(cs))
	return it, in, "", nil
}

// depsIdent reads a deps item's identity (entity, dir): nil when `entity`
// is not a valid entity ID or `dir` is not a dir of this rev.
func depsIdent(entity, dir value) Identity {
	e, ok := readID(entity, PrefixEntity)
	if !ok || dir.k != vString || !knownDir(dir.s) {
		return nil
	}
	return Identity{e, dir.s}
}

func depsKey(it DepsItem) string { return string(it.Entity) + " " + string(it.Dir) }

func compareDeps(a, b DepsItem) int {
	return cmp.Or(cmp.Compare(a.Entity, b.Entity), cmp.Compare(a.Dir, b.Dir))
}

// DecodeDeps decodes a `deps` view (provisional). Required top-level
// members: subject, counts, truncated; optional: current, items. An item is
// identified by (entity, dir): items sharing it are all dropped
// (duplicate-id).
func DecodeDeps(b []byte, o Options) (*DepsView, Stats, error) {
	v, st, err := decodeDepsPage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v.resolve(&st)
	return v, st, nil
}

// resolve runs the checks across the items of the delivered pages
// (dedupDeps).
func (v *DepsView) resolve(st *Stats) { v.Items = dedupDeps(v.Items, st) }

// decodeDepsPage decodes one page of a `deps` walk: every check that stays
// inside one item. ResolvePages runs the checks across them.
func decodeDepsPage(b []byte, o Options) (*DepsView, Stats, error) {
	lim := o.Limits.withDefaults(ViewDeps)
	v := &DepsView{}
	var st, cst Stats
	n := 0
	bad := false
	var subject, current, trunc value
	countsOK, countsSeen := false, false
	body := func(p *parser, name string) (bool, error) {
		var err error
		switch name {
		case "subject":
			subject, err = p.scalar()
			return true, err
		case "current":
			current, err = p.scalar()
			return true, err
		case "truncated":
			trunc, err = p.scalar()
			return true, err
		case "counts":
			countsSeen = true
			countsOK, err = readCounts(p, []string{"needs_unlinked", "needed_by_unlinked"},
				[]*int64{&v.Counts.NeedsUnlinked, &v.Counts.NeededByUnlinked}, &cst)
			return true, err
		case "items":
			return true, arrayMember(p, &bad, &n, lim.MaxItems, func() error {
				it, in, d, err := readDepsItem(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				v.Items = append(v.Items, it)
				return nil
			})
		}
		return false, nil
	}
	h, top, err := readDoc(b, ViewDeps, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	var dSub Drop
	var curOK bool
	v.Subject, dSub = reqID(subject, PrefixEntity)
	v.Current, curOK = topOptID(current)
	if bad || dSub != "" || (!o.Asked.IsZero() && v.Subject != o.Asked) || !curOK || trunc.k != vBool || !countsSeen || !countsOK {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if n > lim.MaxItems {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	v.Truncated = trunc.b
	st.merge(top)
	st.merge(cst)
	st.Elements = Elements{Items: n}
	v.Header = h
	return v, st, nil
}

// dedupDeps applies the identity rule of deps items, (entity, dir), and
// sorts them: items sharing a rev-1 dir are all dropped (duplicate-id);
// items whose dirs read unknown and share an entity read alike, so the
// first in a total order of their readings is kept and the rest are counted
// unknown, never a mismatch (A1C-2).
func dedupDeps(items []DepsItem, st *Stats) []DepsItem {
	count := make(map[string]int, len(items))
	for _, it := range items {
		count[depsKey(it)]++
	}
	slices.SortFunc(items, func(a, b DepsItem) int {
		return cmp.Or(compareDeps(a, b), cmp.Compare(a.Rel, b.Rel), cmp.Compare(a.Depth, b.Depth),
			cmp.Compare(a.Confidence, b.Confidence), cmp.Compare(boolInt(a.Holdable), boolInt(b.Holdable)),
			cmp.Compare(boolInt(a.Stale), boolInt(b.Stale)), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Status.Metric(), b.Status.Metric()), cmp.Compare(a.Seen.Unix(), b.Seen.Unix()))
	})
	var out []DepsItem
	for _, it := range items {
		if count[depsKey(it)] > 1 {
			if it.Dir != DirUnknown {
				st.drop(DropDuplicateID)
				st.report(Identity{string(it.Entity), string(it.Dir)})
				continue
			}
			if n := len(out); n > 0 && depsKey(out[n-1]) == depsKey(it) {
				st.Unknown++
				continue
			}
		}
		out = append(out, it)
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- impact ----

// readImpactItem reads one impact item. Checks in member-table order:
// entity, kind, effect, confidence, holdable, stale.
func readImpactItem(p *parser) (ImpactItem, Stats, Drop, error) {
	var it ImpactItem
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return it, dropReport(nil), d, err
	}
	var entity, kind, effect, firm, conf, hold, stale value
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "entity":
			entity, err = p.scalar()
		case "kind":
			kind, err = p.scalar()
		case "effect":
			effect, err = p.scalar()
		case "firm":
			firm, err = p.scalar()
		case "confidence":
			conf, err = p.scalar()
		case "holdable":
			hold, err = p.scalar()
		case "stale":
			stale, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return it, in, "", err
	}
	var dEnt, dKind, dEff, dConf, dHold, dStale Drop
	var es, cs string
	it.Entity, dEnt = reqID(entity, PrefixEntity)
	it.Kind, dKind = reqKind(kind)
	es, dEff = reqString(effect, anyString)
	cs, dConf = reqString(conf, anyString)
	it.Holdable, dHold = reqBool(hold)
	it.Stale, dStale = reqBool(stale)
	if d := first(dEnt, dKind, dEff, dConf, dHold, dStale); d != "" {
		return ImpactItem{}, dropReport(identOf(entity, PrefixEntity)), d, nil
	}
	in.unknownUnless(knownKind(kind.s))
	it.Effect = ParseEffect(es)
	it.Confidence = ParseConfidence(cs)
	in.unknownUnless(knownEffect(es))
	in.unknownUnless(knownConfidence(cs))
	// An unrecognised firm value claims nothing firmer: read as absent and
	// counted as unknown. "unknown" is no firm bound either.
	if firm.k == vString {
		if f := ParseEffect(firm.s); f != EffectUnknown {
			it.Firm = f
		} else {
			in.Unknown++
		}
	} else if firm.present() {
		in.quiet++
	}
	return it, in, "", nil
}

// DecodeImpact decodes an `impact` view (provisional). Required top-level
// members: root, mode, counts, truncated; optional: current, items. Items
// sharing an entity are all dropped (duplicate-id).
func DecodeImpact(b []byte, o Options) (*ImpactView, Stats, error) {
	v, st, err := decodeImpactPage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v.resolve(&st)
	return v, st, nil
}

// resolve runs the checks across the items of the delivered pages: items
// sharing an entity are all dropped (duplicate-id); the rest are sorted.
func (v *ImpactView) resolve(st *Stats) {
	v.Items = dropDuplicates(v.Items, func(it ImpactItem) string { return string(it.Entity) }, st, true)
	slices.SortFunc(v.Items, func(a, b ImpactItem) int { return cmp.Compare(a.Entity, b.Entity) })
}

// decodeImpactPage decodes one page of an `impact` walk: every check that
// stays inside one item. ResolvePages runs the checks across them.
func decodeImpactPage(b []byte, o Options) (*ImpactView, Stats, error) {
	lim := o.Limits.withDefaults(ViewImpact)
	v := &ImpactView{}
	var st, cst Stats
	n := 0
	bad := false
	var root, current, mode, trunc, incomplete, withheld value
	countsOK, countsSeen := false, false
	body := func(p *parser, name string) (bool, error) {
		var err error
		switch name {
		case "root":
			root, err = p.scalar()
			return true, err
		case "current":
			current, err = p.scalar()
			return true, err
		case "mode":
			mode, err = p.scalar()
			return true, err
		case "truncated":
			trunc, err = p.scalar()
			return true, err
		case "incomplete":
			incomplete, err = p.scalar()
			return true, err
		case "withheld":
			withheld, err = p.scalar()
			return true, err
		case "counts":
			countsSeen = true
			countsOK, err = readCounts(p, []string{"stop", "cutoff", "degrade", "unknown"},
				[]*int64{&v.Counts.Stop, &v.Counts.Cutoff, &v.Counts.Degrade, &v.Counts.Unknown}, &cst)
			return true, err
		case "items":
			return true, arrayMember(p, &bad, &n, lim.MaxItems, func() error {
				it, in, d, err := readImpactItem(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				v.Items = append(v.Items, it)
				return nil
			})
		}
		return false, nil
	}
	h, top, err := readDoc(b, ViewImpact, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	var dRoot Drop
	var curOK bool
	v.Root, dRoot = reqID(root, PrefixEntity)
	v.Current, curOK = topOptID(current)
	// incomplete (provisional) is an optional top-level boolean: absent or
	// null reads false, any other type refuses the document (bad-header).
	badIncomplete := incomplete.present() && incomplete.k != vBool
	// withheld (provisional) is an optional top-level integer: absent or
	// null reads 0, any other type refuses the document (bad-header).
	badWithheld := withheld.present() && withheld.k != vNumber
	if bad || dRoot != "" || (!o.Asked.IsZero() && v.Root != o.Asked) || !curOK || mode.k != vString || trunc.k != vBool || !countsSeen || !countsOK || badIncomplete || badWithheld {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if n > lim.MaxItems {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	v.Mode = ParseMode(mode.s)
	st.unknownUnless(knownMode(mode.s))
	v.Truncated = trunc.b
	v.Incomplete = incomplete.k == vBool && incomplete.b
	if incomplete.k == vBool && !incomplete.b {
		st.quiet++
	}
	if withheld.k == vNumber {
		// A writer writes withheld only above 0: a 0 reads as absent,
		// uncounted, as incomplete false does.
		v.Withheld = withheld.n
		if withheld.n == 0 {
			st.quiet++
		}
	}
	st.merge(top)
	st.merge(cst)
	st.Elements = Elements{Items: n}
	v.Header = h
	return v, st, nil
}

// ---- entity-state ----

// readEntityStateItem reads one entity-state item. Checks in member-table
// order: entity, status, seen.
func readEntityStateItem(p *parser) (EntityStateItem, Stats, Drop, error) {
	var it EntityStateItem
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return it, dropReport(nil), d, err
	}
	var entity, status, since, seen value
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "entity":
			entity, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "since":
			since, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return it, in, "", err
	}
	var dEnt, dStatus, dSeen Drop
	var ss string
	it.Entity, dEnt = reqID(entity, PrefixEntity)
	ss, dStatus = reqString(status, anyString)
	it.Seen, dSeen = reqTime(seen)
	if d := first(dEnt, dStatus, dSeen); d != "" {
		return EntityStateItem{}, dropReport(identOf(entity, PrefixEntity)), d, nil
	}
	it.Status = ParseStatus(ss)
	in.unknownUnless(knownStatus(ss))
	it.Since = optTime(since, &in)
	return it, in, "", nil
}

// DecodeEntityState decodes an `entity-state` view (provisional). Items
// sharing an entity are all dropped (duplicate-id).
func DecodeEntityState(b []byte, o Options) (*EntityStateView, Stats, error) {
	v, st, err := decodeEntityStatePage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v.resolve(&st)
	return v, st, nil
}

// resolve runs the checks across the items of the delivered pages: items
// sharing an entity are all dropped (duplicate-id); the rest are sorted.
func (v *EntityStateView) resolve(st *Stats) {
	v.Items = dropDuplicates(v.Items, func(it EntityStateItem) string { return string(it.Entity) }, st, true)
	slices.SortFunc(v.Items, func(a, b EntityStateItem) int { return cmp.Compare(a.Entity, b.Entity) })
}

// decodeEntityStatePage decodes one page of an `entity-state` walk: every
// check that stays inside one item. ResolvePages runs the checks across
// them.
func decodeEntityStatePage(b []byte, o Options) (*EntityStateView, Stats, error) {
	lim := o.Limits.withDefaults(ViewEntityState)
	v := &EntityStateView{}
	var st Stats
	n := 0
	bad := false
	body := func(p *parser, name string) (bool, error) {
		if name != "items" {
			return false, nil
		}
		return true, arrayMember(p, &bad, &n, lim.MaxItems, func() error {
			it, in, d, err := readEntityStateItem(p)
			if err != nil {
				return err
			}
			if d != "" {
				st.drop(d)
				st.merge(in)
				return nil
			}
			st.merge(in)
			v.Items = append(v.Items, it)
			return nil
		})
	}
	h, top, err := readDoc(b, ViewEntityState, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	if bad {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if n > lim.MaxItems {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	st.merge(top)
	st.Elements = Elements{Items: n}
	v.Header = h
	return v, st, nil
}

// ---- placement ----

// readPlacementHost reads the optional `host` member of a placement item.
// present is false for absent (the caller never calls it then) or null. A
// host of another JSON type is bad-type; a host object's checks run in
// member-table order: entity, kind, seen, stale.
func readPlacementHost(p *parser) (h PlacementHost, in Stats, d Drop, present bool, err error) {
	v, err := p.open()
	if err != nil {
		return h, in, "", false, err
	}
	switch v.k {
	case vNull:
		return h, in, "", false, nil
	case vObject:
	default:
		return h, in, DropBadType, true, p.skipRest(v)
	}
	var entity, kind, status, seen, run, stale, form value
	err = p.members(func(name string) error {
		var err error
		switch name {
		case "entity":
			entity, err = p.scalar()
		case "kind":
			kind, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "run":
			run, err = p.scalar()
		case "stale":
			stale, err = p.scalar()
		case "form":
			form, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return h, in, "", true, err
	}
	var dEnt, dKind, dSeen, dStale Drop
	h.Entity, dEnt = reqID(entity, PrefixEntity)
	h.Kind, dKind = reqKind(kind)
	h.Seen, dSeen = reqTime(seen)
	h.Stale, dStale = reqBool(stale)
	if d := first(dEnt, dKind, dSeen, dStale); d != "" {
		return PlacementHost{}, Stats{}, d, true, nil
	}
	in.unknownUnless(knownKind(kind.s))
	h.Status = effective(optStatus(status, &in), h.Stale)
	h.Run = optRun(run, &in)
	h.Form = optForm(form, hostFormList, &in)
	return h, in, "", true, nil
}

// optForm reads an optional placement form (provisional): absent or null is
// none; a wrong-typed one is dropped alone, uncounted; a string outside the
// list reads `other`, counted unknown.
func optForm(v value, list []string, st *Stats) string {
	if !v.present() {
		return ""
	}
	if v.k != vString {
		st.quiet++
		return ""
	}
	if !slices.Contains(list, v.s) {
		st.Unknown++
		return "other"
	}
	return v.s
}

// readPlacementStorage reads one storage entry. Checks in member-table
// order: entity, seen, stale.
func readPlacementStorage(p *parser) (PlacementStorage, Stats, Drop, error) {
	var s PlacementStorage
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return s, in, d, err
	}
	var entity, status, seen, fill, stale, form value
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "entity":
			entity, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "fill_pct":
			fill, err = p.scalar()
		case "stale":
			stale, err = p.scalar()
		case "form":
			form, err = p.scalar()
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return s, in, "", err
	}
	var dEnt, dSeen, dStale Drop
	s.Entity, dEnt = reqID(entity, PrefixEntity)
	s.Seen, dSeen = reqTime(seen)
	s.Stale, dStale = reqBool(stale)
	if d := first(dEnt, dSeen, dStale); d != "" {
		return PlacementStorage{}, Stats{}, d, nil
	}
	s.Status = effective(optStatus(status, &in), s.Stale)
	// An invalid optional fill is dropped alone, uncounted.
	if fill.k == vNumber && fill.n <= 100 {
		s.FillPct, s.HasFill = fill.n, true
	} else if fill.present() {
		in.quiet++
	}
	s.Form = optForm(form, storageFormList, &in)
	return s, in, "", nil
}

// readPlacementItem reads one placement item. Checks in member-table order:
// subject, entity, kind (a denied kind, with entity), stale, storage cap. A malformed host or storage entry is
// dropped alone and counted; the item is kept.
func readPlacementItem(p *parser) (PlacementItem, Stats, Drop, error) {
	var it PlacementItem
	var in Stats
	if d, err := objectElement(p); err != nil || d != "" {
		return it, dropReport(nil), d, err
	}
	var subject, entity, kind, status, run, seen, stale, storTrunc value
	nStorage := 0
	err := p.members(func(name string) error {
		var err error
		switch name {
		case "subject":
			subject, err = p.scalar()
		case "entity":
			entity, err = p.scalar()
		case "kind":
			kind, err = p.scalar()
		case "status":
			status, err = p.scalar()
		case "run":
			run, err = p.scalar()
		case "seen":
			seen, err = p.scalar()
		case "stale":
			stale, err = p.scalar()
		case "storage_truncated":
			storTrunc, err = p.scalar()
		case "host":
			h, hin, d, present, err := readPlacementHost(p)
			if err != nil || !present {
				return err
			}
			if d != "" {
				in.drop(d)
				return nil
			}
			in.merge(hin)
			it.Host, it.HasHost = h, true
			return nil
		case "storage":
			var v value
			if v, err = p.open(); err != nil {
				return err
			}
			switch v.k {
			case vArray:
			case vNull:
				return p.skipRest(v)
			default:
				// A storage that is neither an array nor null is bad-type,
				// counted; its item is kept (a silent drop would delete
				// every storage entry on a complete fetch).
				in.drop(DropBadType)
				return p.skipRest(v)
			}
			return p.elements(func() error {
				nStorage++
				if nStorage > MaxStorage {
					return p.skipValue()
				}
				s, sin, d, err := readPlacementStorage(p)
				if err != nil {
					return err
				}
				if d != "" {
					in.drop(d)
					return nil
				}
				in.merge(sin)
				it.Storage = append(it.Storage, s)
				return nil
			})
		default:
			var n int
			n, err = p.skipUnknown()
			in.Unknown += n
		}
		return err
	})
	if err != nil {
		return it, in, "", err
	}
	var dSub, dEnt, dKind, dStale, dCap Drop
	it.Subject, dSub = reqID(subject, PrefixEntity)
	it.Entity, dEnt = optID(entity, PrefixEntity)
	if entity.present() && kind.k == vString && DeniedKind(kind.s) {
		// The kind of entity, read as every kind member: a denied kind
		// drops its object, here the item (contract.md "Object checks").
		dKind = DropDeniedKind
	}
	it.Stale, dStale = reqBool(stale)
	if nStorage > MaxStorage {
		dCap = DropOverCap
	}
	if d := first(dSub, dEnt, dKind, dStale, dCap); d != "" {
		return PlacementItem{}, dropReport(identOf(subject, PrefixEntity)), d, nil
	}
	it.Status = effective(optStatus(status, &in), it.Stale)
	it.Run = optRun(run, &in)
	it.Seen = optTime(seen, &in)
	switch {
	case !entity.present():
		// A kind is written only with its entity: one without it is
		// dropped alone, uncounted, whatever its value.
		if kind.present() {
			in.quiet++
		}
	case kind.k == vString:
		// Any other value outside the rev-1 list reads unknown, counted.
		in.unknownUnless(knownKind(kind.s))
		it.Kind = ParseKind(kind.s)
	case kind.present():
		in.quiet++
	}
	switch {
	case storTrunc.k == vBool:
		it.StorageTruncated = storTrunc.b
		if !storTrunc.b {
			in.quiet++
		}
	case storTrunc.present():
		in.quiet++
	}
	it.Storage = dropDuplicates(it.Storage, func(s PlacementStorage) string { return string(s.Entity) }, &in, false)
	slices.SortFunc(it.Storage, func(a, b PlacementStorage) int { return cmp.Compare(a.Entity, b.Entity) })
	return it, in, "", nil
}

// DecodePlacement decodes a `placement` view (provisional). Optional
// top-level members: current, items. Items sharing a subject are all
// dropped (duplicate-id), as are storage entries sharing an entity within
// one item.
func DecodePlacement(b []byte, o Options) (*PlacementView, Stats, error) {
	v, st, err := decodePlacementPage(b, o)
	if err != nil {
		return nil, Stats{}, err
	}
	v.resolve(&st)
	return v, st, nil
}

// resolve runs the checks across the items of the delivered pages: items
// sharing a subject are all dropped (duplicate-id); the rest are sorted.
// Storage entries are checked within their item, on the item's own page.
func (v *PlacementView) resolve(st *Stats) {
	v.Items = dropDuplicates(v.Items, func(it PlacementItem) string { return string(it.Subject) }, st, true)
	slices.SortFunc(v.Items, func(a, b PlacementItem) int { return cmp.Compare(a.Subject, b.Subject) })
}

// decodePlacementPage decodes one page of a `placement` walk: every check
// that stays inside one item. ResolvePages runs the checks across them.
func decodePlacementPage(b []byte, o Options) (*PlacementView, Stats, error) {
	lim := o.Limits.withDefaults(ViewPlacement)
	v := &PlacementView{}
	var st Stats
	var current value
	n := 0
	bad := false
	body := func(p *parser, name string) (bool, error) {
		switch name {
		case "current":
			var err error
			current, err = p.scalar()
			return true, err
		case "items":
			return true, arrayMember(p, &bad, &n, lim.MaxItems, func() error {
				it, in, d, err := readPlacementItem(p)
				if err != nil {
					return err
				}
				if d != "" {
					st.drop(d)
					st.merge(in)
					return nil
				}
				st.merge(in)
				v.Items = append(v.Items, it)
				return nil
			})
		}
		return false, nil
	}
	h, top, err := readDoc(b, ViewPlacement, o, lim, body)
	if err != nil {
		return nil, Stats{}, err
	}
	var curOK bool
	v.Current, curOK = topOptID(current)
	if bad || !curOK {
		return nil, Stats{}, refuse(RefuseBadHeader)
	}
	if n > lim.MaxItems {
		return nil, Stats{}, refuse(RefuseTooMany)
	}
	st.merge(top)
	st.Elements = Elements{Items: n}
	v.Header = h
	return v, st, nil
}

// ---- gone ----

// GoneMaxBytes caps the body of a `gone` answer. The frame of pairing spec
// 6.3 adds 42 bytes to a `gone` body (the 26-byte label, the 4-byte reason
// code and three 4-byte lengths), so a body of at most 982 bytes fits the
// smallest padding bucket (1 KiB), and one of 983 to 1,024 bytes pads to the
// 4 KiB bucket. EncodeGone's body is 32 bytes (A1K-CON-7).
const GoneMaxBytes = 1 << 10

// DecodeGone reads the body of a handler answer with the reason code
// HandlerGone: `{"since": <time>}`, when the entity was tombstoned. It is
// the one reason-coded body that is not empty, and it is not a view
// document: it has no header. The encoding rules of every document apply,
// the one-top-level-object rule included (any first byte after white space
// but '{' is not-json before any per-token rule runs, A1K-CON-1); unknown
// members are ignored and counted. A missing, wrong-typed or invalid `since`
// refuses the body (bad-header), as a header fault would.
func DecodeGone(b []byte) (Time, Stats, error) {
	var st Stats
	if len(b) > GoneMaxBytes {
		return Time{}, st, refuse(RefuseTooLarge)
	}
	if !utf8.Valid(b) {
		return Time{}, st, refuse(RefuseNotUTF8)
	}
	if i := skipJSONSpace(b); i == len(b) || b[i] != '{' {
		return Time{}, st, refuse(RefuseNotJSON)
	}
	p := newParser(b, MaxDepth)
	top, err := p.open()
	if err != nil {
		return Time{}, st, err
	}
	if top.k != vObject {
		return Time{}, st, refuse(RefuseNotJSON)
	}
	var since value
	err = p.members(func(name string) error {
		if name == "since" {
			var err error
			since, err = p.scalar()
			return err
		}
		n, err := p.skipUnknown()
		st.Unknown += n
		return err
	})
	if err != nil {
		return Time{}, Stats{}, err
	}
	if err := p.end(); err != nil {
		return Time{}, Stats{}, err
	}
	t, d := reqTime(since)
	if d != "" {
		return Time{}, Stats{}, refuse(RefuseBadHeader)
	}
	return t, st, nil
}
