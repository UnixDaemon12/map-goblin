package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// The canonical bytes of the pure core's inputs and of the graph (design
// 5.2 to 5.4): a source section, the decisions and the assignment, each a
// header document of its own type (1.11), and the graph's hash input. The
// store seals these bytes; the graph package reads and writes no file.
// Every encoding goes through contract.Canonical (sorted members, null and
// absent members omitted, minimal escapes, integers only), so equal values
// give equal bytes.

// Read caps of the store's files (design 5.2).
const (
	MaxSectionBytes    = 16 << 20
	MaxDecisionsBytes  = 4 << 20
	MaxAssignmentBytes = 64 << 20
	fileDepth          = 8
)

// ErrDamaged is a file whose plaintext is not a well-formed document of its
// type. It carries no input.
var ErrDamaged = errors.New("graph: damaged")

// jv is a JSON value of the canonical writer: string, int64, bool, jobj or
// []jv. Absent members are simply not set.
type jv any

type jobj map[string]jv

// jord is an object whose members the caller lists already sorted by name
// (hot paths: no map, no sort). A test checks the order through
// contract.Canonical.
type jord []kv

type kv struct {
	k string
	v jv
}

// add appends a member unless its value is empty ("", false, 0 time).
func (o jord) add(k string, v jv) jord {
	switch x := v.(type) {
	case string:
		if x == "" {
			return o
		}
	case bool:
		if !x {
			return o
		}
	case contract.Time:
		if x.IsZero() {
			return o
		}
		v = x.String()
	}
	return append(o, kv{k, v})
}

func appendJSON(out []byte, v jv) []byte {
	switch x := v.(type) {
	case string:
		return appendString(out, x)
	case int64:
		return strconv.AppendInt(out, x, 10)
	case bool:
		return strconv.AppendBool(out, x)
	case jobj:
		out = append(out, '{')
		for i, k := range slices.Sorted(maps.Keys(x)) {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendJSON(out, k)
			out = append(out, ':')
			out = appendJSON(out, x[k])
		}
		return append(out, '}')
	case jord:
		out = append(out, '{')
		for i, m := range x {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendJSON(out, m.k)
			out = append(out, ':')
			out = appendJSON(out, m.v)
		}
		return append(out, '}')
	case []jv:
		out = append(out, '[')
		for i, e := range x {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendJSON(out, e)
		}
		return append(out, ']')
	}
	return append(out, `""`...)
}

// appendString writes a JSON string: '"' and '\\' escaped, control bytes
// as \u00XX, every other byte as is (the canonical form for valid UTF-8).
func appendString(out []byte, s string) []byte {
	out = append(out, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		out = append(out, s[start:i]...)
		start = i + 1
		if c < 0x20 {
			out = append(out, `\u00`...)
			out = append(out, "0123456789abcdef"[c>>4], "0123456789abcdef"[c&0xf])
		} else {
			out = append(out, '\\', c)
		}
	}
	out = append(out, s[start:]...)
	return append(out, '"')
}

// canonical writes v and returns contract.Canonical of it.
func canonical(v jv) ([]byte, error) { return contract.Canonical(appendJSON(nil, v)) }

func setStr(o jobj, k, v string) {
	if v != "" {
		o[k] = v
	}
}

func setTime(o jobj, k string, t contract.Time) {
	if !t.IsZero() {
		o[k] = t.String()
	}
}

func setBool(o jobj, k string, v bool) {
	if v {
		o[k] = true
	}
}

func setInt(o jobj, k string, v int64) {
	if v != 0 {
		o[k] = v
	}
}

func header(typ string, commit uint64, t contract.Time) jobj {
	o := jobj{"contract": contract.Name, "rev": int64(contract.Rev), "type": typ, "tool": "atlas", "commit": int64(commit)}
	setTime(o, "generated", t)
	return o
}

func facetKeyJSON(k FacetKey) jobj { return jobj{"scope": k.Scope, "native": k.Native} }

func facetKeysJSON(ks []FacetKey) []jv {
	out := make([]jv, len(ks))
	for i, k := range ks {
		out[i] = facetKeyJSON(k)
	}
	return out
}

func strMap(m map[string]string) jobj {
	o := jobj{}
	for k, v := range m {
		o[k] = v
	}
	return o
}

// ClaimFingerprint is the claim a confirm binds (design 3.4): the SHA-256
// of the canonical encoding of the peer facet's kind and sorted claims.
// The join applies only while the peer's current fingerprint equals the
// stored one.
func ClaimFingerprint(kind contract.Kind, claims []Claim) [32]byte {
	cs := slices.Clone(claims)
	slices.SortFunc(cs, compareClaim)
	list := make([]jv, len(cs))
	for i, c := range cs {
		list[i] = jobj{"t": c.Class.String(), "v": c.Value}
	}
	b, err := canonical(jobj{"kind": string(kind), "claims": list})
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

// MarshalSection returns the canonical bytes of a source file's plaintext:
// the header (type source), the commit number and T, the scope (with its
// view and version for a peer), the scope state, the items and the stubs
// (R1112-N-2; the member is absent when there are none).
//
// The document is written straight into one buffer, members in sorted
// order (no value tree, no member maps), then read once by
// contract.Canonical, which checks it and gives the bytes: the same value
// gives the same canonical bytes and the same refusals as the former tree
// writer (P-2 of the 968d738 performance check; TestMarshalSectionOracle).
func MarshalSection(s *Section, commit uint64, t contract.Time) ([]byte, error) {
	w := graphWriter{b: make([]byte, 0, 4096)}
	w.section(s, commit, t)
	return contract.Canonical(w.b)
}

func (w *graphWriter) section(s *Section, commit uint64, t contract.Time) {
	o := w.open()
	o.int("commit", int64(commit))
	o.strAll("contract", contract.Name)
	o.time("generated", t)
	o.key("items")
	w.list(len(s.Items), func(i int) { w.item(&s.Items[i]) })
	o.int("rev", int64(contract.Rev))
	o.strAll("scope", s.Scope.String())
	o.key("state")
	w.scopeState(&s.State)
	if len(s.Stubs) > 0 {
		o.key("stubs")
		w.list(len(s.Stubs), func(i int) { w.stub(&s.Stubs[i]) })
	}
	o.strAll("tool", "atlas")
	o.strAll("type", "source")
	if s.Scope.class == ClassPeer {
		o.strAll("view", s.Scope.view)
		o.int("view_v", s.Scope.viewV)
	}
	o.close()
}

func (w *graphWriter) scopeState(st *ScopeState) {
	o := w.open()
	o.flag("clock_back", st.ClockBack)
	o.time("complete_at", st.CompleteAt)
	o.time("failing_since", st.FailingSince)
	if st.Failures != 0 {
		o.int("failures", int64(st.Failures))
	}
	o.time("floor", st.Floor)
	o.time("last_ok", st.LastOK)
	o.time("last_try", st.LastTry)
	o.flag("removed", st.Removed)
	o.time("stale_since", st.StaleSince)
	o.flag("suspect", st.Suspect)
	if len(st.SuspectSet) > 0 {
		o.key("suspect_set")
		w.list(len(st.SuspectSet), func(i int) { w.b = appendString(w.b, st.SuspectSet[i]) })
	}
	o.close()
}

// stub writes a stub's member set: those of the trimmed tombstone it was,
// without kind, status, seen, stale_since and missed_at.
func (w *graphWriter) stub(st *Stub) {
	o := w.open()
	o.strAll("base", st.Base)
	if len(st.UIDs) > 0 {
		o.key("claims")
		w.claims(st.UIDs)
	}
	o.time("gone", st.Gone)
	o.strAll("native", st.Native)
	o.close()
}

func (w *graphWriter) item(it *Item) {
	o := w.open()
	if len(it.Attrs) > 0 {
		o.key("attrs")
		w.strMap(it.Attrs)
	}
	o.strAll("base", it.Base)
	if len(it.Claims) > 0 {
		o.key("claims")
		w.claims(it.Claims)
	}
	if len(it.Edges) > 0 {
		o.key("edges")
		w.list(len(it.Edges), func(i int) {
			e := &it.Edges[i]
			eo := w.open()
			if e.HasClaimed {
				eo.strAll("claimed", e.Claimed.String())
			}
			eo.str("need", string(e.Need))
			eo.strAll("reason", e.Reason)
			eo.strAll("rel", string(e.Rel))
			eo.time("seen", e.Seen)
			eo.time("stale_since", e.StaleSince)
			eo.strAll("to", e.To)
			eo.close()
		})
	}
	o.str("form", it.Form)
	o.time("gone", it.Gone)
	o.flag("key_flood", it.KeyFlood)
	o.strAll("kind", string(it.Kind))
	o.str("label", it.Label)
	if it.LabelFlags != 0 {
		o.int("label_flags", int64(it.LabelFlags))
	}
	o.time("missed_at", it.MissedAt)
	o.strAll("native", it.Native)
	o.flag("ref", it.Ref)
	o.time("seen", it.Seen)
	o.time("stale_since", it.StaleSince)
	if it.HasStatus {
		o.strAll("status", it.Status.String())
	}
	if len(it.Unread) > 0 {
		o.key("unread")
		w.list(len(it.Unread), func(i int) { w.b = appendString(w.b, string(it.Unread[i])) })
	}
	o.close()
}

// docReader reads one of Atlas's own documents: the header members first
// checked for type, then the body members by fn. Unknown members are
// damage (a file of a newer format is held, never half read).
func readDoc(b []byte, maxBytes int, typ string, fn func(r *contract.Reader, name string) error) (commit uint64, t contract.Time, err error) {
	r, err := contract.NewReader(b, maxBytes, fileDepth)
	if err != nil {
		return 0, contract.Time{}, ErrDamaged
	}
	seenType := false
	err = r.Object(func(name string) error {
		switch name {
		case "contract":
			s, err := r.Str()
			if err != nil || s != contract.Name {
				return ErrDamaged
			}
		case "rev":
			if _, err := r.Int(); err != nil {
				return ErrDamaged
			}
		case "type":
			s, err := r.Str()
			if err != nil || s != typ {
				return ErrDamaged
			}
			seenType = true
		case "tool":
			if s, err := r.Str(); err != nil || s != "atlas" {
				return ErrDamaged
			}
		case "generated":
			v, err := r.Time()
			if err != nil {
				return ErrDamaged
			}
			t = v
		case "commit":
			v, err := r.Int()
			if err != nil {
				return ErrDamaged
			}
			commit = uint64(v)
		default:
			return fn(r, name)
		}
		return nil
	})
	if err != nil || !seenType {
		return 0, contract.Time{}, ErrDamaged
	}
	if err := r.End(); err != nil {
		return 0, contract.Time{}, ErrDamaged
	}
	return commit, t, nil
}

// fieldReader decodes one object's members with typed setters.
type fieldReader struct {
	r *contract.Reader
}

func (f *fieldReader) str(p *string) error {
	s, err := f.r.Str()
	if err != nil {
		return ErrDamaged
	}
	*p = s
	return nil
}

func (f *fieldReader) time(p *contract.Time) error {
	v, err := f.r.Time()
	if err != nil {
		return ErrDamaged
	}
	*p = v
	return nil
}

func (f *fieldReader) boolean(p *bool) error {
	v, err := f.r.Bool()
	if err != nil {
		return ErrDamaged
	}
	*p = v
	return nil
}

func (f *fieldReader) integer(p *int, maxV int64) error {
	v, err := f.r.Int()
	if err != nil || v > maxV {
		return ErrDamaged
	}
	*p = int(v)
	return nil
}

func (f *fieldReader) strMap(p *map[string]string) error {
	m := map[string]string{}
	err := f.r.Object(func(name string) error {
		var v string
		if err := f.str(&v); err != nil {
			return err
		}
		m[name] = v
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = m
	return nil
}

func (f *fieldReader) facetKey(p *FacetKey) error {
	var k FacetKey
	err := f.r.Object(func(name string) error {
		switch name {
		case "scope":
			return f.str(&k.Scope)
		case "native":
			return f.str(&k.Native)
		}
		return ErrDamaged
	})
	if err != nil || !k.valid() {
		return ErrDamaged
	}
	*p = k
	return nil
}

func (f *fieldReader) facetKeys(p *[]FacetKey) error {
	var out []FacetKey
	err := f.r.Array(func() error {
		var k FacetKey
		if err := f.facetKey(&k); err != nil {
			return err
		}
		out = append(out, k)
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = out
	return nil
}

func (f *fieldReader) id(p *contract.ID, pre contract.Prefix) error {
	var s string
	if err := f.str(&s); err != nil {
		return err
	}
	id, err := contract.ParseID(s, pre)
	if err != nil {
		return ErrDamaged
	}
	*p = id
	return nil
}

func (f *fieldReader) claims(p *[]Claim) error {
	var out []Claim
	err := f.r.Array(func() error {
		var c Claim
		var cls, str string
		err := f.r.Object(func(name string) error {
			switch name {
			case "c":
				return f.str(&cls)
			case "v":
				return f.str(&c.Value)
			case "s":
				return f.str(&str)
			case "net":
				return f.str(&c.Net)
			}
			return ErrDamaged
		})
		if err != nil {
			return ErrDamaged
		}
		var ok bool
		if c.Class, ok = ParseClaimClass(cls); !ok {
			return ErrDamaged
		}
		switch str {
		case "strong":
			c.Strength = Strong
		case "medium":
			c.Strength = Medium
		case "weak":
			c.Strength = Weak
		default:
			return ErrDamaged
		}
		if v, err := normClaim(c.Class, c.Value); err != nil || v != c.Value {
			return ErrDamaged
		}
		out = append(out, c)
		return nil
	})
	if err != nil {
		return ErrDamaged
	}
	*p = out
	return nil
}

// UnmarshalSection reads a source file's plaintext back. The scope must
// parse against the registered tables (an unknown source type is damage
// until its connector is registered). A file without stubs (one written
// before R1112-N-2) reads as holding none; a stub must be well formed
// (its native key an instance of its base, strong uid claims only, a
// tombstone time), sorted by native key, and share no native key with an
// item.
func UnmarshalSection(b []byte) (*Section, uint64, contract.Time, error) {
	s := &Section{}
	var scope, view string
	var viewV int
	f := &fieldReader{}
	commit, t, err := readDoc(b, MaxSectionBytes, "source", func(r *contract.Reader, name string) error {
		f.r = r
		switch name {
		case "scope":
			return f.str(&scope)
		case "view":
			return f.str(&view)
		case "view_v":
			return f.integer(&viewV, contract.MaxInt)
		case "state":
			return f.scopeState(&s.State)
		case "items":
			return r.Array(func() error {
				it, err := f.item()
				if err != nil {
					return err
				}
				s.Items = append(s.Items, it)
				return nil
			})
		case "stubs":
			return r.Array(func() error {
				st, err := f.stub()
				if err != nil {
					return err
				}
				s.Stubs = append(s.Stubs, st)
				return nil
			})
		}
		return ErrDamaged
	})
	if err != nil {
		return nil, 0, contract.Time{}, ErrDamaged
	}
	sc, err := ParseScope(scope, view, int64(viewV))
	if err != nil || sc.class == ClassDeclared {
		return nil, 0, contract.Time{}, ErrDamaged
	}
	s.Scope = sc
	for i := range s.Items {
		if i > 0 && s.Items[i-1].Native >= s.Items[i].Native {
			return nil, 0, contract.Time{}, ErrDamaged
		}
	}
	for i := range s.Stubs {
		if i > 0 && s.Stubs[i-1].Native >= s.Stubs[i].Native || s.find(s.Stubs[i].Native) >= 0 {
			return nil, 0, contract.Time{}, ErrDamaged
		}
	}
	set := s.State.SuspectSet
	if len(set) > 0 && !s.State.Suspect {
		return nil, 0, contract.Time{}, ErrDamaged
	}
	for i := 1; i < len(set); i++ {
		if set[i-1] >= set[i] {
			return nil, 0, contract.Time{}, ErrDamaged
		}
	}
	return s, commit, t, nil
}

func (f *fieldReader) scopeState(st *ScopeState) error {
	err := f.r.Object(func(name string) error {
		switch name {
		case "last_try":
			return f.time(&st.LastTry)
		case "last_ok":
			return f.time(&st.LastOK)
		case "complete_at":
			return f.time(&st.CompleteAt)
		case "stale_since":
			return f.time(&st.StaleSince)
		case "floor":
			return f.time(&st.Floor)
		case "suspect":
			return f.boolean(&st.Suspect)
		case "suspect_set":
			return f.r.Array(func() error {
				if len(st.SuspectSet) >= 2*MaxFacets {
					return ErrDamaged // the file's byte cap bounds it first
				}
				var n string
				if err := f.str(&n); err != nil {
					return err
				}
				st.SuspectSet = append(st.SuspectSet, n)
				return nil
			})
		case "failures":
			return f.integer(&st.Failures, contract.MaxInt)
		case "failing_since":
			return f.time(&st.FailingSince)
		case "clock_back":
			return f.boolean(&st.ClockBack)
		case "removed":
			return f.boolean(&st.Removed)
		}
		return ErrDamaged
	})
	if err != nil {
		return ErrDamaged
	}
	return nil
}

func (f *fieldReader) item() (Item, error) {
	var it Item
	var kind, status string
	var flags int
	err := f.r.Object(func(name string) error {
		switch name {
		case "native":
			return f.str(&it.Native)
		case "base":
			return f.str(&it.Base)
		case "kind":
			return f.str(&kind)
		case "form":
			return f.str(&it.Form)
		case "ref":
			return f.boolean(&it.Ref)
		case "label":
			return f.str(&it.Label)
		case "label_flags":
			return f.integer(&flags, 255)
		case "attrs":
			return f.strMap(&it.Attrs)
		case "status":
			return f.str(&status)
		case "claims":
			return f.claims(&it.Claims)
		case "key_flood":
			return f.boolean(&it.KeyFlood)
		case "edges":
			return f.r.Array(func() error {
				e, err := f.itemEdge()
				if err != nil {
					return err
				}
				it.Edges = append(it.Edges, e)
				return nil
			})
		case "unread":
			return f.r.Array(func() error {
				var s string
				if err := f.str(&s); err != nil {
					return err
				}
				r := contract.ParseRel(s)
				if r == contract.RelUnknown {
					return ErrDamaged
				}
				it.Unread = append(it.Unread, r)
				return nil
			})
		case "seen":
			return f.time(&it.Seen)
		case "stale_since":
			return f.time(&it.StaleSince)
		case "missed_at":
			return f.time(&it.MissedAt)
		case "gone":
			return f.time(&it.Gone)
		}
		return ErrDamaged
	})
	if err != nil || it.Native == "" || it.Base == "" || !slices.Contains(contract.Kinds(), contract.Kind(kind)) {
		return Item{}, ErrDamaged
	}
	it.Kind, it.LabelFlags = contract.Kind(kind), contract.CleanFlags(flags)
	if c, _ := contract.Clean(it.Label); c != it.Label {
		return Item{}, ErrDamaged
	}
	it.Status = contract.StatusUnknown
	if status != "" {
		it.Status, it.HasStatus = contract.ParseStatus(status), true
		if it.Status.String() != status {
			return Item{}, ErrDamaged
		}
	}
	return it, nil
}

func (f *fieldReader) stub() (Stub, error) {
	var st Stub
	err := f.r.Object(func(name string) error {
		switch name {
		case "native":
			return f.str(&st.Native)
		case "base":
			return f.str(&st.Base)
		case "claims":
			return f.claims(&st.UIDs)
		case "gone":
			return f.time(&st.Gone)
		}
		return ErrDamaged
	})
	if err != nil || st.Base == "" || st.Gone.IsZero() || instanceNative(st.Base, instanceOf(st.Native)) != st.Native {
		return Stub{}, ErrDamaged
	}
	for _, c := range st.UIDs {
		if c.Class != ClassUID || c.Strength != Strong || c.Net != "" {
			return Stub{}, ErrDamaged
		}
	}
	return st, nil
}

func (f *fieldReader) itemEdge() (ItemEdge, error) {
	var e ItemEdge
	var rel, need, claimed string
	err := f.r.Object(func(name string) error {
		switch name {
		case "rel":
			return f.str(&rel)
		case "to":
			return f.str(&e.To)
		case "need":
			return f.str(&need)
		case "reason":
			return f.str(&e.Reason)
		case "claimed":
			return f.str(&claimed)
		case "seen":
			return f.time(&e.Seen)
		case "stale_since":
			return f.time(&e.StaleSince)
		}
		return ErrDamaged
	})
	if err != nil || e.To == "" || !contract.ValidCode(e.Reason) {
		return ItemEdge{}, ErrDamaged
	}
	if e.Rel = contract.ParseRel(rel); e.Rel == contract.RelUnknown {
		return ItemEdge{}, ErrDamaged
	}
	switch need {
	case "":
	case "hard", "soft":
		e.Need = contract.Need(need)
	default:
		return ItemEdge{}, ErrDamaged
	}
	if claimed != "" {
		e.Claimed, e.HasClaimed = contract.ParseConfidence(claimed), true
		if e.Claimed.String() != claimed {
			return ItemEdge{}, ErrDamaged
		}
	}
	return e, nil
}

// MarshalDecisions returns the canonical bytes of decisions.json's
// plaintext: the header (type decisions), the commit number and T, and
// every decision sorted by ID.
func MarshalDecisions(d *Decisions, commit uint64, t contract.Time) ([]byte, error) {
	o := header("decisions", commit, t)
	list := d.List()
	out := make([]jv, len(list))
	for i, x := range list {
		out[i] = decisionJSON(x)
	}
	o["decisions"] = out
	return canonical(o)
}

func decisionJSON(x Decision) jobj {
	o := jobj{"id": string(x.ID), "kind": string(x.Kind)}
	setTime(o, "created", x.Created)
	switch x.Kind {
	case DecideSplit:
		o["left"], o["right"] = facetKeysJSON(x.Left), facetKeysJSON(x.Right)
	case DecideMerge:
		o["facets"] = facetKeysJSON(x.Facets)
	case DecideReject, DecideConfirm:
		o["peer"], o["target"] = facetKeyJSON(x.Peer), facetKeyJSON(x.Target)
		if x.Kind == DecideConfirm {
			o["claim"] = hex.EncodeToString(x.Claim[:])
		}
	case DecideIgnoreKey:
		o["class"], o["value"] = x.Class.String(), x.Value
		setStr(o, "key_scope", x.KeyScope)
	case DecideAcceptConflict:
		o["conflict"] = string(x.Conflict)
	case DecideAcceptDrop:
		o["scope"] = x.Scope
	case DecideDeclareEntity:
		e := jobj{"kind": string(x.Entity.Kind)}
		setStr(e, "form", x.Entity.Form)
		setStr(e, "label", x.Entity.Label)
		if len(x.Entity.Attrs) > 0 {
			e["attrs"] = strMap(x.Entity.Attrs)
		}
		o["entity"] = e
	case DecideDeclareEdge:
		e := jobj{"from": facetKeyJSON(x.Edge.From), "rel": string(x.Edge.Rel), "to": facetKeyJSON(x.Edge.To)}
		setStr(e, "need", string(x.Edge.Need))
		o["edge"] = e
	}
	return o
}

// UnmarshalDecisions reads decisions.json's plaintext back (at most
// MaxDecisions, each valid, IDs unique).
func UnmarshalDecisions(b []byte) (*Decisions, uint64, contract.Time, error) {
	var list []Decision
	f := &fieldReader{}
	commit, t, err := readDoc(b, MaxDecisionsBytes, "decisions", func(r *contract.Reader, name string) error {
		f.r = r
		if name != "decisions" {
			return ErrDamaged
		}
		return r.Array(func() error {
			if len(list) >= MaxDecisions {
				return ErrDamaged
			}
			d, err := f.decision()
			if err != nil {
				return err
			}
			list = append(list, d)
			return nil
		})
	})
	if err != nil {
		return nil, 0, contract.Time{}, ErrDamaged
	}
	ds, err := NewDecisions(list)
	if err != nil {
		return nil, 0, contract.Time{}, ErrDamaged
	}
	return ds, commit, t, nil
}

func (f *fieldReader) decision() (Decision, error) {
	var d Decision
	var kind, claim, class string
	err := f.r.Object(func(name string) error {
		switch name {
		case "id":
			return f.id(&d.ID, contract.PrefixDecision)
		case "kind":
			return f.str(&kind)
		case "created":
			return f.time(&d.Created)
		case "left":
			return f.facetKeys(&d.Left)
		case "right":
			return f.facetKeys(&d.Right)
		case "facets":
			return f.facetKeys(&d.Facets)
		case "peer":
			return f.facetKey(&d.Peer)
		case "target":
			return f.facetKey(&d.Target)
		case "claim":
			return f.str(&claim)
		case "class":
			return f.str(&class)
		case "value":
			return f.str(&d.Value)
		case "key_scope":
			return f.str(&d.KeyScope)
		case "conflict":
			return f.id(&d.Conflict, contract.PrefixConflict)
		case "scope":
			return f.str(&d.Scope)
		case "entity":
			var k string
			err := f.r.Object(func(n string) error {
				switch n {
				case "kind":
					return f.str(&k)
				case "form":
					return f.str(&d.Entity.Form)
				case "label":
					return f.str(&d.Entity.Label)
				case "attrs":
					return f.strMap(&d.Entity.Attrs)
				}
				return ErrDamaged
			})
			d.Entity.Kind = contract.Kind(k)
			return err
		case "edge":
			var rel, need string
			err := f.r.Object(func(n string) error {
				switch n {
				case "from":
					return f.facetKey(&d.Edge.From)
				case "to":
					return f.facetKey(&d.Edge.To)
				case "rel":
					return f.str(&rel)
				case "need":
					return f.str(&need)
				}
				return ErrDamaged
			})
			d.Edge.Rel, d.Edge.Need = contract.Rel(rel), contract.Need(need)
			return err
		}
		return ErrDamaged
	})
	if err != nil {
		return Decision{}, ErrDamaged
	}
	d.Kind = DecisionKind(kind)
	if !slices.Contains(decisionKinds, d.Kind) {
		return Decision{}, ErrDamaged
	}
	if claim != "" {
		h, err := hex.DecodeString(claim)
		if err != nil || len(h) != 32 || hex.EncodeToString(h) != claim {
			return Decision{}, ErrDamaged
		}
		d.Claim = [32]byte(h)
	}
	if class != "" {
		var ok bool
		if d.Class, ok = ParseClaimClass(class); !ok {
			return Decision{}, ErrDamaged
		}
	}
	if validDecision(d) != nil {
		return Decision{}, ErrDamaged
	}
	return d, nil
}

// Checkpoint is what state.json records beside the assignment, for the
// store's recovery: the commit of each kept scope's source file and of
// decisions.json, so a file older than the checkpoint names is refused
// even with the whole journal gone (V-STORE-7), and the scopes then removed
// or revoked, so a fallback of such a scope applies the removal again
// (A1S-2). The graph package only encodes it.
type Checkpoint struct {
	// Sources maps a scope to its source file's commit (at least 1).
	Sources map[string]uint64
	// Decisions is decisions.json's commit (0: the empty decisions of a
	// fresh store).
	Decisions uint64
	// Removed lists the removed or revoked scopes, sorted.
	Removed []string
	// IDsV1 says the file was written before set 2's ID v2: it has no `ids`
	// member, so its assignment holds `atlas entity-id v1` IDs, which the
	// store never keeps (contract.md "Atlas's own derivation, in outline":
	// v2 replaced v1 whole). MarshalAssignment always writes `ids`: 2.
	IDsV1 bool
}

// AssignmentIDs is the entity-ID derivation an assignment's IDs come from,
// written as state.json's and each journal assign record's `ids` member
// (set 2: `atlas entity-id v2`). A file or record without it was written
// under v1.
const AssignmentIDs = 2

// MaxCheckpointScopes caps the scopes one checkpoint names (the store keeps
// at most 64).
const MaxCheckpointScopes = 64

// MarshalAssignment returns the canonical bytes of state.json's plaintext:
// the header (type state), the commit number and T, the key check, the
// checkpoint's file commits and removed scopes, and the assignment.
func MarshalAssignment(a *Assignment, keyCheck string, commit uint64, t contract.Time, cp Checkpoint) ([]byte, error) {
	if len(cp.Sources) > MaxCheckpointScopes || len(cp.Removed) > MaxCheckpointScopes {
		return nil, ErrDamaged
	}
	o := header("state", commit, t)
	o["key_check"] = keyCheck
	o["ids"] = int64(AssignmentIDs)
	for k, v := range assignmentJSON(a) {
		o[k] = v
	}
	if len(cp.Sources) > 0 {
		src := jobj{}
		for sc, c := range cp.Sources {
			if sc == "" || c < 1 {
				return nil, ErrDamaged
			}
			src[sc] = int64(c)
		}
		o["sources"] = src
	}
	setInt(o, "decisions", int64(cp.Decisions))
	if len(cp.Removed) > 0 {
		rm := slices.Clone(cp.Removed)
		slices.Sort(rm)
		out := make([]jv, len(rm))
		for i, sc := range rm {
			out[i] = sc
		}
		o["removed"] = out
	}
	return canonical(o)
}

func assignmentJSON(a *Assignment) jobj {
	if a == nil {
		a = &Assignment{}
	}
	live := make([]jv, len(a.Live))
	for i, r := range a.Live {
		o := jobj{"id": string(r.ID), "founder": facetKeyJSON(r.Founder), "n": int64(r.N), "members": facetKeysJSON(r.Members)}
		setInt(o, "class", int64(r.Class))
		setTime(o, "created", r.Created)
		live[i] = o
	}
	al := make([]jv, len(a.Aliases))
	for i, r := range a.Aliases {
		o := jobj{"id": string(r.ID), "target": string(r.Target), "founder": facetKeyJSON(r.Founder), "n": int64(r.N)}
		setTime(o, "until", r.Until)
		al[i] = o
	}
	tb := make([]jv, len(a.Tombs))
	for i, r := range a.Tombs {
		o := jobj{"id": string(r.ID), "founder": facetKeyJSON(r.Founder), "n": int64(r.N)}
		setTime(o, "gone", r.Gone)
		tb[i] = o
	}
	return jobj{"live": live, "aliases": al, "tombs": tb}
}

// UnmarshalAssignment reads state.json's plaintext back: the assignment,
// the key check and the checkpoint's file commits and removed scopes. It
// refuses duplicate IDs and an ID both live and an alias or tombstone.
func UnmarshalAssignment(b []byte) (*Assignment, string, uint64, contract.Time, Checkpoint, error) {
	a := &Assignment{}
	var check string
	var cp Checkpoint
	f := &fieldReader{}
	ids := 0
	commit, t, err := readDoc(b, MaxAssignmentBytes, "state", func(r *contract.Reader, name string) error {
		f.r = r
		switch name {
		case "key_check":
			return f.str(&check)
		case "ids":
			if err := f.integer(&ids, AssignmentIDs); err != nil || ids != AssignmentIDs {
				return ErrDamaged
			}
			return nil
		case "sources":
			cp.Sources = map[string]uint64{}
			return r.Object(func(sc string) error {
				var c int
				if len(cp.Sources) >= MaxCheckpointScopes || sc == "" {
					return ErrDamaged
				}
				if err := f.integer(&c, contract.MaxInt); err != nil || c < 1 {
					return ErrDamaged
				}
				cp.Sources[sc] = uint64(c)
				return nil
			})
		case "decisions":
			var c int
			if err := f.integer(&c, contract.MaxInt); err != nil {
				return err
			}
			cp.Decisions = uint64(c)
			return nil
		case "removed":
			return r.Array(func() error {
				var sc string
				if len(cp.Removed) >= MaxCheckpointScopes {
					return ErrDamaged
				}
				if err := f.str(&sc); err != nil {
					return err
				}
				if sc == "" || len(cp.Removed) > 0 && sc <= cp.Removed[len(cp.Removed)-1] {
					return ErrDamaged
				}
				cp.Removed = append(cp.Removed, sc)
				return nil
			})
		case "live":
			return r.Array(func() error {
				var x AssignRec
				err := r.Object(func(n string) error {
					switch n {
					case "id":
						return f.id(&x.ID, contract.PrefixEntity)
					case "founder":
						return f.facetKey(&x.Founder)
					case "n":
						return f.integer(&x.N, MaxIDSteps)
					case "members":
						return f.facetKeys(&x.Members)
					case "class":
						var c int
						if err := f.integer(&c, int64(numClasses)-1); err != nil {
							return err
						}
						x.Class = uint8(c)
						return nil
					case "created":
						return f.time(&x.Created)
					}
					return ErrDamaged
				})
				a.Live = append(a.Live, x)
				return err
			})
		case "aliases":
			return r.Array(func() error {
				var x AliasRec
				err := r.Object(func(n string) error {
					switch n {
					case "id":
						return f.id(&x.ID, contract.PrefixEntity)
					case "target":
						return f.id(&x.Target, contract.PrefixEntity)
					case "founder":
						return f.facetKey(&x.Founder)
					case "n":
						return f.integer(&x.N, MaxIDSteps)
					case "until":
						return f.time(&x.Until)
					}
					return ErrDamaged
				})
				a.Aliases = append(a.Aliases, x)
				return err
			})
		case "tombs":
			return r.Array(func() error {
				var x TombRec
				err := r.Object(func(n string) error {
					switch n {
					case "id":
						return f.id(&x.ID, contract.PrefixEntity)
					case "founder":
						return f.facetKey(&x.Founder)
					case "n":
						return f.integer(&x.N, MaxIDSteps)
					case "gone":
						return f.time(&x.Gone)
					}
					return ErrDamaged
				})
				a.Tombs = append(a.Tombs, x)
				return err
			})
		}
		return ErrDamaged
	})
	if err != nil {
		return nil, "", 0, contract.Time{}, Checkpoint{}, ErrDamaged
	}
	seen := map[contract.ID]bool{}
	for _, x := range a.Live {
		if seen[x.ID] {
			return nil, "", 0, contract.Time{}, Checkpoint{}, ErrDamaged
		}
		seen[x.ID] = true
	}
	for _, x := range a.Aliases {
		if seen[x.ID] {
			return nil, "", 0, contract.Time{}, Checkpoint{}, ErrDamaged
		}
		seen[x.ID] = true
	}
	for _, x := range a.Tombs {
		if seen[x.ID] {
			return nil, "", 0, contract.Time{}, Checkpoint{}, ErrDamaged
		}
		seen[x.ID] = true
	}
	cp.IDsV1 = ids == 0
	return a, check, commit, t, cp, nil
}
