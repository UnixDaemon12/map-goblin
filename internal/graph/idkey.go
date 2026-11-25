package graph

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
)

// IDKey is the graph's ID key (design 2.3): 32 random bytes and a 16-byte
// store ID, created once by the store and sealed in id-key.json. Only HMAC
// derivations are exposed; every way of printing it prints [hidden], as
// vault.Key does.
type IDKey struct{ m *idMaterial }

type idMaterial struct {
	key   [32]byte
	store [16]byte
}

// ErrIDKey is returned by NewIDKey for an all-zero key or store ID.
var ErrIDKey = errors.New("graph: bad id key")

// NewIDKey wraps key material the store created (crypto/rand) or unsealed.
func NewIDKey(key [32]byte, store [16]byte) (IDKey, error) {
	if key == ([32]byte{}) || store == ([16]byte{}) {
		return IDKey{}, ErrIDKey
	}
	return IDKey{m: &idMaterial{key: key, store: store}}, nil
}

// IsZero reports whether k holds no key.
func (k IDKey) IsZero() bool { return k.m == nil }

// StoreID returns the store ID, which binds sealed files to one graph
// folder (it is not secret).
func (k IDKey) StoreID() [16]byte {
	if k.m == nil {
		return [16]byte{}
	}
	return k.m.store
}

const hidden = "[hidden]"

// String prints [hidden].
func (k IDKey) String() string { return hidden }

// GoString prints [hidden].
func (k IDKey) GoString() string { return hidden }

// Format prints [hidden] for every verb.
func (k IDKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hidden)) }

// MarshalJSON writes "[hidden]".
func (k IDKey) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden + `"`), nil }

// MarshalText writes [hidden].
func (k IDKey) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// mac returns HMAC-SHA-256(key, frame(fields...)). A zero key gives a zero
// MAC, which callers never use (Build refuses a zero key).
func (k IDKey) mac(fields ...[]byte) [32]byte {
	var out [32]byte
	if k.m == nil {
		return out
	}
	h := hmac.New(sha256.New, k.m.key[:])
	h.Write(frame(fields...))
	copy(out[:], h.Sum(nil))
	return out
}

func (k IDKey) id(p contract.Prefix, fields ...[]byte) contract.ID {
	m := k.mac(fields...)
	return contract.NewIDFromBytes([16]byte(m[:16]), p)
}

// Derivation labels (design 2.3); each has a fixed field count.
const (
	labelEntity   = "atlas entity-id v2"   // scope, native key, strong uids, n
	labelConflict = "atlas conflict-id v1" // code, digest of the facet keys
	labelEvent    = "atlas event-id v1"    // commit, index, graph hash
	labelDecision = "atlas decision-id v1" // commit, index
	labelSnapshot = "atlas snapshot v1"    // commit, graph hash
	labelCursor   = "atlas cursor v1"      // pair ID, view, view_v, snapshot, position, query
	labelCheck    = "atlas id-key check v1"
)

// Entity derives the entity ID of a founding facet: the first 16 bytes of
// HMAC(key, frame("atlas entity-id v2", scope, native key, uids, n)), where
// uids is frame(v1, v2, ...) over the facet's strong uid values sorted
// bytewise (uidValues; empty when there are none). The uids keep a
// native key's instance rule true after the old instance's records are
// purged: a recreated machine never derives its predecessor's ID (C-015,
// set 2). An n outside 0 to MaxIDSteps derives nothing (the empty ID).
func (k IDKey) Entity(f FacetKey, uids []string, n int) contract.ID {
	nb, ok := num(uint64(n))
	if n < 0 || n > MaxIDSteps || !ok {
		return ""
	}
	us := slices.Clone(uids)
	slices.Sort(us)
	us = slices.Compact(us)
	return k.id(contract.PrefixEntity, text(labelEntity), text(f.Scope), text(f.Native), uidField(us), nb)
}

// Conflict derives a conflict ID from its code and facet keys. The facet
// keys are sorted and hashed into one field, SHA-256 over frame(scope,
// native key) of each, so the frame keeps a fixed field count (SPEC-15).
// Any change in the facets changes the ID.
func (k IDKey) Conflict(code string, facets []FacetKey) contract.ID {
	fs := slices.Clone(facets)
	slices.SortFunc(fs, compareFacetKey)
	fs = slices.CompactFunc(fs, func(a, b FacetKey) bool { return a == b })
	h := sha256.New()
	for _, f := range fs {
		h.Write(frame(text(f.Scope), text(f.Native)))
	}
	return k.id(contract.PrefixConflict, text(labelConflict), text(code), h.Sum(nil))
}

// Event derives an event or journal record ID from the commit, the record's
// index in it and the commit's graph hash. A replay keeps the ID, but a
// data restore can reuse one for a different non-graph event if the graph
// hash is unchanged. Before serving events, A8b must replace this derivation
// with a per-incarnation or content input (contract: Rules for every issuer).
// A commit or index past 2^53-1 derives nothing (the empty ID, which no
// parser accepts), never a clamped ID that another value shares.
func (k IDKey) Event(commit uint64, index int, graph [32]byte) contract.ID {
	c, ok1 := num(commit)
	i, ok2 := num(uint64(index))
	if index < 0 || !ok1 || !ok2 {
		return ""
	}
	return k.id(contract.PrefixEvent, text(labelEvent), c, i, graph[:])
}

// Decision derives a decision ID from the commit and the decision's index in
// it, so one commit writing two decisions gives two IDs (SECU-13).
// A commit or index past 2^53-1 derives nothing (the empty ID).
func (k IDKey) Decision(commit uint64, index int) contract.ID {
	c, ok1 := num(commit)
	i, ok2 := num(uint64(index))
	if index < 0 || !ok1 || !ok2 {
		return ""
	}
	return k.id(contract.PrefixDecision, text(labelDecision), c, i)
}

// Snapshot derives the snapshot token of a commit and its graph hash.
// A commit past 2^53-1 derives nothing (the empty ID).
func (k IDKey) Snapshot(commit uint64, graph [32]byte) contract.ID {
	c, ok := num(commit)
	if !ok {
		return ""
	}
	return k.id(contract.PrefixSnapshot, text(labelSnapshot), c, graph[:])
}

// QueryMember is one member of a request's query, its key and value
// percent-decoded.
type QueryMember struct{ Key, Value string }

// CursorMAC returns the 16-byte MAC a cursor carries (design 1.2): bound to
// the pair, view, version, snapshot and position, and to the request's
// canonical query minus `cursor` (contract.md, "The provider's side";
// A1D-3). query is the request's members in any order, `cursor` included
// or not: the MAC binds their canonical form (canonicalQuery), so a cursor
// verifies for a request whose other members have the same canonical form,
// and for no other. The label stays v1: no cursor had been issued when the
// query field was added. A view_v outside 0 to 2^53-1 gives no MAC (ok is
// false), never a clamped one another view_v shares.
func (k IDKey) CursorMAC(pair [16]byte, view string, viewV int64, snapshot, position string, query []QueryMember) ([16]byte, bool) {
	v, ok := num(uint64(viewV))
	if viewV < 0 || !ok {
		return [16]byte{}, false
	}
	m := k.mac(text(labelCursor), pair[:], text(view), v, text(snapshot), text(position),
		text(canonicalQuery(query)))
	return [16]byte(m[:16]), true
}

// canonicalQuery writes query minus every member keyed `cursor` in the
// canonical query form of pairing spec 6.2: `key=value` pairs joined by
// `&`, sorted bytewise by the written key; in keys and values the
// unreserved bytes (A-Z a-z 0-9 - . _ ~) stand for themselves and every
// other byte is %XX with upper-case hex, so `&`, `=`, `%` and `+` inside a
// key or value never read as structure. A canonical query has unique keys;
// were a key repeated, its pairs sort by the written value, so the form
// stays a function of the members alone. This is a copy of the spec's rule;
// it is swapped for the kit's at S1.
func canonicalQuery(query []QueryMember) string {
	type pair struct{ k, v string }
	ps := make([]pair, 0, len(query))
	for _, m := range query {
		if m.Key == "cursor" {
			continue
		}
		ps = append(ps, pair{percentEncode(m.Key), percentEncode(m.Value)})
	}
	slices.SortFunc(ps, func(a, b pair) int {
		if c := strings.Compare(a.k, b.k); c != 0 {
			return c
		}
		return strings.Compare(a.v, b.v)
	})
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

// percentEncode writes s with the unreserved bytes as themselves and every
// other byte as %XX, upper-case hex (pairing spec 6.2).
func percentEncode(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&15])
	}
	return b.String()
}

// Check returns the key check kept in state.json: the first 8 bytes of
// HMAC(key, frame("atlas id-key check v1")) in hex. It tells a wrong key
// from a damaged file without revealing the key.
func (k IDKey) Check() string {
	m := k.mac(text(labelCheck))
	return hex.EncodeToString(m[:8])
}
