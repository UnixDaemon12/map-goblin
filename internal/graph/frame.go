package graph

import (
	"encoding/binary"
	"slices"
	"strconv"
)

// frame writes each field as its length, a 4-byte big-endian integer,
// followed by its bytes (pairing spec 3.1). Every frame's first field is an
// ASCII label, and each label has a fixed field count, so no two different
// field lists give the same bytes. This is a copy of the spec's function;
// it is swapped for the kit's at S1.
func frame(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	out := make([]byte, 0, n)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// maxFrameNumber is the largest frame number, 2^53-1 (pairing spec 3.1).
const maxFrameNumber = 1<<53 - 1

// num is a frame number field: ASCII decimal, no sign, no leading zeros
// ("0" for zero), at most 2^53-1 (pairing spec 3.1). A larger value is
// refused, never clamped (pairing spec 13.2; C-070 part 3), so two values
// never share a frame: ok is false and the caller derives nothing.
func num(v uint64) (field []byte, ok bool) {
	if v > maxFrameNumber {
		return nil, false
	}
	return strconv.AppendUint(nil, v, 10), true
}

// uidValues returns a facet's strong uid values, sorted bytewise, without
// repeats: the v2 entity derivation's uid field (contract.md "Atlas's own
// derivation, in outline"). Each value names its type (`<type>:<value>`).
func uidValues(cs []Claim) []string {
	var out []string
	for _, c := range cs {
		if c.Class == ClassUID && c.Strength == Strong {
			out = append(out, c.Value)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// uidField frames the sorted uid values, each length-prefixed, into one
// field; it is empty when there are none.
func uidField(uids []string) []byte {
	fs := make([][]byte, len(uids))
	for i, u := range uids {
		fs[i] = text(u)
	}
	return frame(fs...)
}

// text is a frame text field (UTF-8).
func text(s string) []byte { return []byte(s) }
