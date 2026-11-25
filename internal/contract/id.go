package contract

import "errors"

// idAlphabet is lower-case Crockford base32: digits and letters without
// i, l, o and u.
const idAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// IDLen is the length of every ID: a prefix letter, `_` and 26 characters.
const IDLen = 28

// ShortLen is the length of an ID's short form: prefix, `_` and 8 characters.
const ShortLen = 10

// Prefix is the letter in front of an ID that says what it names.
type Prefix byte

// ID prefixes (design 2.1).
const (
	PrefixEntity   Prefix = 'e'
	PrefixEvent    Prefix = 'v'
	PrefixDecision Prefix = 'd'
	PrefixConflict Prefix = 'c'
	PrefixSnapshot Prefix = 's'
)

// ErrBadID is returned by ParseID for anything but a canonical ID of the
// asked prefix. It never holds the input.
var ErrBadID = errors.New("homelab/1: bad-id")

// ID is an opaque 128-bit identifier: `<letter>_` plus 26 lower-case
// Crockford base32 characters, most significant bit first, padded with two
// zero bits (so the last character is one of 048cgmrw). IDs are compared
// bytewise and never case-folded. The zero value is no ID.
type ID string

// idValue maps an alphabet byte to its 5-bit value, or 0xff.
var idValue = func() (t [256]byte) {
	for i := range t {
		t[i] = 0xff
	}
	for i := 0; i < len(idAlphabet); i++ {
		t[idAlphabet[i]] = byte(i)
	}
	return t
}()

// NewIDFromBytes encodes 16 bytes as an ID with prefix p. p must be a
// lower-case ASCII letter; any other prefix gives the zero ID.
func NewIDFromBytes(b [16]byte, p Prefix) ID {
	if p < 'a' || p > 'z' {
		return ""
	}
	var out [IDLen]byte
	out[0], out[1] = byte(p), '_'
	// 128 bits plus two zero bits = 26 groups of 5 bits.
	for i := 0; i < 26; i++ {
		var v byte
		for j := 0; j < 5; j++ {
			bit := i*5 + j
			v <<= 1
			if bit < 128 && b[bit/8]&(0x80>>(bit%8)) != 0 {
				v |= 1
			}
		}
		out[2+i] = idAlphabet[v]
	}
	return ID(out[:])
}

// ParseID returns s as an ID if it is a canonical ID with prefix p, else
// ErrBadID.
func ParseID(s string, p Prefix) (ID, error) {
	if len(s) == 0 || Prefix(s[0]) != p {
		return "", ErrBadID
	}
	return ParseAnyID(s)
}

// ParseAnyID returns s as an ID if it is canonical with any prefix letter
// a to z, else ErrBadID.
func ParseAnyID(s string) (ID, error) {
	if len(s) != IDLen || s[0] < 'a' || s[0] > 'z' || s[1] != '_' {
		return "", ErrBadID
	}
	for i := 2; i < IDLen; i++ {
		if idValue[s[i]] == 0xff {
			return "", ErrBadID
		}
	}
	// The two padding bits are the low bits of the last character.
	if idValue[s[IDLen-1]]&3 != 0 {
		return "", ErrBadID
	}
	return ID(s), nil
}

// Prefix returns the ID's prefix letter, or 0 for the zero ID.
func (id ID) Prefix() Prefix {
	if id == "" {
		return 0
	}
	return Prefix(id[0])
}

// Short returns the display form: the prefix, `_` and the first 8
// characters (40 bits). It is never a lookup key.
func (id ID) Short() string {
	if len(id) < ShortLen {
		return string(id)
	}
	return string(id[:ShortLen])
}

// Bytes returns the 16 bytes an ID encodes; ok is false for an invalid ID.
func (id ID) Bytes() (b [16]byte, ok bool) {
	if _, err := ParseAnyID(string(id)); err != nil {
		return b, false
	}
	for i := 0; i < 26; i++ {
		v := idValue[id[2+i]]
		for j := 0; j < 5; j++ {
			bit := i*5 + j
			if bit < 128 && v&(0x10>>j) != 0 {
				b[bit/8] |= 0x80 >> (bit % 8)
			}
		}
	}
	return b, true
}

// String returns the ID as text.
func (id ID) String() string { return string(id) }

// IsZero reports whether id is the zero ID.
func (id ID) IsZero() bool { return id == "" }
