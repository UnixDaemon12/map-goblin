package contract

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CleanFlags report what Clean found.
type CleanFlags uint8

// Clean flags.
const (
	// CleanInvalid: the input was not valid UTF-8; the result is empty.
	CleanInvalid CleanFlags = 1 << iota
	// CleanTruncated: the value was cut to the caps.
	CleanTruncated
	// CleanNonASCII: the result holds a rune outside ASCII.
	CleanNonASCII
	// CleanMixedScript: the result's letters span more than one script.
	CleanMixedScript
)

// Clean is the one cleaning function for labels and attribute values
// (design 4.7). It is idempotent: Clean(Clean(s)) returns the same string.
//
//  1. Invalid UTF-8 gives "" and CleanInvalid (a wire reader refuses the
//     document before this point).
//  2. Removed: categories Cc (but tab), Cf (bidi controls, zero-width
//     characters, soft hyphen, tag characters), Co, Cs, Zl, Zp,
//     noncharacters and U+FFFD.
//  3. Removed: runes that render as nothing (variation selectors U+FE00 to
//     U+FE0F and U+E0100 to U+E01EF, U+034F, the Hangul fillers U+115F,
//     U+1160, U+3164 and U+FFA0, and U+17B4, U+17B5, U+180E). At most 2
//     combining marks are kept after each base (or at the start).
//  4. Every Zs character and tab becomes a space; runs collapse to one; the
//     ends are trimmed. A space is a base for the marks after it.
//  5. The result is cut to MaxValueRunes runes and MaxValueBytes bytes before
//     a base rune (never between a base and its marks), trailing spaces are
//     trimmed again, and CleanTruncated is set.
//  6. CleanNonASCII and CleanMixedScript describe the result.
//
// Escaping is the renderer's job (html/template); Clean only removes.
func Clean(s string) (string, CleanFlags) { return clean(s, true) }

// clean is Clean; early false reads the whole input (tests compare both).
func clean(s string, early bool) (string, CleanFlags) {
	if !utf8.ValidString(s) {
		return "", CleanInvalid
	}
	var flags CleanFlags
	out := make([]rune, 0, min(len(s), MaxValueRunes+2))
	marks := 0 // combining marks kept since the last base
	for _, r := range s {
		// Once more than MaxValueRunes runes are kept and the last is not a
		// space (which a trim could still remove), the cut below depends on
		// the first MaxValueRunes+1 runes only: the rest cannot change the
		// result, so a huge value costs no more than a short one.
		if early && len(out) > MaxValueRunes && out[len(out)-1] != ' ' {
			break
		}
		if r == '\t' || unicode.Is(unicode.Zs, r) {
			if len(out) == 0 || out[len(out)-1] == ' ' {
				continue
			}
			out = append(out, ' ')
			marks = 0
			continue
		}
		if removedRune(r) {
			continue
		}
		if unicode.Is(unicode.M, r) {
			if marks >= 2 {
				continue
			}
			marks++
			out = append(out, r)
			continue
		}
		out = append(out, r)
		marks = 0
	}
	out = trimSpaces(out)
	// Cut before a base rune so that both caps hold.
	if len(out) > MaxValueRunes || runesLen(out) > MaxValueBytes {
		cut, bytes := 0, 0
		for i, r := range out {
			if i >= MaxValueRunes || bytes+utf8.RuneLen(r) > MaxValueBytes {
				break
			}
			bytes += utf8.RuneLen(r)
			if i+1 == len(out) || !unicode.Is(unicode.M, out[i+1]) {
				cut = i + 1
			}
		}
		if cut < len(out) {
			out = trimSpaces(out[:cut])
			flags |= CleanTruncated
		}
	}
	res := string(out)
	for _, r := range out {
		if r > unicode.MaxASCII {
			flags |= CleanNonASCII
			break
		}
	}
	if mixedScript(out) {
		flags |= CleanMixedScript
	}
	return res, flags
}

func trimSpaces(out []rune) []rune {
	for len(out) > 0 && out[len(out)-1] == ' ' {
		out = out[:len(out)-1]
	}
	return out
}

func runesLen(rs []rune) int {
	n := 0
	for _, r := range rs {
		n += utf8.RuneLen(r)
	}
	return n
}

// removedRune reports whether Clean steps 2 and 3 remove r. The explicit
// ranges repeat the Cf members the design names, so the rule does not hang
// on one Unicode table version.
func removedRune(r rune) bool {
	switch {
	case r == utf8.RuneError,
		r == 0x00AD,              // soft hyphen
		r == 0x034F,              // combining grapheme joiner
		r == 0x061C,              // Arabic letter mark
		r == 0x115F, r == 0x1160, // Hangul fillers
		r == 0x17B4, r == 0x17B5, // Khmer inherent vowels
		r == 0x180E,                // Mongolian vowel separator
		r >= 0x200B && r <= 0x200F, // zero-width, LRM, RLM
		r >= 0x202A && r <= 0x202E, // bidi embeddings and overrides
		r >= 0x2060 && r <= 0x2064, // word joiner, invisible operators
		r >= 0x2066 && r <= 0x2069, // bidi isolates
		r == 0x3164, r == 0xFFA0,   // Hangul fillers
		r >= 0xFE00 && r <= 0xFE0F,   // variation selectors
		r == 0xFEFF,                  // zero-width no-break space
		r >= 0xE0000 && r <= 0xE007F, // tag characters
		r >= 0xE0100 && r <= 0xE01EF, // variation selectors supplement
		r == 0x2028, r == 0x2029:     // Zl, Zp
		return true
	case r >= 0xFDD0 && r <= 0xFDEF, r&0xFFFE == 0xFFFE: // noncharacters
		return true
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp)
}

// scriptNames lists the script tables in a fixed order, without Common and
// Inherited (which never decide a mix).
var scriptNames = func() []string {
	var names []string
	for n := range unicode.Scripts {
		if n != "Common" && n != "Inherited" {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	// Check the usual scripts first.
	for i, first := range []string{"Latin", "Cyrillic", "Greek"} {
		j := slices.Index(names, first)
		names[i], names[j] = names[j], names[i]
	}
	return names
}()

// scriptTables holds the tables of scriptNames, in its order.
var scriptTables = func() []*unicode.RangeTable {
	ts := make([]*unicode.RangeTable, len(scriptNames))
	for i, n := range scriptNames {
		ts[i] = unicode.Scripts[n]
	}
	return ts
}()

// mixedScript reports whether the letters of rs come from more than one
// script. A code point has one script, so a letter of the script already
// found, or of Common or Inherited (which no table of scriptNames holds),
// is settled without the scan; the scan over every table runs at most for
// the first letter that settles the script and for the one that shows a
// mix, so a value costs about as much whatever its script (A1K-CON-5).
func mixedScript(rs []rune) bool {
	found := -1
	for _, r := range rs {
		if !unicode.IsLetter(r) {
			continue
		}
		if found >= 0 && unicode.Is(scriptTables[found], r) {
			continue
		}
		if unicode.In(r, unicode.Common, unicode.Inherited) {
			continue
		}
		for i, t := range scriptTables {
			if unicode.Is(t, r) {
				if found < 0 {
					found = i
				} else if found != i {
					return true
				}
				break
			}
		}
	}
	return false
}

// Claim normalisation errors. They never hold the input.
var (
	// ErrClaimSyntax: the value is not in any accepted form of its type.
	ErrClaimSyntax = errors.New("homelab/1: bad-key: syntax")
	// ErrClaimExcluded: the value is well formed but never a key (multicast,
	// VRRP or HSRP MAC; loopback, link-local or unspecified address, ...).
	ErrClaimExcluded = errors.New("homelab/1: bad-key: excluded")
)

// NormClaim normalises a claim value of type t to its canonical form (design
// 1.4), or returns ErrClaimSyntax or ErrClaimExcluded. A refused claim has
// one reason: syntax checks run first, so a value with both faults is
// ErrClaimSyntax. A value whose raw or canonical form holds a run of
// HexRunMax or more hex digits is ErrClaimExcluded, whatever its type: a
// 32-hex API key is a valid hostname (C-034).
func NormClaim(t ClaimType, v string) (string, error) {
	var out string
	var err error
	switch t {
	case ClaimMAC:
		out, err = NormMAC(v)
	case ClaimIP:
		out, err = NormIP(v)
	case ClaimFQDN:
		out, err = NormFQDN(v)
	case ClaimHostname:
		out, err = NormHostname(v)
	case ClaimEndpoint:
		out, err = NormEndpoint(v)
	default:
		return "", ErrClaimSyntax
	}
	if err == ErrClaimSyntax {
		return "", err
	}
	if HexRun(v) || HexRun(out) {
		return "", ErrClaimExcluded
	}
	return out, err
}

// HexRunMax is the shortest run of hex digits (0-9, a-f, A-F) that refuses
// a claim value: the same threshold as Atlas's own ingest check, so no
// value passes one side and fails the other.
const HexRunMax = 24

// HexRun reports whether s holds a run of HexRunMax or more hex digits.
func HexRun(s string) bool {
	n := 0
	for i := 0; i < len(s); i++ {
		if _, ok := hexVal(s[i]); !ok {
			n = 0
			continue
		}
		if n++; n >= HexRunMax {
			return true
		}
	}
	return false
}

// NormMAC returns a MAC as lower-case `xx:xx:xx:xx:xx:xx`. Accepted forms,
// any case: six two-digit hex groups split by `:` or by `-` (one separator
// throughout), `xxxx.xxxx.xxxx`, or 12 bare hex digits. Excluded: multicast
// (broadcast included), all-zero, VRRP `00:00:5e:00:01:xx` and
// `00:00:5e:00:02:xx`, HSRP `00:00:0c:07:ac:xx` and `00:00:0c:9f:fx:xx`. A
// locally administered MAC is valid (see MACLocal).
func NormMAC(s string) (string, error) {
	var b [6]byte
	hexPair := func(i int) (byte, bool) {
		hi, ok1 := hexVal(s[i])
		lo, ok2 := hexVal(s[i+1])
		return hi<<4 | lo, ok1 && ok2
	}
	switch len(s) {
	case 17:
		sep := s[2]
		if sep != ':' && sep != '-' {
			return "", ErrClaimSyntax
		}
		for i := 0; i < 6; i++ {
			if i > 0 && s[3*i-1] != sep {
				return "", ErrClaimSyntax
			}
			v, ok := hexPair(3 * i)
			if !ok {
				return "", ErrClaimSyntax
			}
			b[i] = v
		}
	case 14:
		if s[4] != '.' || s[9] != '.' {
			return "", ErrClaimSyntax
		}
		for i, off := range []int{0, 2, 5, 7, 10, 12} {
			v, ok := hexPair(off)
			if !ok {
				return "", ErrClaimSyntax
			}
			b[i] = v
		}
	case 12:
		for i := 0; i < 6; i++ {
			v, ok := hexPair(2 * i)
			if !ok {
				return "", ErrClaimSyntax
			}
			b[i] = v
		}
	default:
		return "", ErrClaimSyntax
	}
	switch {
	case b[0]&1 != 0, b == [6]byte{}:
		return "", ErrClaimExcluded
	case b[0] == 0x00 && b[1] == 0x00 && b[2] == 0x5e && b[3] == 0x00 && (b[4] == 0x01 || b[4] == 0x02):
		return "", ErrClaimExcluded // VRRP
	case b[0] == 0x00 && b[1] == 0x00 && b[2] == 0x0c && b[3] == 0x07 && b[4] == 0xac:
		return "", ErrClaimExcluded // HSRP v1
	case b[0] == 0x00 && b[1] == 0x00 && b[2] == 0x0c && b[3] == 0x9f && b[4]&0xf0 == 0xf0:
		return "", ErrClaimExcluded // HSRP v2
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[c>>4], hex[c&0xf])
	}
	return string(out), nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// MACLocal reports whether a canonical MAC is locally administered (bit
// 0x02 of the first octet, as Docker's 02:42:...). Such a MAC is a key only
// within its (scope, network); false for anything not canonical.
func MACLocal(mac string) bool {
	if c, err := NormMAC(mac); err != nil || c != mac {
		return false
	}
	v, _ := hexVal(mac[1])
	return v&0x2 != 0
}

// NormIP returns an IPv4 address in dotted decimal or an IPv6 address in
// RFC 5952 form; IPv4-mapped IPv6 is unmapped. Accepted: what net/netip
// parses (IPv4 as four decimal parts without leading zeros), without a zone
// (a zone is syntax). Excluded: unspecified, loopback, link-local (unicast
// and multicast), multicast, 255.255.255.255 and 0.0.0.0/8, and the
// IPv4-embedding prefixes (embeddingPrefixes), whatever address they embed.
func NormIP(s string) (string, error) {
	if len(s) > 64 || strings.IndexByte(s, '%') >= 0 {
		return "", ErrClaimSyntax
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", ErrClaimSyntax
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || (a.Is4() && (a.As4()[0] == 0 || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}))) {
		return "", ErrClaimExcluded
	}
	for _, p := range embeddingPrefixes {
		if p.Contains(a) {
			return "", ErrClaimExcluded
		}
	}
	return a.String(), nil
}

// embeddingPrefixes are the IPv4-embedding IPv6 prefixes a claim never
// holds (C-073): ::/96 (IPv4-compatible, deprecated; it holds :: and ::1),
// 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64) and 2002::/16 (6to4). A whole
// prefix is excluded rather than its embedded address range-checked: it is
// simpler and fails closed. Teredo is left out: its client address is
// obfuscated. IPv4-mapped addresses (::ffff:0:0/96) are unmapped first.
var embeddingPrefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
}

// NormFQDN returns a lower-case DNS name of at least two LDH labels, at most
// 253 bytes after the one trailing dot is stripped. Labels are 1 to 63 of a-z, 0-9
// and `-`, not starting or ending with `-`; the last label is not all
// digits (so an IPv4 address is never a name). Non-ASCII is refused: names
// are never IDNA-converted, A-labels (xn--) pass as LDH.
func NormFQDN(s string) (string, error) {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return "", ErrClaimSyntax
	}
	s, ok := asciiLower(s)
	if !ok {
		return "", ErrClaimSyntax
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", ErrClaimSyntax
	}
	for _, l := range labels {
		if !ldhLabel(l) {
			return "", ErrClaimSyntax
		}
	}
	if allBytes(labels[len(labels)-1], func(c byte) bool { return c >= '0' && c <= '9' }) {
		return "", ErrClaimSyntax
	}
	return s, nil
}

// NormHostname returns one lower-case LDH label of at most 63 bytes.
func NormHostname(s string) (string, error) {
	s, ok := asciiLower(s)
	if !ok || !ldhLabel(s) {
		return "", ErrClaimSyntax
	}
	return s, nil
}

// asciiLower lower-cases an ASCII string; ok is false for any byte outside
// ASCII. (strings.ToLower would map the Kelvin sign U+212A to "k" and so let
// a non-ASCII name match an ASCII one.)
func asciiLower(s string) (string, bool) {
	b := []byte(s)
	for i, c := range b {
		if c >= 0x80 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b), true
}

// ldhLabel checks a lower-cased ASCII label.
func ldhLabel(l string) bool {
	if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	return allBytes(l, func(c byte) bool { return lowerDigit(c) || c == '-' })
}

// NormEndpoint returns `<host>:<port>`: the host is an IP (NormIP), a name
// with a dot (NormFQDN) or a single label (NormHostname); an IPv6 host is
// bracketed (`[2001:db8::1]:443`) and an unbracketed one refused; the port
// is decimal 1 to 65535 without a leading zero.
func NormEndpoint(s string) (string, error) {
	var host, port string
	v6 := false
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 || i+1 >= len(s) || s[i+1] != ':' {
			return "", ErrClaimSyntax
		}
		host, port = s[1:i], s[i+2:]
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() {
			return "", ErrClaimSyntax
		}
		v6 = true
	} else {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", ErrClaimSyntax
		}
		host, port = s[:i], s[i+1:]
		if strings.IndexByte(host, ':') >= 0 {
			return "", ErrClaimSyntax
		}
	}
	if n, ok := parseUint53(port); !ok || n < 1 || n > 65535 {
		return "", ErrClaimSyntax
	}
	var h string
	var err error
	if _, perr := netip.ParseAddr(host); perr == nil || v6 {
		h, err = NormIP(host)
		if err == nil && strings.IndexByte(h, ':') >= 0 {
			h = "[" + h + "]"
		}
	} else if strings.IndexByte(host, '.') >= 0 {
		h, err = NormFQDN(host)
	} else {
		h, err = NormHostname(host)
	}
	if err != nil {
		return "", err
	}
	return h + ":" + port, nil
}
