package graph

import "strings"

// GroupHex regroups a hex identifier read from a source (an SMBIOS UUID
// without dashes, an NVMe NGUID or EUI-64, a 0x WWN, an all-hex disk
// serial) so that no run of 24 hex digits survives and the value passes
// the claim scanner's universal hex-run rule (A2 design 5.2, A1G-18). The
// rule itself has no exemption: only the grouping changes.
//
// raw may start with one of the prefixes `0x`, `eui.` or `nvme.` (any case)
// and otherwise holds only hex digits and the separators `-`, `:`, `.` and
// space. The separators are stripped and the digits lower-cased, then
// regrouped with `-`: 32 digits as 8-4-4-4-12, 16 digits as four groups of
// 4, any other count of 16 or more as groups of 8 (the last may be
// shorter). Fewer than 16 digits, an empty value or any other byte gives
// ("", false); the caller keeps such a value as it is. GroupHex is
// idempotent on its own output.
//
// Residual: regrouping takes any hex string past the hex-run rule and
// redact.Text, so a 32-hex secret run through GroupHex would be stored as
// a strong uid. Only hardware identifiers that the source's admin cannot
// type freely may be regrouped: the SMBIOS UUID, the vmgenid, a disk WWN,
// EUI-64 or NGUID, and an all-hex disk serial (A2 design 5.2, 10.1). Never
// a name, label, description, tag or config value. The L4 table test
// asserts which mapper fields call GroupHex; SECURITY.md records the
// residual (lane L7).
func GroupHex(raw string) (string, bool) {
	s := raw
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		s = s[2:]
	} else if p, ok := hexPrefix(s); ok {
		s = s[len(p):]
	}
	digits := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
			digits = append(digits, c)
		case c >= 'A' && c <= 'F':
			digits = append(digits, c+('a'-'A'))
		case c == '-' || c == ':' || c == '.' || c == ' ':
		default:
			return "", false
		}
	}
	if len(digits) < 16 {
		return "", false
	}
	var groups []int
	switch len(digits) {
	case 32:
		groups = []int{8, 4, 4, 4, 12}
	case 16:
		groups = []int{4, 4, 4, 4}
	default:
		for n := len(digits); n > 0; n -= 8 {
			groups = append(groups, min(n, 8))
		}
	}
	var b strings.Builder
	b.Grow(len(digits) + len(groups))
	at := 0
	for i, g := range groups {
		if i > 0 {
			b.WriteByte('-')
		}
		b.Write(digits[at : at+g])
		at += g
	}
	return b.String(), true
}

// hexPrefix returns the word prefix (eui. or nvme., any case) raw starts
// with.
func hexPrefix(raw string) (string, bool) {
	for _, p := range []string{"eui.", "nvme."} {
		if len(raw) >= len(p) && strings.EqualFold(raw[:len(p)], p) {
			return raw[:len(p)], true
		}
	}
	return "", false
}
