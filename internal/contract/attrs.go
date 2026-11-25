package contract

import (
	"net/netip"
	"slices"
	"strings"
)

// attrType is how an attribute value is checked.
type attrType uint8

const (
	attrEnum   attrType = iota // one of values; any other well-formed value reads as the unknown reading
	attrInt                    // canonical decimal from min to max
	attrText                   // any clean value within the value caps
	attrCIDR                   // a canonical network prefix
	attrStatus                 // a status; unknown reads as "unknown"
)

// attrRule is one (kind, attribute key) entry of the allowlist (design 1.9).
// Every enumerated attribute has an unknown reading (CONS-10), so a newer
// writer's value reads safely instead of being dropped.
type attrRule struct {
	typ      attrType
	values   []string
	unknown  string // reading for an unrecognised enum value
	min, max int
}

var (
	runValues  = []string{"running", "stopped", "paused", "unknown"}
	portRule   = attrRule{typ: attrInt, min: 1, max: 65535}
	statusRule = attrRule{typ: attrStatus, unknown: "unknown"}
)

// enum builds an enumerated rule whose unknown reading is "other", which is
// also a value a writer may send.
func enum(values ...string) attrRule {
	return attrRule{typ: attrEnum, values: append(values, "other"), unknown: "other"}
}

// attrRules is the per-kind attribute allowlist. A well-formed key missing
// here is ignored as unknown; an unknown kind allows no attribute.
var attrRules = map[Kind]map[string]attrRule{
	KindHost: {
		"form": enum("physical", "vm", "lxc"),
		"run":  {typ: attrEnum, values: runValues, unknown: "unknown"},
		"os":   enum("linux", "windows", "bsd", "macos"),
	},
	KindContainer: {
		"run":   {typ: attrEnum, values: runValues, unknown: "unknown"},
		"image": {typ: attrText},
	},
	KindService: {
		"port":     portRule,
		"proto":    enum("tcp", "udp"),
		"app":      {typ: attrEnum, values: appStrings(), unknown: string(AppOther)},
		"instance": {typ: attrInt, min: 1, max: 99},
	},
	KindShare: {
		"proto": enum("nfs", "smb"),
	},
	KindStorage: {
		"form":     enum("pool", "dataset", "pve-storage", "disk", "volume"),
		"health":   statusRule,
		"fill_pct": {typ: attrInt, min: 0, max: 100},
	},
	KindNetwork: {
		"form": enum("vlan", "subnet", "bridge", "private"),
		"vlan": {typ: attrInt, min: 1, max: 4094},
		"cidr": {typ: attrCIDR},
	},
	KindDevice: {
		"form": enum("gateway", "switch", "ap"),
	},
	KindRoute: {
		"scheme": enum("http", "https"),
		"port":   portRule,
	},
}

func appStrings() []string {
	out := make([]string, len(appList))
	for i, a := range appList {
		out[i] = string(a)
	}
	return out
}

// AttrKeys returns the attribute keys allowed for a kind, sorted.
func AttrKeys(k Kind) []string {
	var out []string
	for key := range attrRules[k] {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// AttrResult says what a reader made of one attribute.
type AttrResult uint8

// Attribute readings.
const (
	// AttrKept: the value is kept as written.
	AttrKept AttrResult = iota
	// AttrUnknownValue: a well-formed value of an enumerated or status
	// attribute outside the rev-1 vocabulary; it is kept as the attribute's
	// unknown reading and counted as unknown (a newer writer's value).
	AttrUnknownValue
	// AttrUnknownKey: a well-formed key outside the kind's allowlist (or any
	// key of an unknown kind); the attribute is ignored and counted as
	// unknown.
	AttrUnknownKey
	// AttrMalformed: the key is outside its grammar, or the value is empty,
	// not clean, address-like, or fails its rule; the attribute is dropped
	// and counted as attr-dropped (a contract-mismatch diagnostic).
	AttrMalformed
)

// ReadAttr returns the value a reader keeps for attribute key on an entity
// of kind k, or ok false when the attribute is not kept (an unknown key or a
// malformed attribute; ReadAttrResult tells the two apart). An unrecognised
// value of an enumerated key reads as its unknown value (app, os, every
// form, proto and scheme: other; run: unknown; health: unknown).
func ReadAttr(k Kind, key, value string) (string, bool) {
	v, res := ReadAttrResult(k, key, value)
	return v, res == AttrKept || res == AttrUnknownValue
}

// ReadAttrResult is ReadAttr with the reading it made. The checks, in order:
// the key's grammar (ValidAttrKey), the kind's allowlist, then the value:
// empty, changed by Clean, or address-like (addresses live only in claims)
// is malformed; then the key's rule.
func ReadAttrResult(k Kind, key, value string) (string, AttrResult) {
	if !ValidAttrKey(key) {
		return "", AttrMalformed
	}
	rule, ok := attrRules[k][key]
	if !ok {
		return "", AttrUnknownKey
	}
	if value == "" {
		return "", AttrMalformed
	}
	if c, _ := Clean(value); c != value {
		return "", AttrMalformed
	}
	if AddressLike(value) {
		return "", AttrMalformed
	}
	switch rule.typ {
	case attrEnum:
		if slices.Contains(rule.values, value) {
			return value, AttrKept
		}
		return rule.unknown, AttrUnknownValue
	case attrInt:
		n, ok := parseUint53(value)
		if !ok || n < int64(rule.min) || n > int64(rule.max) {
			return "", AttrMalformed
		}
		return value, AttrKept
	case attrText:
		return value, AttrKept
	case attrCIDR:
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4In6() || p.Masked() != p || p.String() != value {
			return "", AttrMalformed
		}
		return value, AttrKept
	case attrStatus:
		if knownStatus(value) {
			return value, AttrKept
		}
		return rule.unknown, AttrUnknownValue
	}
	return "", AttrMalformed
}

// ValidAttr reports whether a writer may write the attribute exactly as
// given: ReadAttr keeps it unchanged.
func ValidAttr(k Kind, key, value string) bool {
	v, ok := ReadAttr(k, key, value)
	return ok && v == value
}

// AddressLike reports whether an attribute value looks like an address or a
// URL, which never travels as an attribute (design 1.9):
//   - an IP address (IPv4 dotted decimal, any IPv6 form, a zone allowed) or
//     an address with a port: an IPv4 address, or an IPv6 address in
//     brackets, then `:` and any run of decimal digits (`192.0.2.1:80`,
//     `192.0.2.1:99999`, `[2001:db8::1]:080`; A1C-3);
//   - a MAC shape: six or eight two-digit hex groups split by `:` or `-`,
//     three or four four-digit hex groups split by `.`, or 12 or 16 bare
//     hex digits (any case);
//   - a URL with a scheme (any `://`);
//   - user info: the text before the first `/` (all of it when there is
//     none) holds an `@`, and a `:` comes before its last `@` (A1C-3: so
//     `me@example.com:pw@host/x` is caught, not only `user:pw@host`).
func AddressLike(v string) bool {
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	if addrWithPort(v) || macShaped(v) || strings.Contains(v, "://") {
		return true
	}
	head := v
	if j := strings.IndexByte(v, '/'); j >= 0 {
		head = v[:j]
	}
	if i := strings.LastIndexByte(head, '@'); i > 0 && strings.IndexByte(head[:i], ':') >= 0 {
		return true
	}
	return false
}

// addrWithPort reports whether v is an IPv4 address, or a bracketed IPv6
// address, then ':' and one or more decimal digits.
func addrWithPort(v string) bool {
	i := strings.LastIndexByte(v, ':')
	if i <= 0 || i == len(v)-1 || !allBytes(v[i+1:], func(c byte) bool { return c >= '0' && c <= '9' }) {
		return false
	}
	host := v[:i]
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		a, err := netip.ParseAddr(host[1 : len(host)-1])
		return err == nil && a.Is6()
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}

// macShaped implements the MAC shapes of AddressLike.
func macShaped(v string) bool {
	hex := func(s string) bool { return s != "" && allBytes(s, isHex) }
	switch len(v) {
	case 12, 16:
		return hex(v)
	case 17, 23: // 6 or 8 groups of 2
		for i := 0; i < len(v); i++ {
			if i%3 == 2 {
				if v[i] != ':' && v[i] != '-' {
					return false
				}
			} else if !isHex(v[i]) {
				return false
			}
		}
		return true
	case 14, 19: // 3 or 4 groups of 4
		for i := 0; i < len(v); i++ {
			if i%5 == 4 {
				if v[i] != '.' {
					return false
				}
			} else if !isHex(v[i]) {
				return false
			}
		}
		return true
	}
	return false
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
