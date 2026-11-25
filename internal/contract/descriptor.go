package contract

import (
	"strings"
	"unicode/utf8"
)

// DescriptorMaxBytes caps the descriptor body (contract.md "The
// descriptor"). The largest valid body today is about 1,100 bytes, which
// leaves room for members a later rev or major adds.
const DescriptorMaxBytes = 4096

// MaxDescriptorBundles is the most entries a descriptor's `bundles` holds.
const MaxDescriptorBundles = 16

// MaxHealthPathBytes is the longest `health` route path a descriptor names.
const MaxHealthPathBytes = 64

// Descriptor is the body of the pairing spec's descriptor answer, `GET
// /api/suite/v1/descriptor` (pairing spec 6.4, 11). Its form is the same in
// every contract major: a later major only adds members. Provisional until
// the Orbit project agrees.
type Descriptor struct {
	// Contract is the newest major the provider serves, `homelab/<major>`
	// (empty when absent or dropped). It is informational: a reader never
	// refuses or selects a provider by it, and learns each bundle version's
	// major from the contract (Versioning 5), never from here.
	Contract string
	// Bundles are the bundle versions the provider offers, `name=version`,
	// sorted bytewise as whole strings, each name once (nil when absent or
	// dropped; empty when the provider offers none).
	Bundles []string
	// Health is the route path of the provider's data-free liveness probe
	// (empty when absent or dropped). A consumer probes it by appending it,
	// as a string, to its configured base URL with any trailing `/`
	// removed (HealthURL), dials only the pair's configured authority and
	// follows no redirect.
	Health string
}

// DecodeDescriptor reads a descriptor body. It has no header and follows
// the encoding rules, the one-top-level-object rule included; a body over
// DescriptorMaxBytes is refused (too-large). Reading is tolerant: member
// names match exactly, case included; an unknown member is ignored and
// counted unknown; every member is optional; a member of the wrong type or
// outside its grammar is dropped alone, uncounted, and the rest is used. A
// refused descriptor reads as one with no members: the zero Descriptor
// comes back with the refusal.
func DecodeDescriptor(b []byte) (Descriptor, Stats, error) {
	var st Stats
	if len(b) > DescriptorMaxBytes {
		return Descriptor{}, st, refuse(RefuseTooLarge)
	}
	if !utf8.Valid(b) {
		return Descriptor{}, st, refuse(RefuseNotUTF8)
	}
	if i := skipJSONSpace(b); i == len(b) || b[i] != '{' {
		return Descriptor{}, st, refuse(RefuseNotJSON)
	}
	p := newParser(b, MaxDepth)
	top, err := p.open()
	if err != nil {
		return Descriptor{}, st, err
	}
	if top.k != vObject {
		return Descriptor{}, st, refuse(RefuseNotJSON)
	}
	var d Descriptor
	err = p.members(func(name string) error {
		switch name {
		case "contract":
			v, err := p.scalar()
			if err == nil && v.k == vString && strings.HasPrefix(v.s, "homelab/") &&
				majorGrammar(strings.TrimPrefix(v.s, "homelab/")) {
				d.Contract = v.s
			}
			return err
		case "health":
			v, err := p.scalar()
			if err == nil && v.k == vString && ValidHealthPath(v.s) {
				d.Health = v.s
			}
			return err
		case "bundles":
			bs, err := readBundles(p)
			d.Bundles = bs
			return err
		}
		n, err := p.skipUnknown()
		st.Unknown += n
		return err
	})
	if err != nil {
		return Descriptor{}, Stats{}, err
	}
	if err := p.end(); err != nil {
		return Descriptor{}, Stats{}, err
	}
	return d, st, nil
}

// readBundles reads the `bundles` member: an array of at most
// MaxDescriptorBundles strings `name=version`, the name a bundle name and
// the version a number of at least 1 in the pairing spec's number form,
// sorted bytewise as whole strings, each name once. Anything else drops the
// whole member (nil); every element is still read under the encoding rules.
func readBundles(p *parser) ([]string, error) {
	v, err := p.open()
	if err != nil {
		return nil, err
	}
	if v.k != vArray {
		return nil, p.skipRest(v)
	}
	out := []string{}
	ok := true
	names := map[string]bool{}
	err = p.elements(func() error {
		ev, err := p.open()
		if err != nil {
			return err
		}
		if ev.k != vString {
			ok = false
			return p.skipRest(ev)
		}
		if !ok {
			return nil
		}
		name, ver, found := strings.Cut(ev.s, "=")
		if !found || !ValidName(name) || !bundleVersion(ver) || names[name] || len(out) == MaxDescriptorBundles ||
			(len(out) > 0 && out[len(out)-1] >= ev.s) {
			ok = false
			return nil
		}
		names[name] = true
		out = append(out, ev.s)
		return nil
	})
	if err != nil || !ok {
		return nil, err
	}
	return out, nil
}

// bundleVersion reports whether s is a bundle version: a number of at least
// 1 in the pairing spec's number form (1 to 16 ASCII digits, no sign, no
// leading zero, at most 2^53-1).
func bundleVersion(s string) bool {
	n, ok := parseUint53(s)
	return ok && n >= 1
}

// suiteRoutePrefix is pairing spec 4.1's prefix of the suite's own routes.
const suiteRoutePrefix = "/api/suite"

// ValidHealthPath reports whether s is a descriptor `health` path: a route
// path (the path after the provider's base path) of at most 64 bytes that
// starts with `/` and follows pairing spec 6.2's path rules: no empty, `.`
// or `..` segment and no trailing slash; unreserved characters literal and
// every other byte `%XX` with upper-case hex; never a percent-encoded
// unreserved character, `%2F`, `%5C` or `%00`. A query is not in the
// grammar. It is never one of the suite's own routes: a path that starts
// with the string `/api/suite`, in any case, is refused (`/api/suites/x`
// too), so a consumer never probes a route that pairing spec 4.1's guard
// claims. 4.1's prefix is case-sensitive; this one is stricter on purpose,
// which fails closed.
func ValidHealthPath(s string) bool {
	if len(s) > MaxHealthPathBytes || !strings.HasPrefix(s, "/") {
		return false
	}
	if len(s) >= len(suiteRoutePrefix) && strings.EqualFold(s[:len(suiteRoutePrefix)], suiteRoutePrefix) {
		return false
	}
	segs := strings.Split(s[1:], "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if unreservedByte(c) {
				continue
			}
			if c != '%' || i+2 >= len(seg) {
				return false
			}
			hi, ok1 := upperHex(seg[i+1])
			lo, ok2 := upperHex(seg[i+2])
			if !ok1 || !ok2 {
				return false
			}
			if b := hi<<4 | lo; unreservedByte(b) || b == '/' || b == '\\' || b == 0 {
				return false
			}
			i += 2
		}
	}
	return true
}

// HealthURL returns the URL a consumer probes for a descriptor's health
// path: the path appended, as a string, to the configured base URL with
// any trailing `/` removed, never resolved as a URL reference.
func HealthURL(base, health string) string {
	return strings.TrimRight(base, "/") + health
}

func unreservedByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func upperHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
