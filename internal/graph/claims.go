package graph

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// ClaimClass is the class of an identity claim (design 4.1). uid and share
// are internal classes that never travel; the others are the contract's
// claim types.
type ClaimClass uint8

// Claim classes.
const (
	classNone ClaimClass = iota
	// ClassUID: `<type>:<value>`, a value only the source's admin sets
	// (Docker engine ID + container name, Proxmox cluster + VMID + SMBIOS
	// UUID, disk serial or WWN, NAS serial).
	ClassUID
	// ClassMAC: a MAC address (contract.NormMAC).
	ClassMAC
	// ClassIP: an IP address with its network scope (contract.NormIP).
	ClassIP
	// ClassEndpoint: `<host>:<port>` (contract.NormEndpoint).
	ClassEndpoint
	// ClassShare: `<nfs|smb>:<host>:<absolute path>`.
	ClassShare
	// ClassFQDN: a DNS name of two or more labels (contract.NormFQDN).
	ClassFQDN
	// ClassHostname: one DNS label (contract.NormHostname).
	ClassHostname
)

var classNames = [...]string{"", "uid", "mac", "ip", "endpoint", "share", "fqdn", "hostname"}

// String names the class.
func (c ClaimClass) String() string {
	if int(c) < len(classNames) {
		return classNames[c]
	}
	return ""
}

// ParseClaimClass reads a class name.
func ParseClaimClass(s string) (ClaimClass, bool) {
	for i := 1; i < len(classNames); i++ {
		if classNames[i] == s {
			return ClaimClass(i), true
		}
	}
	return classNone, false
}

func (c ClaimClass) valid() bool { return c >= ClassUID && c <= ClassHostname }

// name reports whether the class is a name (fqdn or hostname): never a key
// on its own.
func (c ClaimClass) name() bool { return c == ClassFQDN || c == ClassHostname }

// Claim is one stored identity claim of a facet: canonical value, the
// strength its source type's table gave it, and for an ip (or a locally
// administered mac, or an endpoint with an IP host) the native key of its
// network facet in the same scope.
type Claim struct {
	Class    ClaimClass
	Value    string
	Strength Strength
	Net      string
}

// Claim caps (design 4.1).
const (
	// MaxClaimsPerClass is the most claims of one class one facet may carry:
	// over it the facet loses all its keys (conflict.key-flood), since
	// dropping only some would make the result depend on which.
	MaxClaimsPerClass = 64
	// MaxClaimants is the most facets a key value may have and still
	// identify: beyond it the value is non-identifying (a gateway, a VIP).
	MaxClaimants = 8
)

// Raw claim length ceilings per class in an own scope (A2 design 5.1):
// Batch drops a longer raw value as bad-key before normalising it, so an
// over-length value never reaches redact.Text. FQDN is 254 raw bytes: the
// canonical maximum, 253, and the one trailing dot NormFQDN strips. The
// endpoint (80) and share (300) ceilings are below the longest value the
// A1 normaliser accepts (maxAcceptedRaw: 260 and 516): an own-scope
// endpoint or share claim between the two is dropped as bad-key. That
// narrowing is intended and applies to own scopes only (the A2 connector
// tables: a Docker port endpoint is an IP and a port, a Proxmox or Docker
// share fits in 300); a peer scope (homelab/1) keeps every length A1
// accepts (Scope.claimCeiling).
const (
	CeilingUID      = 160
	CeilingMAC      = 17
	CeilingIP       = 64
	CeilingEndpoint = 80
	CeilingShare    = 300
	CeilingFQDN     = 254
	CeilingHostname = 63
)

// ClaimCeiling returns the own-scope raw length ceiling of class c in
// bytes, or 0 for an unknown class.
func ClaimCeiling(c ClaimClass) int {
	switch c {
	case ClassUID:
		return CeilingUID
	case ClassMAC:
		return CeilingMAC
	case ClassIP:
		return CeilingIP
	case ClassEndpoint:
		return CeilingEndpoint
	case ClassShare:
		return CeilingShare
	case ClassFQDN:
		return CeilingFQDN
	case ClassHostname:
		return CeilingHostname
	}
	return 0
}

// maxAcceptedRaw returns the longest raw value normClaim accepts for class
// c, or 0 for an unknown class: uid 16 + 1 + 128 (normUID); mac 17
// (NormMAC); ip 64 (NormIP's own cap); endpoint 260 (a 253-byte FQDN, its
// trailing dot, ':' and a five-digit port; a bracketed IP host is at most
// 1 + 64 + 1); share 516 ("nfs:" or "smb:", that 254-byte host, ':' and a
// 256-byte path with one trailing slash stripped); fqdn 254; hostname 63
// (one label, no dot stripped). FuzzMaxAcceptedRaw checks it.
func maxAcceptedRaw(c ClaimClass) int {
	switch c {
	case ClassUID:
		return 16 + 1 + 128
	case ClassMAC:
		return 17
	case ClassIP:
		return 64
	case ClassEndpoint:
		return 254 + 1 + 5
	case ClassShare:
		return 4 + 254 + 1 + 257
	case ClassFQDN:
		return 254
	case ClassHostname:
		return 63
	}
	return 0
}

// scanClaim is the normaliser Batch calls (normClaim; a test counts its
// calls to prove the length prefilter runs first).
var scanClaim = normClaim

// errClaim is the one error a claim normaliser returns; it holds no input.
var errClaim = errors.New("graph: bad-key")

// normClaim returns the canonical value of a claim of class c, or errClaim.
// A value whose raw or canonical form holds a run of 24 or more hex digits
// is refused: that is the contract's own claim normalisation rule since set
// 2 (contract.md "Claim normalisation"; C-034), because a 32-hex API key is
// a valid hostname (BRAI-12), and it is checked here for every class, the
// Atlas-only ones (uid, share) included. Atlas also refuses, as its own
// margin, anything redact.Text would change (a base64 run of 40 or more, a
// URL, a named secret). The raw value and the canonical one are both
// checked.
func normClaim(c ClaimClass, v string) (string, error) {
	var out string
	var err error
	switch c {
	case ClassUID:
		out, err = normUID(v)
	case ClassMAC:
		out, err = contract.NormMAC(v)
	case ClassIP:
		out, err = contract.NormIP(v)
	case ClassEndpoint:
		out, err = contract.NormEndpoint(v)
	case ClassShare:
		out, err = normShare(v)
	case ClassFQDN:
		out, err = contract.NormFQDN(v)
	case ClassHostname:
		out, err = contract.NormHostname(v)
	default:
		return "", errClaim
	}
	// Both forms are checked: lower-casing can hide a base64 run's mixed
	// case from the redactor.
	if err != nil || secretLike(out) || secretLike(v) {
		return "", errClaim
	}
	return out, nil
}

// hexRun finds a run of 24 or more hex digits anywhere (redact's hex-run
// rule without its word-boundary refinements, so the check does not depend
// on the redactor's context heuristics).
var hexRun = regexp.MustCompile(`[0-9A-Fa-f]{24,}`)

// secretLike reports whether a value looks like a secret: a hex run of 24
// or more, or anything redact.Text masks.
func secretLike(v string) bool {
	return hexRun.MatchString(v) || redact.Text(v) != v
}

// uidFillers are values firmware and tools write when they know nothing;
// they are never keys (design 4.1).
var uidFillers = []string{
	"to be filled by o.e.m.", "default string", "not specified", "not applicable", "none", "n/a", "na",
	"unknown", "system serial number", "chassis serial number", "0123456789", "123456789", "serial",
}

// normUID reads `<type>:<value>`: type [a-z0-9-]{1,16}; value printable
// ASCII, 1 to 128 bytes, no leading or trailing space, lower-cased. Filler
// values (all zeros or all f's, ignoring separators, and the uidFillers)
// are refused.
func normUID(v string) (string, error) {
	typ, val, ok := strings.Cut(v, ":")
	if !ok || !validTypeName(typ) || len(val) < 1 || len(val) > 128 || strings.TrimSpace(val) != val {
		return "", errClaim
	}
	b := []byte(val)
	for i, ch := range b {
		if ch < 0x20 || ch > 0x7e {
			return "", errClaim
		}
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + ('a' - 'A')
		}
	}
	val = string(b)
	for _, f := range uidFillers {
		if val == f {
			return "", errClaim
		}
	}
	digits := strings.Map(func(r rune) rune {
		if r == '-' || r == ':' || r == ' ' || r == '.' {
			return -1
		}
		return r
	}, val)
	if digits == "" || strings.Trim(digits, "0") == "" || strings.Trim(digits, "f") == "" {
		return "", errClaim
	}
	return typ + ":" + val, nil
}

// normShare reads `<nfs|smb>:<host>:<path>`: the host an IP (an IPv6 one
// bracketed), a name with a dot or a single label, as in endpoints; the path
// absolute, at most 256 bytes, clean, no `..` segment, no empty segment, one
// trailing slash stripped.
func normShare(v string) (string, error) {
	proto, rest, ok := strings.Cut(v, ":")
	if !ok || (proto != "nfs" && proto != "smb") {
		return "", errClaim
	}
	var host, path string
	if strings.HasPrefix(rest, "[") {
		i := strings.IndexByte(rest, ']')
		if i < 0 || i+1 >= len(rest) || rest[i+1] != ':' {
			return "", errClaim
		}
		a, err := netip.ParseAddr(rest[1:i])
		if err != nil || !a.Is6() {
			return "", errClaim
		}
		h, err := contract.NormIP(rest[1:i])
		if err != nil {
			return "", errClaim
		}
		host, path = "["+h+"]", rest[i+2:]
	} else {
		h, p, ok := strings.Cut(rest, ":")
		if !ok {
			return "", errClaim
		}
		var err error
		switch {
		case isIP(h):
			h, err = contract.NormIP(h)
		case strings.IndexByte(h, '.') >= 0:
			h, err = contract.NormFQDN(h)
		default:
			h, err = contract.NormHostname(h)
		}
		if err != nil {
			return "", errClaim
		}
		host, path = h, p
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	if len(path) < 1 || len(path) > 256 || path[0] != '/' {
		return "", errClaim
	}
	if c, _ := contract.Clean(path); c != path || strings.ContainsAny(path, " \t") {
		return "", errClaim
	}
	if path != "/" {
		for _, seg := range strings.Split(path[1:], "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", errClaim
			}
		}
	}
	return proto + ":" + host + ":" + path, nil
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// uidType returns the type part of a canonical uid value.
func uidType(v string) string {
	t, _, _ := strings.Cut(v, ":")
	return t
}

// ipOf returns the IP of an ip claim, or of an endpoint or share claim whose
// host is an IP; ok is false otherwise.
func ipOf(c Claim) (netip.Addr, bool) {
	var h string
	switch c.Class {
	case ClassIP:
		h = c.Value
	case ClassEndpoint:
		i := strings.LastIndexByte(c.Value, ':')
		if i < 0 {
			return netip.Addr{}, false
		}
		h = strings.TrimSuffix(strings.TrimPrefix(c.Value[:i], "["), "]")
	default:
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(h)
	return a, err == nil
}

// netScoped reports whether a claim's key depends on its network scope: an
// ip, an endpoint with an IP host, or a locally administered mac.
func netScoped(c Claim) bool {
	switch c.Class {
	case ClassIP:
		return true
	case ClassEndpoint:
		_, ok := ipOf(c)
		return ok
	case ClassMAC:
		return contract.MACLocal(c.Value)
	}
	return false
}
