package types

import (
	"crypto/sha256"
	"encoding/base32"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// CheckClaim returns the canonical value of a claim of class c, or ok
// false for any value Batch would drop as bad-key: over the class's own-
// scope ceiling, not normalising, a filler uid, or secret-like (a run of 24
// hex digits, or anything redact.Text changes, in the raw or canonical
// form). The mappers emit only values it passes, so a mapper's batch has no
// bad-key refusals (design 10.6, TestMappersNeverRefused); it mirrors the
// graph's normaliser, and the mapper fuzz targets check that the two agree.
func CheckClaim(c graph.ClaimClass, v string) (string, bool) {
	if v == "" || len(v) > graph.ClaimCeiling(c) {
		return "", false
	}
	var out string
	var err error
	switch c {
	case graph.ClassUID:
		var ok bool
		if out, ok = checkUID(v); !ok {
			return "", false
		}
	case graph.ClassMAC:
		out, err = contract.NormMAC(v)
	case graph.ClassIP:
		out, err = contract.NormIP(v)
	case graph.ClassEndpoint:
		out, err = contract.NormEndpoint(v)
	case graph.ClassShare:
		var ok bool
		if out, ok = checkShare(v); !ok {
			return "", false
		}
	case graph.ClassFQDN:
		out, err = contract.NormFQDN(v)
	case graph.ClassHostname:
		out, err = contract.NormHostname(v)
	default:
		return "", false
	}
	if err != nil {
		return "", false
	}
	if (c == graph.ClassMAC || c == graph.ClassIP) && addrBytes(v) {
		// A MAC or IP the contract accepted, written only with hex digits,
		// '.' and ':', holds no 24-hex run and nothing redact.Text masks (it
		// masks only named, URL, userinfo, PEM, base64 or hex-run shapes);
		// skipping the scan halves the mapper's claim cost. FuzzCheckClaim
		// checks the agreement with Batch, which still scans.
		return out, true
	}
	if c == graph.ClassUID && builtUID(out) {
		return out, true
	}
	if c == graph.ClassHostname && len(v) < 40 && !hexRun.MatchString(v) {
		// One LDH label under 40 bytes: no URL, userinfo, named secret,
		// bearer, PEM or 40-byte base64 shape fits it, so only the hex-run
		// rule can apply (FuzzCheckClaim checks the agreement).
		return out, true
	}
	if SecretLike(v) || (out != v && SecretLike(out)) {
		return "", false
	}
	return out, true
}

// builtUID reports whether a canonical uid is one the builders below make
// from hex or base32 alone (smbios, pve-vmgen, disk-wwn, disk-eui,
// docker-ctr): its value holds only [0-9a-z-], under 40 bytes, in groups
// shorter than 24, so no URL, userinfo, named secret, bearer, PEM,
// base64 or hex-run shape fits it and the redaction scan is skipped
// (FuzzCheckClaim checks the agreement with Batch, which still scans).
func builtUID(v string) bool {
	typ, val, _ := strings.Cut(v, ":")
	switch typ {
	case UIDSMBIOS, UIDVMGen, UIDDiskWWN, UIDDiskEUI, UIDDockerCtr:
	default:
		return false
	}
	// Every byte of the value is in redact's base64 class, '-' included:
	// 40 or more of them is a base64 shape.
	if len(val) >= 40 {
		return false
	}
	run := 0
	for i := 0; i < len(val); i++ {
		c := val[i]
		switch {
		case c == '-':
			run = 0
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z':
			run++
			if run >= 24 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// addrBytes reports whether s holds only hex digits, '.' and ':'.
func addrBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// hexRun is the graph's universal hex-run rule.
var hexRun = regexp.MustCompile(`[0-9A-Fa-f]{24,}`)

// SecretLike reports whether a value looks like a secret to the graph: a
// run of 24 or more hex digits, or anything redact.Text masks.
func SecretLike(v string) bool { return hexRun.MatchString(v) || redact.Text(v) != v }

// uidFillers are the graph's filler uid values.
var uidFillers = []string{
	"to be filled by o.e.m.", "default string", "not specified", "not applicable", "none", "n/a", "na",
	"unknown", "system serial number", "chassis serial number", "0123456789", "123456789", "serial",
}

// checkUID mirrors the graph's uid normaliser: `<type>:<value>`, type
// [a-z0-9-]{1,16}, value printable ASCII, 1 to 128 bytes, no edge space,
// lower-cased, not a filler, not all zeros or all f's.
func checkUID(v string) (string, bool) {
	typ, val, ok := strings.Cut(v, ":")
	if !ok || !validWord(typ, 16) || len(val) < 1 || len(val) > 128 || strings.TrimSpace(val) != val {
		return "", false
	}
	b := []byte(val)
	for i, ch := range b {
		if ch < 0x20 || ch > 0x7e {
			return "", false
		}
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + ('a' - 'A')
		}
	}
	val = string(b)
	for _, f := range uidFillers {
		if val == f {
			return "", false
		}
	}
	digits := strings.Map(func(r rune) rune {
		if r == '-' || r == ':' || r == ' ' || r == '.' {
			return -1
		}
		return r
	}, val)
	if digits == "" || strings.Trim(digits, "0") == "" || strings.Trim(digits, "f") == "" {
		return "", false
	}
	return typ + ":" + val, true
}

// validWord is [a-z0-9-]{1,max}.
func validWord(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// checkShare mirrors the graph's share normaliser.
func checkShare(v string) (string, bool) {
	proto, rest, ok := strings.Cut(v, ":")
	if !ok || (proto != "nfs" && proto != "smb") {
		return "", false
	}
	var host, path string
	if strings.HasPrefix(rest, "[") {
		i := strings.IndexByte(rest, ']')
		if i < 0 || i+1 >= len(rest) || rest[i+1] != ':' {
			return "", false
		}
		a, err := netip.ParseAddr(rest[1:i])
		if err != nil || !a.Is6() {
			return "", false
		}
		h, err := contract.NormIP(rest[1:i])
		if err != nil {
			return "", false
		}
		host, path = "["+h+"]", rest[i+2:]
	} else {
		h, p, ok := strings.Cut(rest, ":")
		if !ok {
			return "", false
		}
		h, ok = ShareHost(h)
		if !ok {
			return "", false
		}
		host, path = h, p
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	if len(path) < 1 || len(path) > 256 || path[0] != '/' {
		return "", false
	}
	if c, _ := contract.Clean(path); c != path || strings.ContainsAny(path, " \t") {
		return "", false
	}
	if path != "/" {
		for _, seg := range strings.Split(path[1:], "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", false
			}
		}
	}
	return proto + ":" + host + ":" + path, true
}

// ShareHost returns the canonical host of a share or endpoint: an IP, a
// name with a dot, or one label. An IPv6 host comes back bare (the caller
// brackets it).
func ShareHost(h string) (string, bool) {
	var out string
	var err error
	switch {
	case isIP(h):
		out, err = contract.NormIP(h)
	case strings.IndexByte(h, '.') >= 0:
		out, err = contract.NormFQDN(h)
	default:
		out, err = contract.NormHostname(h)
	}
	return out, err == nil
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// ShareClaim builds the share claim of an NFS or SMB target (design 10.1,
// 8.2.4): `nfs:<host>:<export>` or `smb:<host>:/<share>`, canonical, and
// the share facet's native key `<proto>/<host><path>`. ok is false when the
// target does not normalise, looks like a secret, or its native would pass
// MaxShareNative; the caller then marks the referring relation unread.
func ShareClaim(proto, server, path string) (claim, native string, ok bool) {
	if proto != NativeNFS && proto != NativeSMB {
		return "", "", false
	}
	if proto == NativeSMB && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	h := server
	if a, err := netip.ParseAddr(server); err == nil && a.Is6() {
		h = "[" + server + "]"
	}
	c, ok := CheckClaim(graph.ClassShare, proto+":"+h+":"+path)
	if !ok {
		return "", "", false
	}
	_, rest, _ := strings.Cut(c, ":")
	var host, p string
	if strings.HasPrefix(rest, "[") {
		i := strings.IndexByte(rest, ']')
		host, p = rest[:i+1], rest[i+2:]
	} else {
		host, p, _ = strings.Cut(rest, ":")
	}
	native = proto + "/" + host + p
	if len(native)-len(proto)-1 > MaxShareNative || strings.IndexByte(native, '#') >= 0 {
		return "", "", false
	}
	return c, native, true
}

// uid types (the part before ':' of a strong uid value).
const (
	UIDSMBIOS       = "smbios"
	UIDVMGen        = "pve-vmgen"
	UIDCT           = "pve-ct"
	UIDDiskWWN      = "disk-wwn"
	UIDDiskEUI      = "disk-eui"
	UIDDiskSerial   = "disk-serial"
	UIDDockerEngine = "docker-engine"
	UIDDockerCtr    = "docker-ctr"
)

// GroupHexFields are the only fields whose values pass through
// graph.GroupHex (A1G-18 residual: hardware identifiers the source's admin
// cannot type freely). TestGroupHexFields pins the list.
var GroupHexFields = []string{FieldSMBIOS, FieldVMGen, FieldDisk}

// SMBIOSUID returns the founding uid of a QEMU guest's smbios1 uuid, its
// hex regrouped 8-4-4-4-12.
func SMBIOSUID(raw string) (string, bool) { return hexUID(UIDSMBIOS, raw, 32) }

// VMGenUID returns the founding uid of a QEMU guest's vmgenid.
func VMGenUID(raw string) (string, bool) { return hexUID(UIDVMGen, raw, 32) }

// hexUID regroups a hex identifier of exactly digits hex digits and checks
// the uid.
func hexUID(typ, raw string, digits int) (string, bool) {
	g, ok := graph.GroupHex(raw)
	if !ok || strings.Count(g, "-") != 4 || len(g)-4 != digits {
		return "", false
	}
	return CheckClaim(graph.ClassUID, typ+":"+g)
}

// CTUID returns the founding uid of an LXC guest: `pve-ct:<net0 hwaddr>`,
// with `/c<ctime>` when the config carries a creation time (design 10.1).
func CTUID(mac string, ctime int64) (string, bool) {
	m, err := contract.NormMAC(mac)
	if err != nil {
		return "", false
	}
	v := UIDCT + ":" + m
	if ctime > 0 {
		v += "/c" + strconv.FormatInt(ctime, 10)
	}
	return CheckClaim(graph.ClassUID, v)
}

// DiskUID returns a node disk's founding uid by a fixed preference: an
// EUI-64 or NGUID WWN (`eui.`, `nvme.`) as disk-eui, another WWN as
// disk-wwn, both regrouped; else the serial, regrouped only when it is all
// hex and 16 digits or longer, else as written. refused says a serial was
// present but would not pass the claim rules (counted
// disk-serial-refused).
func DiskUID(wwn, serial string) (uid string, refused bool) {
	w := strings.TrimSpace(wwn)
	lw := strings.ToLower(w)
	if w != "" && lw != "unknown" {
		typ := UIDDiskWWN
		if strings.HasPrefix(lw, "eui.") || strings.HasPrefix(lw, "nvme.") {
			typ = UIDDiskEUI
		}
		if g, ok := graph.GroupHex(w); ok {
			if v, ok := CheckClaim(graph.ClassUID, typ+":"+g); ok {
				return v, false
			}
		}
	}
	s := serial
	if s == "" {
		return "", false
	}
	if allHex(s) && len(s) >= 16 {
		if g, ok := graph.GroupHex(s); ok {
			s = g
		}
	}
	if v, ok := CheckClaim(graph.ClassUID, UIDDiskSerial+":"+s); ok {
		return v, false
	}
	return "", true
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

// EngineUID returns the canonical engine uid `docker-engine:<ID>` (a UUID
// or the older colon form, both separated), or ok false for an ID that does
// not pass the claim rules.
func EngineUID(id string) (string, bool) {
	return CheckClaim(graph.ClassUID, UIDDockerEngine+":"+id)
}

// ctrEnc is base32 without padding, lower-cased in CtrUID.
var ctrEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// CtrUID returns a container's uid from its engine uid and name (design
// 10.2): `docker-ctr:` and the first 26 base32 characters of
// SHA-256(engine uid || 0 || name), lower-cased and split 13-13 so that no
// hex run can form. The same name on the same engine keeps it across
// recreates (design 16.3); hostile names never reach the claim scanner.
func CtrUID(engineUID, name string) (string, bool) {
	if engineUID == "" || name == "" {
		return "", false
	}
	h := sha256.New()
	h.Write([]byte(engineUID))
	h.Write([]byte{0})
	h.Write([]byte(name))
	s := strings.ToLower(ctrEnc.EncodeToString(h.Sum(nil)))[:26]
	// The form is fixed (base32 in two runs of 13): it always passes the
	// claim rules (FuzzCtrUID), and the Emitter checks it again.
	return UIDDockerCtr + ":" + s[:13] + "-" + s[13:], true
}
