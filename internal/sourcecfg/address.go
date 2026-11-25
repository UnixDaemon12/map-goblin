package sourcecfg

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Address schemes.
const (
	SchemeHTTPS = "https"
	SchemeHTTP  = "http"
	SchemeSSH   = "ssh"
	SchemeUnix  = "unix"
)

// Address limits.
const (
	maxAddress  = 2048
	maxHost     = 253
	maxUnixPath = 107 // sun_path on Linux, less the terminator
	maxEnvPath  = 1024
)

// ErrAddressChanged is what Dial returns when the address or pin it is
// asked to dial is not the one the secrets are bound to (A2 design 6.5).
var ErrAddressChanged = errors.New("the address or pin changed since these secrets were bound")

// Address is a source's network address. Its URL is unexported: String,
// GoString, Format, MarshalJSON, MarshalText and LogValue give Display,
// which is the scheme, host and explicit port only ("unix socket" for a
// socket), never a path. The dial form comes only from Dial, after the
// binding check (A2 design 6.4). The zero Address is no address.
type Address struct{ a *addr }

type addr struct {
	scheme string
	host   string // canonical: lower-case, no trailing dot, IPv6 unbracketed
	port   int    // explicit; 0 for unix
	// p is the unix socket path, or an environment source's URL path, or
	// nil. It sits behind a pointer so that fmt, printing an Address held
	// in an unexported field with a verb it rejects, shows an address
	// rather than the path.
	p *string
}

// path is the socket or URL path ("" for none).
func (a *addr) path() string {
	if a == nil || a.p == nil {
		return ""
	}
	return *a.p
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ParseAddress parses an address typed in the Sources page: https, http or
// ssh with a host and optional port, or unix with an absolute socket path.
// No user, query, fragment or path (a lone "/" counts as none); the host is
// ASCII (IDNA hosts in their xn-- form), lower-cased, without a trailing
// dot; an IP literal is kept in its canonical form. A port left out is
// filled in by the type's rules when the source is validated. Errors are
// fixed sentences that never repeat the input.
func ParseAddress(raw string) (Address, error) { return parseAddress(raw, false) }

// parseEnvAddress is ParseAddress allowing a path, for the environment
// source (vault.ValidURL allows one there). The path is used to dial and
// never shown.
func parseEnvAddress(raw string) (Address, error) { return parseAddress(raw, true) }

func parseAddress(raw string, allowPath bool) (Address, error) {
	bad := func(why string) (Address, error) { return Address{}, invalid("the address " + why) }
	if raw == "" {
		return bad("is empty")
	}
	if len(raw) > maxAddress {
		return bad("is longer than 2048 characters")
	}
	for i := range len(raw) {
		if c := raw[i]; c <= ' ' || c > '~' || c == '\\' {
			return bad("must be plain ASCII without spaces")
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return bad("must not have a query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return bad("is not a URL")
	}
	if u.User != nil {
		return bad("must not hold a user name or password")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return bad("must not have a query or fragment")
	}
	switch u.Scheme {
	case SchemeUnix:
		p := u.Path
		if u.Host != "" || u.RawPath != "" || !validSocketPath(p) {
			return bad("must be unix:// and an absolute socket path of at most 107 characters")
		}
		return Address{&addr{scheme: SchemeUnix, p: strp(p)}}, nil
	case SchemeHTTPS, SchemeHTTP, SchemeSSH:
	default:
		return bad("must start with https://, http://, ssh:// or unix://")
	}
	host, ok := canonicalHost(u.Hostname(), u.Host)
	if !ok {
		return bad("must have a valid host name or IP address")
	}
	port := 0
	if p := u.Port(); p != "" {
		if port, ok = parsePort(p); !ok {
			return bad("has an invalid port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return bad("has an invalid port")
	}
	p := u.EscapedPath()
	switch {
	case p == "" || p == "/":
		p = ""
	case !allowPath || u.Scheme == SchemeSSH:
		return bad("must not have a path")
	case len(p) > maxEnvPath || !strings.HasPrefix(p, "/"):
		return bad("has an invalid path")
	}
	return Address{&addr{scheme: u.Scheme, host: host, port: port, p: strp(p)}}, nil
}

// canonicalHost checks and canonicalises a host. hostport is u.Host, to
// tell a bracketed IPv6 literal from a bare one.
func canonicalHost(h, hostport string) (string, bool) {
	if h == "" || strings.Contains(hostport, "%") {
		return "", false
	}
	if strings.HasPrefix(hostport, "[") {
		ip, err := netip.ParseAddr(h)
		if err != nil || !ip.Is6() || ip.Zone() != "" || ip.Is4In6() {
			return "", false
		}
		return ip.String(), true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if !ip.Is4() {
			return "", false // a bare IPv6 literal: url.Parse splits it oddly
		}
		return ip.String(), true
	}
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHost {
		return "", false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	if numericLabel(last) {
		// The last label looks like a number in some base, and the host is
		// not a canonical dotted-decimal IPv4 address (that parsed above):
		// an inet_aton or WHATWG form such as 127.1, 0x7f.0.0.0x1, 1.0x7f,
		// 0x7f000001 or 012.0.0.1, which resolvers read as an address.
		return "", false
	}
	return h, true
}

// numericLabel reports whether a lower-cased label could be read as a
// number in any base: it starts with a digit and holds only hex digits and
// 'x'. That covers decimal, octal (leading 0) and hex (0x) numbers and
// their near misses; no top-level domain starts with a digit.
func numericLabel(l string) bool {
	if l == "" || l[0] < '0' || l[0] > '9' {
		return false
	}
	for i := range len(l) {
		if c := l[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == 'x') {
			return false
		}
	}
	return true
}

func parsePort(p string) (int, bool) {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

func validSocketPath(p string) bool {
	if len(p) < 2 || len(p) > maxUnixPath || p[0] != '/' || path.Clean(p) != p {
		return false
	}
	for i := range len(p) {
		if c := p[i]; c <= ' ' || c > '~' || c == '%' {
			return false
		}
	}
	return true
}

// IsZero reports whether a is no address.
func (a Address) IsZero() bool { return a.a == nil }

// Scheme is the address's scheme ("" for none).
func (a Address) Scheme() string {
	if a.a == nil {
		return ""
	}
	return a.a.scheme
}

// Host is the canonical host ("" for unix or none). A host is not secret.
func (a Address) Host() string {
	if a.a == nil {
		return ""
	}
	return a.a.host
}

// Port is the explicit port (0 for unix, none, or not yet defaulted).
func (a Address) Port() int {
	if a.a == nil {
		return 0
	}
	return a.a.port
}

// Display is the address as pages, logs and metrics show it: scheme://host:port
// with the port explicit, "unix socket" for a socket, "no address" for none.
// Never a path, user, query or socket path (A2 design 6.4).
func (a Address) Display() string {
	switch {
	case a.a == nil:
		return "no address"
	case a.a.scheme == SchemeUnix:
		return "unix socket"
	case a.a.port == 0:
		return a.a.scheme + "://" + bracket(a.a.host)
	}
	return a.a.scheme + "://" + net.JoinHostPort(a.a.host, strconv.Itoa(a.a.port))
}

func bracket(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

// String gives Display.
func (a Address) String() string { return a.Display() }

// GoString gives Display.
func (a Address) GoString() string { return a.Display() }

// Format gives Display for every verb and flag.
func (a Address) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.Display()) }

// MarshalJSON gives Display as a JSON string.
func (a Address) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(a.Display())), nil }

// MarshalText gives Display.
func (a Address) MarshalText() ([]byte, error) { return []byte(a.Display()), nil }

// LogValue gives Display to log/slog.
func (a Address) LogValue() slog.Value { return slog.StringValue(a.Display()) }

// Same reports whether a and b are the same canonical address.
func (a Address) Same(b Address) bool {
	if a.a == nil || b.a == nil {
		return false
	}
	return a.canonical() == b.canonical()
}

// canonical is the form the binding and the sealing bind to: scheme, host,
// explicit port and path. It can hold an environment source's path, so it
// never leaves this package except hashed or inside sealed data.
func (a Address) canonical() string {
	switch {
	case a.a == nil:
		return ""
	case a.a.scheme == SchemeUnix:
		return "unix://" + a.a.path()
	}
	return a.a.scheme + "://" + net.JoinHostPort(a.a.host, strconv.Itoa(a.a.port)) + a.a.path()
}

// withPort returns a copy with port p when none was given.
func (a Address) withPort(p int) Address {
	if a.a == nil || a.a.port != 0 || a.a.scheme == SchemeUnix {
		return a
	}
	c := *a.a
	c.port = p
	return Address{&c}
}

// pathSegments are an environment address's path segments (unescaped and
// as written) of at least 8 bytes, for the scrubber (A2 design 7.1).
func (a Address) pathSegments() []string {
	if a.a == nil || a.a.scheme == SchemeUnix || a.a.path() == "" {
		return nil
	}
	var out []string
	add := func(s string) {
		if len(s) >= 8 && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for seg := range strings.SplitSeq(a.a.path(), "/") {
		parts := append([]string{seg}, strings.FieldsFunc(seg, func(r rune) bool { return r == ';' || r == '=' || r == ',' })...)
		for _, part := range parts {
			add(part)
			if u, err := url.PathUnescape(part); err == nil {
				add(u)
			}
		}
	}
	return out
}

// ScrubAddressForms are the parts of an address that could be secret, for
// the scrubber: each path segment of 8 bytes or more of an environment
// source's URL (A2 design 7.1). They go to the scrubber only.
func ScrubAddressForms(a Address) []string { return a.pathSegments() }

// Binding is SHA-256 over the canonical address and the pin a set of
// secrets may be sent to.
type Binding [sha256.Size]byte

// IsZero reports whether b is the zero binding (bound to nothing).
func (b Binding) IsZero() bool { return b == Binding{} }

// Bind is the binding of address a and pin: SHA-256 of the framed label,
// canonical address and pin. The zero Address binds to the zero Binding,
// which Dial refuses.
func Bind(a Address, pin string) Binding {
	if a.a == nil {
		return Binding{}
	}
	h := sha256.New()
	for _, f := range []string{"atlas source binding v1", a.canonical(), pin} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	var b Binding
	h.Sum(b[:0])
	return b
}

// Target is the dial form of an address, which only Dial gives. Its String
// is Display; a transport reads the parts it needs and nothing prints them.
type Target struct{ a Address }

// Dial checks that b is the binding of a and pin, and only then gives the
// dial form (A2 design 6.5: each transport constructor calls it before it
// dials, and returns ErrAddressChanged). The comparison is constant time.
func Dial(a Address, pin string, b Binding) (Target, error) {
	want := Bind(a, pin)
	if a.a == nil || b.IsZero() || subtle.ConstantTimeCompare(want[:], b[:]) != 1 {
		return Target{}, ErrAddressChanged
	}
	return Target{a}, nil
}

// URL is the full dial URL: scheme://host:port[path], or unix:///path.
func (t Target) URL() string { return t.a.canonical() }

// Scheme is the scheme.
func (t Target) Scheme() string { return t.a.Scheme() }

// HostPort is host:port for https, http and ssh ("" for unix).
func (t Target) HostPort() string {
	if t.a.a == nil || t.a.a.scheme == SchemeUnix {
		return ""
	}
	return net.JoinHostPort(t.a.a.host, strconv.Itoa(t.a.a.port))
}

// SocketPath is the socket path for unix ("" otherwise).
func (t Target) SocketPath() string {
	if t.a.a == nil || t.a.a.scheme != SchemeUnix {
		return ""
	}
	return t.a.a.path()
}

// String gives the address's Display.
func (t Target) String() string { return t.a.Display() }

// GoString gives the address's Display.
func (t Target) GoString() string { return t.a.Display() }

// Format gives the address's Display.
func (t Target) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.a.Display()) }

// DisplayURL shows any stored URL as scheme://host:port only (the vault
// rule, A2 design 6.4), for a legacy vault value or an environment setting
// shown on a page. Anything it cannot read shows as "an address".
func DisplayURL(raw string) string {
	a, err := parseEnvAddress(raw)
	if err != nil {
		return "an address"
	}
	if a.a.port == 0 {
		switch a.a.scheme {
		case SchemeHTTPS:
			a = a.withPort(443)
		case SchemeHTTP:
			a = a.withPort(80)
		case SchemeSSH:
			a = a.withPort(22)
		}
	}
	return a.Display()
}
