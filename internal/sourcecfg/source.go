// Package sourcecfg keeps Atlas's source configuration (A2 design 6 and 7):
// the sealed source document (<data>/sources.sealed), each source's
// address, pin and settings, and its secrets, each sealed on its own and
// bound to its address and pin.
//
// What is protected:
//   - the whole document is one AES-256-GCM record under the master key's
//     sources subkey; any change to it is detected and the file refused,
//     never overwritten;
//   - each secret is sealed again on its own, with additional data that
//     binds it to its source number, type, transport, canonical address,
//     pin and name: after an address or pin change it does not open until
//     the save path re-binds it (with the admin's password) or a new value
//     is typed;
//   - a transport dials only through Dial, which refuses any address or pin
//     the secrets are not bound to (ErrAddressChanged);
//   - Secret, Secrets and Address never print a secret or a path: a secret
//     prints as [hidden], an address as scheme://host:port;
//   - errors are fixed sentences: they never hold a secret, an address's
//     path or the input that was refused.
//
// What is not protected:
//   - anyone holding both the master key and sources.sealed, or Atlas's
//     memory, can read every secret;
//   - an older sources.sealed sealed with the same key is accepted (no
//     rollback protection);
//   - two Atlas processes sharing one data folder can lose each other's
//     changes.
package sourcecfg

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"golang.org/x/crypto/ssh"
)

// Source types and transports (A2 design 6.2, 6.3).
const (
	TypeProxmox = "proxmox"
	TypeDocker  = "docker"

	TransportAPI      = "api"      // proxmox
	TransportSSH      = "ssh"      // docker: locked-down SSH key (the default for other hosts, 16.1)
	TransportProxy    = "proxy"    // docker: read-only socket proxy (unix or https)
	TransportExporter = "exporter" // docker: the exporter container (allowed, 16.1)
)

// Origins.
const (
	OriginUI  = "ui"
	OriginEnv = "env"
)

// Default ports filled in when an address gives none.
const (
	ProxmoxPort = 8006
	SSHPort     = 22
)

// Interval bounds in seconds; 0 means the type default. They match
// collect.MinInterval and collect.MaxInterval; collect imports this
// package, so the values are repeated here and lane L5 pins them.
const (
	MinIntervalSeconds = 60
	MaxIntervalSeconds = 3600
)

// Field limits.
const (
	maxLabel    = 64
	maxPEM      = 32 << 10
	maxScopeN   = 1 << 20
	maxNodeName = 63
	maxIdentity = 253
	maxMembers  = 1024
	maxUser     = 32
)

// ErrInvalid is matched (errors.Is) by every validation error. Messages
// name the field and never repeat the value.
var ErrInvalid = errors.New("invalid source setting")

type cfgError struct {
	kind error
	msg  string
}

func (e *cfgError) Error() string { return e.msg }
func (e *cfgError) Unwrap() error { return e.kind }

func invalid(msg string) error { return &cfgError{ErrInvalid, msg} }

// Identity binds a source to the system it first read (A2 design 9.6):
// for Proxmox the cluster name (the node name when standalone) and the
// sorted node set; for Docker the engine ID, with no members. It mirrors
// collect.Identity (collect imports this package).
type Identity struct {
	Name    string
	Members []string
}

// IsZero reports whether no identity is recorded.
func (id Identity) IsZero() bool { return id.Name == "" && len(id.Members) == 0 }

// Spec is what a Sources page form, or the environment, says about a
// source: everything but its number, origin, identity and secrets.
type Spec struct {
	Type      string // TypeProxmox | TypeDocker
	Transport string // proxmox: TransportAPI; docker: TransportSSH | TransportProxy | TransportExporter
	Label     string // admin text, at most 64 bytes, unchanged by contract.Clean
	Enabled   bool
	Interval  int // seconds; 0 = type default; else 60..3600

	Addr Address // ParseAddress of the form's address
	Pin  string  // TLS leaf SHA-256, or SSH host key / fingerprint; canonicalised by Validate
	// User is the Proxmox token ID (user@realm!name) or the SSH user.
	User string
	// SSHFrom is the optional from= address or prefix for the SSH
	// authorized_keys line (opt-in, 16.3).
	SSHFrom string
	// CAPEM and CertPEM are the proxy's CA and client certificate (PEM).
	CAPEM, CertPEM string
	// AllowBroad is the admin's password-confirmed override for a
	// read-broad proxy (16.3).
	AllowBroad bool
	// AllowPlainHTTP lets a proxy address be http:// to a single-label
	// Compose service name (A2 design 6.3).
	AllowPlainHTTP bool
}

// Source is one configured source as the registry keeps it. Its secrets
// stay sealed inside; HasSecret says which are set.
type Source struct {
	ID      string // "<type>-<n>": the only identifier pages, logs and metrics use
	N       int    // the source's own number, 1..1<<20, never reused within its type
	Origin  string // OriginUI | OriginEnv
	Removed bool   // removal committed; kept so N stays retired
	// Retained marks a removal written by a version that keeps the
	// source's node reservations on its removed record. A removed Proxmox
	// record without it and without nodes is legacy: its mappings were
	// dropped, so it reserves the whole cap until purge.
	Retained bool
	Identity Identity
	// NodeScopes maps each Proxmox node name to its own scope number
	// (lead decision 17.1: one scope per node), allocated from the same
	// per-type counter as N, never reused.
	NodeScopes map[string]int
	Spec

	sealed map[string]sealedSecret
}

// LegacyRemoved reports a removed Proxmox record written before removed
// records kept their node reservations.
func (s Source) LegacyRemoved() bool {
	return s.Removed && s.Type == TypeProxmox && !s.Retained && len(s.NodeScopes) == 0
}

// HasSecret reports whether the named secret is set.
func (s Source) HasSecret(name string) bool {
	_, ok := s.sealed[name]
	return ok
}

// SecretNames lists the secrets set, sorted.
func (s Source) SecretNames() []string {
	out := make([]string, 0, len(s.sealed))
	for n := range s.sealed {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// clone deep-copies s.
func (s Source) clone() Source {
	c := s
	c.Identity.Members = slices.Clone(s.Identity.Members)
	if s.NodeScopes != nil {
		c.NodeScopes = make(map[string]int, len(s.NodeScopes))
		for k, v := range s.NodeScopes {
			c.NodeScopes[k] = v
		}
	}
	if s.sealed != nil {
		c.sealed = make(map[string]sealedSecret, len(s.sealed))
		for k, v := range s.sealed {
			c.sealed[k] = v.clone()
		}
	}
	return c
}

// View is what a page may show of a source: no secret and no path, only
// whether each secret is set.
type View struct {
	ID, Type, Transport, Label, Origin string
	Enabled, Removed, AllowBroad       bool
	Interval                           int
	Address                            string // Display
	Pin, User, SSHFrom                 string
	HasCA, HasCert                     bool
	Secrets                            map[string]bool // every secret the transport takes: set or not
	Identity                           Identity
	ManagedByEnv                       bool
}

// View returns what a page may show of s.
func (s Source) View() View {
	v := View{ID: s.ID, Type: s.Type, Transport: s.Transport, Label: s.Label, Origin: s.Origin,
		Enabled: s.Enabled, Removed: s.Removed, AllowBroad: s.AllowBroad, Interval: s.Interval,
		Address: s.Addr.Display(), Pin: s.Pin, User: s.User, SSHFrom: s.SSHFrom,
		HasCA: s.CAPEM != "", HasCert: s.CertPEM != "", Secrets: map[string]bool{},
		Identity:     Identity{Name: s.Identity.Name, Members: slices.Clone(s.Identity.Members)},
		ManagedByEnv: s.Origin == OriginEnv}
	for _, n := range secretNames(s.Type, s.Transport) {
		v.Secrets[n] = s.HasSecret(n)
	}
	return v
}

// Validate checks a spec against the per-type rules of A2 design 6.3 and
// returns it canonicalised: the address with its explicit port, the pin
// in its canonical form, PEM text trimmed. Errors match ErrInvalid, name
// the field and never hold its value.
func Validate(sp Spec) (Spec, error) { return validate(sp, false) }

func validate(sp Spec, env bool) (Spec, error) {
	if err := checkLabel(sp.Label); err != nil {
		return Spec{}, err
	}
	if sp.Interval != 0 && (sp.Interval < MinIntervalSeconds || sp.Interval > MaxIntervalSeconds) {
		return Spec{}, invalid("the interval must be from 60 to 3600 seconds, or 0 for the default")
	}
	if sp.Addr.IsZero() {
		return Spec{}, invalid("the address is not set")
	}
	if !env && sp.Addr.a.path() != "" && sp.Addr.a.scheme != SchemeUnix {
		return Spec{}, invalid("the address must not have a path")
	}
	var err error
	switch sp.Type {
	case TypeProxmox:
		err = validateProxmox(&sp)
	case TypeDocker:
		err = validateDocker(&sp)
	default:
		return Spec{}, invalid("the source type must be proxmox or docker")
	}
	if err != nil {
		return Spec{}, err
	}
	return sp, nil
}

func checkLabel(l string) error {
	if len(l) > maxLabel {
		return invalid("the label is longer than 64 bytes")
	}
	if c, f := contract.Clean(l); c != l || f&contract.CleanInvalid != 0 {
		return invalid("the label must be plain one-line text")
	}
	return nil
}

func validateProxmox(sp *Spec) error {
	if sp.Transport != TransportAPI {
		return invalid("a Proxmox source uses the API transport")
	}
	if sp.Addr.Scheme() != SchemeHTTPS {
		return invalid("a Proxmox address must be https://host[:port]")
	}
	sp.Addr = sp.Addr.withPort(ProxmoxPort)
	if !ValidTokenID(sp.User) {
		return invalid("the token ID must be user@realm!name")
	}
	pin, ok := canonicalTLSPin(sp.Pin)
	if !ok {
		return invalid("the certificate fingerprint must be the SHA-256 of the server's certificate, 64 hex digits (colons allowed)")
	}
	sp.Pin = pin
	if sp.SSHFrom != "" || sp.CAPEM != "" || sp.CertPEM != "" || sp.AllowBroad || sp.AllowPlainHTTP {
		return invalid("a Proxmox source takes only an address, token ID and fingerprint")
	}
	return nil
}

func validateDocker(sp *Spec) error {
	switch sp.Transport {
	case TransportSSH:
		if sp.Addr.Scheme() != SchemeSSH {
			return invalid("an SSH address must be ssh://host[:port]")
		}
		sp.Addr = sp.Addr.withPort(SSHPort)
		if !validSSHUser(sp.User) {
			return invalid("the SSH user must be a plain user name of at most 32 characters")
		}
		pin, ok := canonicalHostKey(sp.Pin)
		if !ok {
			return invalid("the host key must be the host's public key line or its SHA256: fingerprint")
		}
		sp.Pin = pin
		if sp.SSHFrom != "" {
			from, ok := canonicalFrom(sp.SSHFrom)
			if !ok {
				return invalid("the from address must be one IP address or prefix")
			}
			sp.SSHFrom = from
		}
		if sp.CAPEM != "" || sp.CertPEM != "" || sp.AllowBroad || sp.AllowPlainHTTP {
			return invalid("an SSH source takes only an address, user, host key and optional from address")
		}
	case TransportProxy:
		switch sp.Addr.Scheme() {
		case SchemeUnix:
			if sp.Pin != "" || sp.CAPEM != "" || sp.CertPEM != "" || sp.AllowPlainHTTP {
				return invalid("a socket proxy takes no fingerprint, certificates or plain HTTP")
			}
		case SchemeHTTP:
			if !sp.AllowPlainHTTP || !singleLabel(sp.Addr.Host()) {
				return invalid("a plain http:// proxy is allowed only to a single-label Compose service name, with plain HTTP allowed")
			}
			if sp.Addr.Port() == 0 {
				return invalid("a proxy address needs its port")
			}
			if sp.Pin != "" || sp.CAPEM != "" || sp.CertPEM != "" {
				return invalid("a plain HTTP proxy takes no fingerprint or certificates")
			}
		case SchemeHTTPS:
			if sp.AllowPlainHTTP {
				return invalid("plain HTTP applies only to an http:// proxy")
			}
			if sp.Addr.Port() == 0 {
				return invalid("a proxy address needs its port")
			}
			pin, ok := canonicalTLSPin(sp.Pin)
			if !ok {
				return invalid("the certificate fingerprint must be the SHA-256 of the proxy's certificate, 64 hex digits (colons allowed)")
			}
			sp.Pin = pin
			// The pin replaces chain verification (engine.Config takes a
			// fingerprint or a CA, never both), so a CA beside the
			// required pin is refused rather than silently ignored.
			if sp.CAPEM != "" {
				return invalid("a proxy with a fingerprint takes no CA certificate")
			}
			if sp.CertPEM != "" {
				c, ok := canonicalCertPEM(sp.CertPEM, 1)
				if !ok {
					return invalid("the client certificate must be one PEM certificate")
				}
				sp.CertPEM = c
			}
		default:
			return invalid("a proxy address must be unix:///path, https://host:port, or http://name:port")
		}
		if sp.User != "" || sp.SSHFrom != "" {
			return invalid("a proxy source takes no user or from address")
		}
	case TransportExporter:
		if sp.Addr.Scheme() != SchemeHTTPS || sp.Addr.Port() == 0 {
			return invalid("an exporter address must be https://host:port")
		}
		pin, ok := canonicalTLSPin(sp.Pin)
		if !ok {
			return invalid("the certificate fingerprint must be the SHA-256 of the exporter's certificate, 64 hex digits (colons allowed)")
		}
		sp.Pin = pin
		if sp.User != "" || sp.SSHFrom != "" || sp.CAPEM != "" || sp.CertPEM != "" || sp.AllowBroad || sp.AllowPlainHTTP {
			return invalid("an exporter source takes only an address and fingerprint")
		}
	default:
		return invalid("a Docker source uses the ssh, proxy or exporter transport")
	}
	if sp.AllowBroad && sp.Transport != TransportProxy {
		return invalid("the broad-proxy override applies only to a proxy")
	}
	return nil
}

// ValidTokenID reports whether id is a Proxmox API token ID,
// user@realm!name: user and realm [A-Za-z0-9._-], name starting with a
// letter, at most 128 bytes in all.
func ValidTokenID(id string) bool {
	if len(id) > 128 {
		return false
	}
	user, rest, ok := strings.Cut(id, "@")
	if !ok {
		return false
	}
	realm, name, ok := strings.Cut(rest, "!")
	if !ok || user == "" || realm == "" || name == "" || len(user) > 64 || len(realm) > 32 || len(name) > 64 {
		return false
	}
	word := func(s string) bool {
		for i := range len(s) {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
		return true
	}
	first := name[0]
	return word(user) && word(realm) && word(name) && (first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z')
}

func validSSHUser(u string) bool {
	if u == "" || len(u) > maxUser {
		return false
	}
	if c := u[0]; !(c >= 'a' && c <= 'z' || c == '_') {
		return false
	}
	for i := range len(u) {
		c := u[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func singleLabel(h string) bool {
	if h == "" || strings.Contains(h, ".") || strings.Contains(h, ":") {
		return false
	}
	_, err := netip.ParseAddr(h)
	return err != nil
}

// canonicalTLSPin gives 64 lower-case hex digits for a SHA-256 written in
// hex with optional colons.
func canonicalTLSPin(p string) (string, bool) {
	if len(p) > 95 {
		return "", false
	}
	h := strings.ToLower(strings.ReplaceAll(p, ":", ""))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return "", false
	}
	return h, true
}

// canonicalHostKey accepts what dockerssh accepts and gives one canonical
// form: "SHA256:<b64>" for a bare fingerprint; "<bits> SHA256:<b64>
// (<TYPE>)" for ssh-keygen -lf output (the comment dropped); "<type>
// <base64>" for a public key line (the comment dropped; certificates
// refused).
func canonicalHostKey(p string) (string, bool) {
	if len(p) > 16<<10 {
		return "", false
	}
	for i := range len(p) {
		if c := p[i]; (c < ' ' || c > '~') && c != '\t' {
			return "", false
		}
	}
	f := strings.Fields(p)
	fp := func(s string) bool {
		b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
		return strings.HasPrefix(s, "SHA256:") && err == nil && len(b) == sha256.Size
	}
	switch {
	case len(f) == 1 && fp(f[0]):
		return f[0], true
	case len(f) >= 3 && fp(f[1]):
		if _, err := strconv.ParseUint(f[0], 10, 16); err != nil {
			return "", false
		}
		switch t := f[len(f)-1]; t {
		case "(ED25519)", "(ECDSA)", "(RSA)":
			return f[0] + " " + f[1] + " " + t, true
		}
		return "", false
	case len(f) >= 2:
		raw, err := base64.StdEncoding.Strict().DecodeString(f[1])
		if err != nil {
			return "", false
		}
		pub, err := ssh.ParsePublicKey(raw)
		if err != nil || pub.Type() != f[0] {
			return "", false
		}
		if _, cert := pub.(*ssh.Certificate); cert {
			return "", false
		}
		switch pub.Type() {
		case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA:
		default:
			return "", false
		}
		return f[0] + " " + base64.StdEncoding.EncodeToString(pub.Marshal()), true
	}
	return "", false
}

func canonicalFrom(s string) (string, bool) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return ip.String(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Zone() == "" && p == p.Masked() {
		return p.String(), true
	}
	return "", false
}

// canonicalCertPEM accepts 1..maxCerts CERTIFICATE blocks that parse, with
// only white space around them, and re-encodes them.
func canonicalCertPEM(s string, maxCerts int) (string, bool) {
	if len(s) > maxPEM {
		return "", false
	}
	rest := []byte(s)
	var out []byte
	n := 0
	for {
		blk, r := pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			return "", false
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return "", false
		}
		out = append(out, pem.EncodeToMemory(blk)...)
		rest = r
		n++
	}
	if n == 0 || n > maxCerts || strings.TrimSpace(string(rest)) != "" {
		return "", false
	}
	return string(out), true
}

// The Proxmox role Atlas needs (A2 design 16.2): a custom audit role on "/",
// propagated, holding exactly these privileges. A token holding anything
// more is refused (proxmox.PrivilegeReport, lead decision 17.4).
const ProxmoxRoleName = "AtlasAudit"

// ProxmoxPrivileges returns the 16.2 privilege set, sorted.
func ProxmoxPrivileges() []string { return []string{"Datastore.Audit", "Sys.Audit", "VM.Audit"} }

// ProxmoxSetupCommands returns the pveum commands that create the 16.2 role
// and a privilege-separated token, for the Sources page. A privilege-
// separated token's rights are the intersection of its user's and its own,
// so the role is granted on "/" with propagation to both the user and the
// token. The user gets no password, so it cannot log in. tokenID must pass
// ValidTokenID (it is quoted, and holds no quote).
func ProxmoxSetupCommands(tokenID string) ([]string, error) {
	if !ValidTokenID(tokenID) {
		return nil, invalid("the token ID must be user@realm!name")
	}
	user, _, _ := strings.Cut(tokenID, "!")
	name := tokenID[strings.IndexByte(tokenID, '!')+1:]
	return []string{
		fmt.Sprintf("pveum role add %s --privs '%s'", ProxmoxRoleName, strings.Join(ProxmoxPrivileges(), ",")),
		fmt.Sprintf("pveum user add '%s'", user),
		fmt.Sprintf("pveum user token add '%s' '%s' --privsep 1", user, name),
		fmt.Sprintf("pveum acl modify / --users '%s' --roles %s --propagate 1", user, ProxmoxRoleName),
		fmt.Sprintf("pveum acl modify / --tokens '%s' --roles %s --propagate 1", tokenID, ProxmoxRoleName),
	}, nil
}

// ValidNodeName reports whether s can be a Proxmox node name kept as a
// scope key: [A-Za-z0-9][A-Za-z0-9.-]{0,62}.
func ValidNodeName(s string) bool {
	if s == "" || len(s) > maxNodeName {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '-' && c != '.') {
			return false
		}
	}
	return true
}

func validIdentity(id Identity) bool {
	if len(id.Name) > maxIdentity || len(id.Members) > maxMembers || (id.Name == "" && len(id.Members) > 0) {
		return false
	}
	if !printableToken([]byte(id.Name)) && id.Name != "" {
		return false
	}
	for i, m := range id.Members {
		if m == "" || len(m) > maxIdentity || !printableToken([]byte(m)) || (i > 0 && id.Members[i-1] >= m) {
			return false
		}
	}
	return true
}

// sourceID is "<type>-<n>".
func sourceID(typ string, n int) string { return typ + "-" + strconv.Itoa(n) }
