package docker

import (
	"bytes"
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// Model v2 rules (A2 design 8.2): the canonical forms every v2 decoder
// produces and FinishObservationV2 enforces. The shapes are in model2.go.

// ErrOverLimit is returned for a v2 answer over one of its caps (design
// 8.2: the whole answer is refused, Failed over-limit). It never carries
// input content.
var ErrOverLimit = errors.New("docker: answer over a cap")

// Stats are what a v2 decode counted beside the observation: counts only,
// never input. TraefikDropped counts the Traefik rules and port labels
// dropped (collect.CountTraefikDropped).
type Stats struct {
	TraefikDropped int
}

// Add returns s plus o.
func (s Stats) Add(o Stats) Stats { return Stats{TraefikDropped: s.TraefikDropped + o.TraefikDropped} }

const (
	// maxRawMounts caps the mount entries read per container before bind
	// mounts and repeats are dropped.
	maxRawMounts = 8 * MaxMountsPerContainer
	// maxDriverBytes caps a network or volume driver name.
	maxDriverBytes = 128
	// maxEngineNameBytes caps the engine's /info Name.
	maxEngineNameBytes = 253
	// maxSharePathBytes caps a share path.
	maxSharePathBytes = 255
	// maxGaps caps the gaps of one observation.
	maxGaps = 8
)

// Gap parts: the only words a Gap.What holds.
const (
	GapNetworks = "networks"
	GapVolumes  = "volumes"
	GapMounts   = "mounts"
	GapHostMACs = "host-macs"
)

// ValidEngineID reports whether id is a Docker engine ID in canonical
// form: a lower-case UUID (8-4-4-4-12 hex), or the older form of twelve
// groups of four base32 characters (A-Z, 2-7) joined by colons. Both carry
// separators, so no long hex run reaches the claim scanner.
func ValidEngineID(id string) bool {
	n, ok := normEngineID(id)
	return ok && n == id
}

// normEngineID returns the canonical form of a reported engine ID: a UUID
// lower-cased, the older form as it is.
func normEngineID(id string) (string, bool) {
	if u, ok := normUUID(id); ok {
		return u, true
	}
	if oldEngineID(id) {
		return id, true
	}
	return "", false
}

// normUUID lower-cases a UUID in 8-4-4-4-12 hex form.
func normUUID(s string) (string, bool) {
	if len(s) != 36 {
		return "", false
	}
	b := []byte(s)
	for i, c := range b {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			b[i] = c + ('a' - 'A')
		default:
			return "", false
		}
	}
	return string(b), true
}

// oldEngineID accepts XXXX:XXXX:...: twelve groups of four of A-Z and 2-7.
func oldEngineID(s string) bool {
	if len(s) != 12*5-1 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i%5 == 4 {
			if c != ':' {
				return false
			}
			continue
		}
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// ValidSMBIOS reports whether s is an exporter SMBIOS value in canonical
// form (a lower-case UUID that NormSMBIOS keeps: never the all-zero or
// all-F placeholder) or "".
func ValidSMBIOS(s string) bool {
	if s == "" {
		return true
	}
	u, ok := NormSMBIOS(s)
	return ok && u == s
}

// NormSMBIOS returns the canonical form of a DMI product UUID, or false.
// The all-zero and all-F placeholders firmware writes are refused.
func NormSMBIOS(s string) (string, bool) {
	u, ok := normUUID(s)
	if !ok || u == "00000000-0000-0000-0000-000000000000" || u == "ffffffff-ffff-ffff-ffff-ffffffffffff" {
		return "", false
	}
	return u, true
}

// normEngineName returns the /info Name when it is a host name (LDH labels
// split by dots, 1 to 253 bytes) that redaction leaves alone, else "": the
// name is a display label, so an unsafe one is dropped, never kept.
func normEngineName(s string) string {
	if len(s) == 0 || len(s) > maxEngineNameBytes {
		return ""
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || !alnum(l[0]) || !alnum(l[len(l)-1]) {
			return ""
		}
		for i := range len(l) {
			if c := l[i]; !alnum(c) && c != '-' {
				return ""
			}
		}
	}
	if redact.Text(s) != s {
		return ""
	}
	return s
}

// normEngineOS keeps "linux" and "windows"; anything else is "".
func normEngineOS(s string) string {
	if s == "linux" || s == "windows" {
		return s
	}
	return ""
}

// validDriver accepts [a-zA-Z0-9][a-zA-Z0-9._/:-]{0,127}: built-in and
// plugin driver names.
func validDriver(s string) bool {
	if len(s) == 0 || len(s) > maxDriverBytes || !alnum(s[0]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '.' && c != '_' && c != '/' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

// anonymousVolume reports a volume name Docker generates for an anonymous
// volume (64 hex digits). Anonymous volumes are never kept (design 8.2:
// named volumes only).
func anonymousVolume(s string) bool { return isHex64(s) }

// normPrefix returns a subnet in canonical form, or false.
func normPrefix(s string) (string, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return "", false
	}
	return p.Masked().String(), true
}

// normAttachIP returns an attachment address: "" stays "", an address or
// an address with a prefix length ("172.17.0.2/16", as network inspect
// prints it) becomes the bare address. want4 selects the family.
func normAttachIP(s string, want4 bool) (string, bool) {
	if s == "" {
		return "", true
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		s = p.Addr().String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4() != want4 || a.Is4In6() {
		return "", false
	}
	return a.String(), true
}

// normAttachMAC returns a MAC in canonical form; "" stays "".
func normAttachMAC(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	m, err := contract.NormMAC(s)
	return m, err == nil
}

// parseHostMACs reads the host's interface addresses, one per line (the
// output of cat /sys/class/net/*/address). Only six-byte, universally
// administered, valid MACs are kept (Docker's 02:42 bridges, veths and
// other locally administered ones are dropped), deduplicated and sorted.
// A longer hardware address (InfiniBand) is skipped. A line that is not a
// colon-separated hex address (an empty line, from an interface with no
// hardware address, is skipped) refuses the whole section; more than
// MaxHostMACs kept is over-limit.
func parseHostMACs(b []byte) ([]string, error) {
	out := []string{}
	if len(b) == 0 {
		return out, nil
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(line) == 0 {
			continue // an interface with no hardware address
		}
		if len(line) < 2 || len(line) > 59 || (len(line)+1)%3 != 0 {
			return nil, ErrResponse
		}
		for i, c := range line {
			if i%3 == 2 {
				if c != ':' {
					return nil, ErrResponse
				}
			} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return nil, ErrResponse
			}
		}
		if len(line) != 17 {
			continue
		}
		m, err := contract.NormMAC(string(line))
		if err != nil || contract.MACLocal(m) {
			continue
		}
		out = append(out, m)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxHostMACs {
		return nil, ErrOverLimit
	}
	return out, nil
}

// ParseHostMACs is parseHostMACs for the exporter, which reads the same
// addresses from its own mounted sysfs.
func ParseHostMACs(b []byte) ([]string, error) { return parseHostMACs(b) }

// validSharePath accepts an absolute share path of printable ASCII without
// spaces, quotes, backslashes, commas, '=', ';', '%', ':', '@', '?' or
// '#', with no empty, "." or ".." element, at most 255 bytes, that
// redaction leaves alone. '%' (an encoded byte, as in
// //nas/user%3Ahunter2) and ':' or '@' (userinfo, user:pw@) can carry
// credentials, and '?' or '#' a query or fragment, so a path holding one
// is refused, never decoded or scrubbed. An empty element ('//x', a
// trailing '/') or a "." one ('/./x') is refused, never cleaned, so one
// share has one spelling. The bare root "/" (an NFSv4 export) has no
// element and is accepted.
func validSharePath(s string) bool {
	if len(s) < 1 || len(s) > maxSharePathBytes || s[0] != '/' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c > '~' || strings.IndexByte("\"'\\,=;`%:@?#", c) >= 0 {
			return false
		}
	}
	if s != "/" {
		for _, e := range strings.Split(s[1:], "/") {
			if e == "" || e == "." || e == ".." {
				return false
			}
		}
	}
	return redact.Text(s) == s
}

// normShareServer returns a share server in canonical form: an IP, a DNS
// name or a single label.
func normShareServer(s string) (string, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		return a.Unmap().String(), true
	}
	if v, err := contract.NormFQDN(s); err == nil {
		return v, true
	}
	if v, err := contract.NormHostname(s); err == nil {
		return v, true
	}
	return "", false
}

// volumeShare derives a volume's share from its driver and the three
// option values read (design 8.2.4). o is the mount options text: only its
// addr= token is read, and only for NFS. Anything else gives no share.
func volumeShare(driver, typ, device, o string) *Share {
	if driver != "local" {
		return nil
	}
	switch typ {
	case "nfs", "nfs4":
		path, ok := strings.CutPrefix(device, ":")
		if !ok || !strings.HasPrefix(path, "/") || !validSharePath(path) {
			return nil
		}
		addr, ok := nfsAddr(o)
		if !ok {
			return nil
		}
		srv, ok := normShareServer(addr)
		if !ok {
			return nil
		}
		return &Share{Proto: ShareNFS, Server: srv, Path: path}
	case "cifs":
		rest, ok := strings.CutPrefix(device, "//")
		if !ok {
			return nil
		}
		server, share, ok := strings.Cut(rest, "/")
		if !ok || share == "" {
			return nil
		}
		srv, ok := normShareServer(server)
		if !ok || !validSharePath("/"+share) {
			return nil
		}
		return &Share{Proto: ShareSMB, Server: srv, Path: "/" + share}
	}
	return nil
}

// nfsAddr returns the value of the one addr= token of a comma-separated
// mount options text. No other token is looked at beyond its name; two
// addr= tokens, an empty one, or a text over 1 KiB give nothing.
func nfsAddr(o string) (string, bool) {
	if len(o) > 1024 {
		return "", false
	}
	var addr string
	found := false
	for _, tok := range strings.Split(o, ",") {
		v, ok := strings.CutPrefix(tok, "addr=")
		if !ok {
			continue
		}
		if found || v == "" {
			return "", false
		}
		addr, found = v, true
	}
	return addr, found
}

// validShare checks a Share in canonical form.
func validShare(s *Share) bool {
	if s == nil {
		return true
	}
	if s.Proto != ShareNFS && s.Proto != ShareSMB {
		return false
	}
	srv, ok := normShareServer(s.Server)
	return ok && srv == s.Server && validSharePath(s.Path)
}

func validGapReason(r GapReason) bool {
	return r == GapForbidden || r == GapTimeout || r == GapFailed
}

func validGapWhat(w string) bool {
	return w == GapNetworks || w == GapVolumes || w == GapMounts || w == GapHostMACs
}

// gapCapped reports whether the Caps say the part a gap names was read: a
// gap and a read part contradict each other.
func gapCapped(w string, c Caps) bool {
	switch w {
	case GapNetworks:
		return c.Networks
	case GapVolumes:
		return c.Volumes
	case GapMounts:
		return c.Mounts
	case GapHostMACs:
		return c.HostMACs
	}
	return true
}

func validSource(s string) bool { return s == SourceSSH || s == SourceProxy || s == SourceExporter }

// FinishObservationV2 is the v2 value constructor: it validates o against
// the model v2 rules and returns a canonical copy (containers, networks,
// volumes, attachments, mounts and host MACs sorted; the input is not
// modified). A part the Caps say was not read must be empty, a gap must
// name a part the Caps say was not read, and Caps.Shares needs
// Caps.Volumes (shares are read from the volumes). Every v2
// decoder ends here, and lane L4's fixtures are built through it, so a
// mapper never sees a value the decoders could not produce. A cap breach
// returns ErrOverLimit, anything else invalid ErrResponse (ErrHost for the
// host label); nothing partial is returned.
func FinishObservationV2(o ObservationV2) (ObservationV2, error) {
	if !ValidHost(o.Host) {
		return ObservationV2{}, ErrHost
	}
	if !validSource(o.Source) || o.At.IsZero() || o.Caps.Shares && !o.Caps.Volumes {
		return ObservationV2{}, ErrResponse
	}
	if len(o.Containers) > MaxContainers || len(o.Networks) > MaxEngineNetworks || len(o.Volumes) > MaxVolumes ||
		len(o.Engine.HostMACs) > MaxHostMACs || len(o.Gaps) > maxGaps {
		return ObservationV2{}, ErrOverLimit
	}
	out := ObservationV2{Host: o.Host, Source: o.Source, Caps: o.Caps, At: o.At.UTC()}
	var err error
	if out.Engine, err = finishEngine(o.Engine, o.Caps); err != nil {
		return ObservationV2{}, err
	}
	if o.SMBIOS != "" && (o.Source != SourceExporter || !ValidSMBIOS(o.SMBIOS)) {
		return ObservationV2{}, ErrResponse
	}
	out.SMBIOS = o.SMBIOS
	out.Containers = make([]ContainerV2, 0, len(o.Containers))
	for _, c := range o.Containers {
		fc, err := finishContainerV2(c, o.Caps)
		if err != nil {
			return ObservationV2{}, err
		}
		out.Containers = append(out.Containers, fc)
	}
	slices.SortFunc(out.Containers, func(a, b ContainerV2) int { return cmp.Compare(a.Name, b.Name) })
	for i := 1; i < len(out.Containers); i++ {
		if out.Containers[i].Name == out.Containers[i-1].Name {
			return ObservationV2{}, ErrResponse
		}
	}
	if !o.Caps.Networks && len(o.Networks) > 0 || !o.Caps.Volumes && len(o.Volumes) > 0 {
		return ObservationV2{}, ErrResponse
	}
	out.Networks = make([]Network, 0, len(o.Networks))
	for _, n := range o.Networks {
		fn, err := finishNetwork(n)
		if err != nil {
			return ObservationV2{}, err
		}
		out.Networks = append(out.Networks, fn)
	}
	slices.SortFunc(out.Networks, func(a, b Network) int { return cmp.Compare(a.Name, b.Name) })
	for i := 1; i < len(out.Networks); i++ {
		if out.Networks[i].Name == out.Networks[i-1].Name {
			return ObservationV2{}, ErrResponse
		}
	}
	out.Volumes = make([]Volume, 0, len(o.Volumes))
	for _, v := range o.Volumes {
		if !validName(v.Name) || anonymousVolume(v.Name) || (v.Driver != "" && !validDriver(v.Driver)) ||
			(v.Share != nil && !o.Caps.Shares) || !validShare(v.Share) {
			return ObservationV2{}, ErrResponse
		}
		if v.Share != nil {
			s := *v.Share
			v.Share = &s
		}
		out.Volumes = append(out.Volumes, v)
	}
	slices.SortFunc(out.Volumes, func(a, b Volume) int { return cmp.Compare(a.Name, b.Name) })
	for i := 1; i < len(out.Volumes); i++ {
		if out.Volumes[i].Name == out.Volumes[i-1].Name {
			return ObservationV2{}, ErrResponse
		}
	}
	out.Gaps = make([]Gap, 0, len(o.Gaps))
	for _, g := range o.Gaps {
		if !validGapWhat(g.What) || !validGapReason(g.Reason) || gapCapped(g.What, o.Caps) {
			return ObservationV2{}, ErrResponse
		}
		out.Gaps = append(out.Gaps, g)
	}
	slices.SortFunc(out.Gaps, func(a, b Gap) int { return cmp.Compare(a.What, b.What) })
	for i := 1; i < len(out.Gaps); i++ {
		if out.Gaps[i].What == out.Gaps[i-1].What {
			return ObservationV2{}, ErrResponse
		}
	}
	return out, nil
}

func finishEngine(e Engine, caps Caps) (Engine, error) {
	if !caps.Engine {
		if e.ID != "" || e.Name != "" || e.OS != "" {
			return Engine{}, ErrResponse
		}
	} else {
		if !ValidEngineID(e.ID) || (e.Name != "" && normEngineName(e.Name) != e.Name) || normEngineOS(e.OS) != e.OS {
			return Engine{}, ErrResponse
		}
	}
	if !caps.HostMACs && len(e.HostMACs) > 0 {
		return Engine{}, ErrResponse
	}
	out := Engine{ID: e.ID, Name: e.Name, OS: e.OS}
	if caps.HostMACs {
		out.HostMACs = make([]string, 0, len(e.HostMACs))
		for _, m := range e.HostMACs {
			c, err := contract.NormMAC(m)
			if err != nil || c != m || contract.MACLocal(m) {
				return Engine{}, ErrResponse
			}
			out.HostMACs = append(out.HostMACs, m)
		}
		slices.Sort(out.HostMACs)
		if len(slices.Compact(slices.Clone(out.HostMACs))) != len(out.HostMACs) {
			return Engine{}, ErrResponse
		}
	}
	return out, nil
}

func finishContainerV2(c ContainerV2, caps Caps) (ContainerV2, error) {
	if len(c.Ports) > maxRawPorts || len(c.Nets) > MaxNetworks || len(c.Vols) > MaxMountsPerContainer ||
		len(c.TraefikHosts) > MaxTraefikHosts {
		return ContainerV2{}, ErrOverLimit
	}
	if !caps.NetAttach && len(c.Nets) > 0 || !caps.Mounts && len(c.Vols) > 0 {
		return ContainerV2{}, ErrResponse
	}
	v1 := Container{Name: c.Name, Image: c.Image, State: c.State, Ports: slices.Clone(c.Ports), Project: c.Project, Service: c.Service}
	if !finishContainer(&v1) {
		if len(v1.Ports) > MaxPorts {
			return ContainerV2{}, ErrOverLimit
		}
		return ContainerV2{}, ErrResponse
	}
	out := ContainerV2{Name: v1.Name, Image: v1.Image, State: v1.State, Ports: v1.Ports, Project: v1.Project, Service: v1.Service,
		Nets: make([]NetAttach, 0, len(c.Nets)), Vols: make([]string, 0, len(c.Vols)), TraefikHosts: make([]string, 0, len(c.TraefikHosts))}
	for _, n := range c.Nets {
		ip, ok1 := normAttachIP(n.IP, true)
		ip6, ok2 := normAttachIP(n.IP6, false)
		mac, ok3 := normAttachMAC(n.MAC)
		if !validToken(n.Name) || !ok1 || !ok2 || !ok3 || ip != n.IP || ip6 != n.IP6 || mac != n.MAC {
			return ContainerV2{}, ErrResponse
		}
		out.Nets = append(out.Nets, n)
	}
	slices.SortFunc(out.Nets, func(a, b NetAttach) int { return cmp.Compare(a.Name, b.Name) })
	for i := 1; i < len(out.Nets); i++ {
		if out.Nets[i].Name == out.Nets[i-1].Name {
			return ContainerV2{}, ErrResponse
		}
	}
	for _, v := range c.Vols {
		if !validName(v) || anonymousVolume(v) {
			return ContainerV2{}, ErrResponse
		}
		out.Vols = append(out.Vols, v)
	}
	slices.Sort(out.Vols)
	if len(slices.Compact(slices.Clone(out.Vols))) != len(out.Vols) {
		return ContainerV2{}, ErrResponse
	}
	for _, h := range c.TraefikHosts {
		if v, ok := normTraefikHost(h); !ok || v != h {
			return ContainerV2{}, ErrResponse
		}
		out.TraefikHosts = append(out.TraefikHosts, h)
	}
	slices.Sort(out.TraefikHosts)
	if len(slices.Compact(slices.Clone(out.TraefikHosts))) != len(out.TraefikHosts) {
		return ContainerV2{}, ErrResponse
	}
	if c.TraefikPort != "" {
		if p, ok := decPort(c.TraefikPort); !ok || p == 0 {
			return ContainerV2{}, ErrResponse
		}
	}
	out.TraefikPort = c.TraefikPort
	return out, nil
}

func finishNetwork(n Network) (Network, error) {
	if len(n.Subnets) > MaxSubnets {
		return Network{}, ErrOverLimit
	}
	if !validToken(n.Name) || (n.Driver != "" && !validDriver(n.Driver)) {
		return Network{}, ErrResponse
	}
	out := Network{Name: n.Name, Driver: n.Driver, Internal: n.Internal, Subnets: make([]string, 0, len(n.Subnets))}
	for _, s := range n.Subnets {
		p, ok := normPrefix(s)
		if !ok || p != s {
			return Network{}, ErrResponse
		}
		out.Subnets = append(out.Subnets, s)
	}
	slices.Sort(out.Subnets)
	if len(slices.Compact(slices.Clone(out.Subnets))) != len(out.Subnets) {
		return Network{}, ErrResponse
	}
	return out, nil
}

// V2FromV1 converts a v1 observation (a v1 SSH line or a v1 exporter) to
// the v2 shape with Caps{}: containers only, no attachments or mounts. The
// collector shows docker.transport-v1 for it.
func V2FromV1(o Observation) (ObservationV2, error) {
	v := ObservationV2{Host: o.Host, Source: o.Source, At: o.At, Containers: make([]ContainerV2, 0, len(o.Containers))}
	for _, c := range o.Containers {
		v.Containers = append(v.Containers, ContainerV2{Name: c.Name, Image: c.Image, State: c.State, Ports: c.Ports,
			Project: c.Project, Service: c.Service})
	}
	return FinishObservationV2(v)
}
