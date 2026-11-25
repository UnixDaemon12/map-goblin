// Package dockermap is the pure Docker mapper (A2 design 10.2 to 10.4,
// 16.3, 17.1): one docker.ObservationV2 (one engine, one scope) to one
// batch, the fetch outcome and the diagnostics.
//
// The engine is a non-ref host facet with a Strong engine-id; a container
// is ctr/<name> with a Strong uid derived from the engine uid and its name,
// so a container recreated with the same name on the same engine keeps its
// identity (design 16.3). No value read inside a guest is Strong: host MACs
// are Medium, and an exporter's SMBIOS value is never a claim, only
// supporting evidence in Diag.SMBIOS for merge suggestions. Two engines
// that report the same engine ID (a cloned VM) are mapped with
// Options.DropEngineUIDs, which drops engine-id and every ctr-uid (counted)
// and raises docker.engine-id-duplicate (design 10.4 step 6).
//
// It reads no clock, does no I/O and never emits what the docker table
// refuses. An engine with more objects than the table's MaxFacets, more
// edges than its MaxEdges (sized with a realistic per-container bound,
// types.DockerEdgesPerContainer), or more than docker.MaxMapContainers
// containers, is refused whole: Failed over-limit with source.over-limit,
// never truncated.
package dockermap

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/collect/types"
	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Options changes one mapping.
type Options struct {
	// DropEngineUIDs drops the engine-id and every ctr-uid claim: set by
	// the collector for every scope whose engine ID another Docker scope
	// also reported (Duplicates).
	DropEngineUIDs bool
}

// ErrObservation is returned for an observation that is not a
// docker.ObservationV2.
var ErrObservation = errors.New("dockermap: not a docker observation")

var _ collect.Mapper = Map

// Map is the docker collect.Mapper with no options.
func Map(obs collect.Observation, sc graph.Scope, id collect.Identity, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	return Mapper(Options{})(obs, sc, id, scanClock)
}

// Mapper returns the docker collect.Mapper with opts.
func Mapper(opts Options) collect.Mapper {
	return func(obs collect.Observation, sc graph.Scope, _ collect.Identity, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
		return mapWith(types.DockerTable(), opts, obs, sc, scanClock)
	}
}

// EngineUID returns the canonical engine uid a read shows
// (`docker-engine:<id>`), or "" when the read has no engine identity or
// its ID does not pass the claim rules.
func EngineUID(o docker.ObservationV2) string {
	if !o.Caps.Engine {
		return ""
	}
	v, _ := types.EngineUID(o.Engine.ID)
	return v
}

// IdentityOf returns the identity a read shows (design 9.6): the engine ID
// in canonical form, with no members; zero without one.
func IdentityOf(o docker.ObservationV2) collect.Identity {
	v := EngineUID(o)
	if v == "" {
		return collect.Identity{}
	}
	return collect.Identity{Name: strings.TrimPrefix(v, types.UIDDockerEngine+":")}
}

// Duplicates returns the keys (scope strings, say) whose engine uid
// (EngineUID) at least one other key also has; "" never matches.
func Duplicates(engines map[string]string) map[string]bool {
	by := map[string][]string{}
	for k, v := range engines {
		if v != "" {
			by[v] = append(by[v], k)
		}
	}
	out := map[string]bool{}
	for _, ks := range by {
		if len(ks) > 1 {
			for _, k := range ks {
				out[k] = true
			}
		}
	}
	return out
}

func mapWith(t graph.SourceType, opts Options, obs collect.Observation, sc graph.Scope, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	var o *docker.ObservationV2
	switch v := obs.(type) {
	case docker.ObservationV2:
		o = &v
	case *docker.ObservationV2:
		o = v
	}
	if o == nil {
		return nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonInternal}, collect.Diag{}, ErrObservation
	}
	m := &mapper{t: t, o: o, opts: opts, diag: collect.Diag{Identity: IdentityOf(*o), Counts: map[string]int{}}}
	return m.run(sc, scanClock)
}

type mapper struct {
	t    graph.SourceType
	o    *docker.ObservationV2
	opts Options
	e    *types.Emitter
	diag collect.Diag
	inc  bool

	engineUID string
	nets      map[string]docker.Network
	readNets  bool
	readVols  bool
	readMnts  bool
}

func (m *mapper) overLimit(n int) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	m.diag.Counts[collect.CountOverCap] = n
	m.diag.Codes = append(m.diag.Codes, collect.CodeOverLimit)
	return nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonOverLimit}, m.diag, graph.ErrOverLimit
}

// anonymous reports whether a volume name is an anonymous volume's 64-hex
// ID (only named volumes are mapped).
func anonymous(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (m *mapper) run(sc graph.Scope, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	e, err := types.NewEmitter(m.t, sc)
	if err != nil {
		return nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonInternal}, m.diag, err
	}
	e.Batch().SetScanClock(scanClock)
	m.e = e
	o := m.o
	if len(o.Containers) > docker.MaxMapContainers {
		return m.overLimit(len(o.Containers))
	}
	m.readNets, m.readVols, m.readMnts = o.Caps.Networks, o.Caps.Volumes, o.Caps.Mounts
	for _, g := range o.Gaps {
		m.inc = true
		switch g.What {
		case "networks":
			m.readNets = false
		case "volumes":
			m.readVols = false
		case "mounts":
			m.readMnts = false
		}
	}
	if o.Caps == (docker.Caps{}) {
		m.diag.Codes = append(m.diag.Codes, collect.CodeTransportV1)
	}
	if g, ok := graph.GroupHex(o.SMBIOS); ok && strings.Count(g, "-") == 4 && len(g) == 36 {
		m.diag.SMBIOS = g
	}
	if max := m.t.MaxFacets; max > 0 {
		n := 1 + len(o.Networks) + 2*len(o.Volumes) + len(o.Containers)
		for _, c := range o.Containers {
			n += len(services(c))
		}
		if n > max {
			return m.overLimit(n)
		}
	}
	if max := m.t.MaxEdges; max > 0 {
		if n := edgeCount(o); n > max {
			return m.overLimit(n)
		}
	}
	m.engineUID = EngineUID(*o)
	if m.opts.DropEngineUIDs && m.engineUID != "" {
		m.diag.Codes = append(m.diag.Codes, collect.CodeEngineIDDuplicate)
	}
	m.emitNetworks()
	m.emitEngine()
	m.emitVolumes()
	m.emitContainers()
	if m.e.Err() != nil {
		return m.overLimit(m.e.Len())
	}
	for k, v := range m.e.Counts() {
		m.diag.Counts[k] += v
	}
	if m.diag.Counts[collect.CountTrimmed] > 0 {
		m.diag.Codes = append(m.diag.Codes, collect.CodeTrimmed)
	}
	if m.diag.Counts[collect.CountNameRefused] > 0 {
		m.inc = true
	}
	for k, v := range m.diag.Counts {
		if v == 0 {
			delete(m.diag.Counts, k)
		}
	}
	out := graph.Outcome{Kind: graph.OutcomeComplete}
	if m.inc {
		out.Kind = graph.OutcomeIncomplete
	}
	return m.e.Batch(), out, m.diag, nil
}

// edgeCount is an upper bound on the edges the mapper emits for o: a
// runs-on per network, a runs-on and a stored-on (its share) per volume,
// and per container a runs-on, a connected-via per attachment, a
// stored-on per named-volume mount and a runs-on per published service.
func edgeCount(o *docker.ObservationV2) int {
	n := len(o.Networks) + 2*len(o.Volumes)
	for _, c := range o.Containers {
		n += 1 + len(c.Nets) + len(services(c))
		for _, v := range c.Vols {
			if !anonymous(v) {
				n++
			}
		}
	}
	return n
}

const engineNative = types.NativeEngine

func netNative(name string) string { return types.NativeNet + "/" + name }
func volNative(name string) string { return types.NativeVol + "/" + name }
func ctrNative(name string) string { return types.NativeCtr + "/" + name }

// firstCIDR returns a network's first subnet in canonical form, IPv4
// first, or "".
func firstCIDR(subnets []string) string {
	var v6 string
	for _, s := range subnets {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			continue
		}
		if p.Addr().Is4() {
			return p.Masked().String()
		}
		if v6 == "" {
			v6 = p.Masked().String()
		}
	}
	return v6
}

func (m *mapper) emitNetworks() {
	m.nets = map[string]docker.Network{}
	if !m.readNets {
		return
	}
	for _, n := range m.o.Networks {
		form := ""
		switch {
		case n.Internal:
			form = "private"
		case n.Driver == "bridge":
			form = "bridge"
		}
		attrs := map[string]string{}
		if c := firstCIDR(n.Subnets); c != "" {
			attrs["cidr"] = c
		}
		if m.e.Facet(types.Facet{Native: netNative(n.Name), Kind: contract.KindNetwork, Form: form, Label: n.Name,
			Attrs: attrs}) {
			m.nets[n.Name] = n
		}
	}
}

func (m *mapper) emitEngine() {
	eng := m.o.Engine
	f := types.Facet{Native: engineNative, Kind: contract.KindHost, Label: eng.Name, Attrs: map[string]string{}}
	if eng.OS == "linux" || eng.OS == "windows" {
		f.Attrs["os"] = eng.OS
	}
	if m.engineUID != "" {
		if m.opts.DropEngineUIDs {
			m.e.Count(collect.CountEngineIDDropped, 1)
		} else {
			f.Claims = append(f.Claims, types.Claim{Field: types.FieldEngineID, Value: m.engineUID})
		}
	}
	for _, mac := range eng.HostMACs {
		if c, err := contract.NormMAC(mac); err == nil && !contract.MACLocal(c) {
			f.Claims = append(f.Claims, types.Claim{Field: types.FieldEngineMAC, Value: c})
		}
	}
	if eng.Name != "" {
		f.Claims = append(f.Claims, types.Claim{Field: types.FieldEngineName, Value: eng.Name})
	}
	m.e.Facet(f)
	for name := range m.nets {
		m.e.Link(netNative(name), engineNative, contract.RelRunsOn, types.ReasonNetOnEngine)
	}
}

func (m *mapper) emitVolumes() {
	if !m.readVols {
		return
	}
	for _, v := range m.o.Volumes {
		if anonymous(v.Name) {
			continue
		}
		f := types.Facet{Native: volNative(v.Name), Kind: contract.KindStorage, Form: "volume", Label: v.Name}
		share := ""
		if v.Share != nil {
			proto := ""
			switch v.Share.Proto {
			case docker.ShareNFS:
				proto = types.NativeNFS
			case docker.ShareSMB:
				proto = types.NativeSMB
			}
			claim, native, ok := types.ShareClaim(proto, v.Share.Server, v.Share.Path)
			if ok && !m.e.Has(native) {
				m.e.Facet(types.Facet{Native: native, Kind: contract.KindShare, Ref: true,
					Claims: []types.Claim{{Field: types.FieldShare, Value: claim}}})
			}
			if ok && m.e.Has(native) {
				share = native
			} else {
				f.Unread = []contract.Rel{contract.RelStoredOn}
			}
		}
		if !m.e.Facet(f) {
			continue
		}
		m.e.Link(f.Native, engineNative, contract.RelRunsOn, types.ReasonVolOnEngine)
		if share != "" {
			m.e.Link(f.Native, share, contract.RelStoredOn, types.ReasonVolOnShare)
		}
	}
}

// ctrRun maps a container state to its run attribute and status.
func ctrRun(s docker.State) (string, contract.Status, bool) {
	switch s {
	case docker.StateRunning:
		return "running", contract.StatusOk, true
	case docker.StatePaused:
		return "paused", contract.StatusInfo, true
	case docker.StateExited, docker.StateCreated:
		return "stopped", contract.StatusInfo, true
	case docker.StateDead:
		return "stopped", contract.StatusFail, true
	case docker.StateRestarting:
		return "unknown", contract.StatusWarn, true
	}
	return "unknown", contract.StatusUnknown, false
}

// image returns repo:tag with any digest dropped.
func image(s string) string {
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	return s
}

// service is one published port of a container: (proto, host port) and
// the specific host IPs it is bound to.
type service struct {
	proto string
	port  uint16
	ips   []string
}

// services returns a container's published ports, one per (proto, host
// port), 0.0.0.0 and :: folded into it; specific host IPs are kept for
// endpoint claims.
func services(c docker.ContainerV2) []service {
	var out []service
	idx := map[string]int{}
	for _, p := range c.Ports {
		if p.HostPort == 0 || (p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp") {
			continue
		}
		k := p.Proto + "/" + strconv.Itoa(int(p.HostPort))
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, service{proto: p.Proto, port: p.HostPort})
		}
		if p.HostIP != "" && p.HostIP != "0.0.0.0" && p.HostIP != "::" && !slices.Contains(out[i].ips, p.HostIP) {
			out[i].ips = append(out[i].ips, p.HostIP)
		}
	}
	return out
}

func (m *mapper) emitContainers() {
	for _, c := range m.o.Containers {
		native := ctrNative(c.Name)
		run, status, hasStatus := ctrRun(c.State)
		f := types.Facet{Native: native, Kind: contract.KindContainer, Label: c.Name,
			Attrs: map[string]string{"run": run}, Status: status, HasStatus: hasStatus}
		if img := image(c.Image); img != "" {
			f.Attrs["image"] = img
		}
		if m.engineUID != "" {
			if m.opts.DropEngineUIDs {
				m.e.Count(collect.CountEngineIDDropped, 1)
			} else if v, ok := types.CtrUID(m.engineUID, c.Name); ok {
				f.Claims = append(f.Claims, types.Claim{Field: types.FieldCtrUID, Value: v})
			}
		}
		unread := map[contract.Rel]bool{}
		var nets []string
		if !m.o.Caps.NetAttach {
			unread[contract.RelConnectedVia] = true
		}
		for _, a := range c.Nets {
			nn := netNative(a.Name)
			n, ok := m.nets[a.Name]
			if ok {
				nets = append(nets, nn)
			} else {
				unread[contract.RelConnectedVia] = true
				nn = ""
			}
			// An IP is scoped by its network: with the network not
			// emitted (not read, a gap, or refused) an unscoped IP could
			// merge across unrelated networks, so it is left out.
			for _, ip := range []string{a.IP, a.IP6} {
				if ip != "" && nn != "" {
					f.Claims = append(f.Claims, types.Claim{Field: types.FieldCtrIP, Value: ip, Net: nn})
				}
			}
			if a.MAC != "" {
				field := types.FieldCtrMAC
				if n.Driver == "macvlan" || n.Driver == "ipvlan" {
					field = types.FieldMacvlanMAC
				}
				f.Claims = append(f.Claims, types.Claim{Field: field, Value: a.MAC, Net: nn})
			}
		}
		var vols []string
		if !m.readMnts || !m.readVols {
			unread[contract.RelStoredOn] = true
		}
		for _, v := range c.Vols {
			if anonymous(v) {
				continue
			}
			if m.e.Has(volNative(v)) {
				vols = append(vols, volNative(v))
			} else {
				unread[contract.RelStoredOn] = true
			}
		}
		for r := range unread {
			f.Unread = append(f.Unread, r)
		}
		slices.Sort(f.Unread)
		if !m.e.Facet(f) {
			continue
		}
		m.e.Link(native, engineNative, contract.RelRunsOn, types.ReasonCtrOnEngine)
		for _, n := range nets {
			m.e.Link(native, n, contract.RelConnectedVia, types.ReasonCtrOnNet)
		}
		for _, v := range vols {
			m.e.Link(native, v, contract.RelStoredOn, types.ReasonCtrMountVol)
		}
		m.emitServices(c, native, run)
	}
}

func (m *mapper) emitServices(c docker.ContainerV2, ctr, run string) {
	for _, s := range services(c) {
		port := strconv.Itoa(int(s.port))
		f := types.Facet{Native: types.NativePort + "/" + c.Name + "/" + s.proto + "/" + port, Kind: contract.KindService,
			Label: c.Name + " " + port + "/" + s.proto, Attrs: map[string]string{"port": port}}
		if s.proto == "tcp" || s.proto == "udp" {
			f.Attrs["proto"] = s.proto
		}
		if run == "running" {
			f.Status, f.HasStatus = contract.StatusOk, true
		}
		for _, ip := range s.ips {
			h := ip
			if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
				h = "[" + ip + "]"
			}
			f.Claims = append(f.Claims, types.Claim{Field: types.FieldPortEndpoint, Value: h + ":" + port})
		}
		if m.e.Facet(f) {
			m.e.Link(f.Native, ctr, contract.RelRunsOn, types.ReasonPortOfCtr)
		}
	}
}
