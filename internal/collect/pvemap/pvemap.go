// Package pvemap is the pure Proxmox mapper (A2 design 10.1, 10.3, 17.1):
// one node's part of a proxmox.ObservationV2 to one batch of that node's
// scope, the fetch outcome and the diagnostics. One scope is one node, so a
// cluster read is split into node views (Split) and each is mapped alone.
//
// It reads no clock, does no I/O and never emits what the proxmox table
// refuses (types.Emitter). A node with more objects than the table's
// MaxFacets, or a batch over any cap, is refused whole: Failed over-limit
// with the Needs-you code source.over-limit, never truncated.
package pvemap

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/collect/types"
	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/proxmox"
)

// NodeView is one node's part of a Proxmox read: the observation (shared,
// read-only) and the node it is mapped for.
type NodeView struct {
	Node string
	obs  *proxmox.ObservationV2
}

// ObservedAt returns the read time.
func (v NodeView) ObservedAt() time.Time {
	if v.obs == nil {
		return time.Time{}
	}
	return v.obs.At
}

// Split returns one view per node of the read, sorted by node name; an
// empty or repeated node name gives no view. The caller maps each view
// into that node's scope.
func Split(o proxmox.ObservationV2) []NodeView {
	p := &o
	var out []NodeView
	for _, n := range nodeNames(p) {
		out = append(out, NodeView{Node: n, obs: p})
	}
	return out
}

// nodeNames returns the read's distinct non-empty node names, sorted.
func nodeNames(o *proxmox.ObservationV2) []string {
	var names []string
	for _, n := range o.Nodes {
		if n.Name != "" {
			names = append(names, n.Name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// IdentityOf returns the identity a read shows (design 9.6): the cluster
// name, or the node name of a standalone node, and the sorted node set.
func IdentityOf(o proxmox.ObservationV2) collect.Identity { return identity(&o) }

func identity(o *proxmox.ObservationV2) collect.Identity {
	names := nodeNames(o)
	id := collect.Identity{Name: o.Cluster, Members: names}
	if id.Name == "" && len(names) == 1 {
		id.Name = names[0]
	}
	return id
}

// ErrObservation is returned for an observation that is not a proxmox
// node view (or a one-node proxmox.ObservationV2), or a view of a node the
// read does not list.
var ErrObservation = errors.New("pvemap: not a proxmox node view")

var _ collect.Mapper = Map

// Map is the proxmox collect.Mapper. obs is a NodeView from Split, or a
// proxmox.ObservationV2 with exactly one node (a standalone node); sc is
// that node's own proxmox scope.
func Map(obs collect.Observation, sc graph.Scope, _ collect.Identity, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	return mapWith(types.ProxmoxTable(), obs, sc, scanClock)
}

// mapWith maps against table t (the registered one in production; a
// narrowed test table in the revision tests).
func mapWith(t graph.SourceType, obs collect.Observation, sc graph.Scope, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	var v NodeView
	switch o := obs.(type) {
	case NodeView:
		v = o
	case *NodeView:
		if o != nil {
			v = *o
		}
	case proxmox.ObservationV2:
		if names := nodeNames(&o); len(names) == 1 {
			v = NodeView{Node: names[0], obs: &o}
		}
	}
	failed := graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonInternal}
	if v.obs == nil || v.Node == "" || !slices.Contains(nodeNames(v.obs), v.Node) {
		return nil, failed, collect.Diag{}, ErrObservation
	}
	m := &mapper{t: t, o: v.obs, node: v.Node, diag: collect.Diag{Identity: identity(v.obs), Counts: map[string]int{}}}
	return m.run(sc, scanClock)
}

type mapper struct {
	t    graph.SourceType
	o    *proxmox.ObservationV2
	node string
	e    *types.Emitter
	diag collect.Diag
	inc  bool

	nodeNative string
	online     bool
	storageGap bool
	guestGap   map[int]bool
	// bridges lists the emitted bridges by interface name.
	bridges map[string]bool
	// onNode is the Unread a storage, disk or pool facet starts with:
	// runs-on when the node facet was not emitted.
	onNode []contract.Rel
}

// overLimit is the whole-batch refusal (design 17.1).
func (m *mapper) overLimit(n int) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	m.diag.Counts[collect.CountOverCap] = n
	m.diag.Codes = append(m.diag.Codes, collect.CodeOverLimit)
	return nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonOverLimit}, m.diag, graph.ErrOverLimit
}

func (m *mapper) run(sc graph.Scope, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	e, err := types.NewEmitter(m.t, sc)
	if err != nil {
		return nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: collect.ReasonInternal}, m.diag, err
	}
	e.Batch().SetScanClock(scanClock)
	m.e = e
	m.guestGap = map[int]bool{}
	for _, g := range m.o.Gaps {
		if g.Node != "" && g.Node != m.node {
			continue
		}
		m.inc = true
		switch {
		case g.VMID != 0:
			m.guestGap[g.VMID] = true
		case g.What == "storage":
			m.storageGap = true
		}
	}
	for _, n := range m.o.Nodes {
		if n.Name == m.node {
			m.online = n.Online
			break
		}
	}
	guests := m.guests()
	storages := m.storages()
	bridges, vlans := m.networks(guests)
	disks, pools := m.disksAndPools()
	if max := m.t.MaxFacets; max > 0 {
		if n := 1 + len(bridges) + len(vlans) + 2*len(storages) + len(disks) + len(pools) + len(guests); n > max {
			// Shares count at most one per storage.
			return m.overLimit(n)
		}
	}
	m.nodeNative = types.NativeNode + "/" + m.node
	nodeOK := m.e.NativeOK(contract.KindHost, m.nodeNative)
	m.emitNetworks(bridges, vlans, nodeOK)
	m.emitNode(bridges)
	// Storages, disks and pools run on the node: with the node facet not
	// emitted that relation is unread, never empty.
	if !m.e.Has(m.nodeNative) {
		m.onNode = []contract.Rel{contract.RelRunsOn}
	}
	shareOf := m.emitShares(storages)
	m.emitDisks(disks)
	m.emitPools(pools)
	m.emitStorages(storages, shareOf)
	m.emitGuests(guests)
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

// guests returns the node's guests in read order.
func (m *mapper) guests() []proxmox.GuestV2 {
	var out []proxmox.GuestV2
	for _, g := range m.o.Guests {
		if g.Node == m.node {
			out = append(out, g)
		}
	}
	return out
}

// storages returns the node's storages: its own entries, then the shared
// entries (Node "") whose ID it has no entry for.
func (m *mapper) storages() []proxmox.Storage {
	var out []proxmox.Storage
	have := map[string]bool{}
	for _, s := range m.o.Storages {
		if s.Node == m.node {
			out = append(out, s)
			have[s.ID] = true
		}
	}
	for _, s := range m.o.Storages {
		if s.Node == "" && !have[s.ID] {
			out = append(out, s)
			have[s.ID] = true
		}
	}
	return out
}

type vlanKey struct {
	bridge string
	tag    int
}

// networks returns the node's bridges and VLANs: the read's VLANs of the
// node and the tags its guests' NICs use.
func (m *mapper) networks(guests []proxmox.GuestV2) ([]proxmox.Bridge, []vlanKey) {
	var bridges []proxmox.Bridge
	for _, b := range m.o.Bridges {
		if b.Node == m.node {
			bridges = append(bridges, b)
		}
	}
	seen := map[vlanKey]bool{}
	var vlans []vlanKey
	add := func(k vlanKey) {
		if k.bridge != "" && k.tag >= 1 && k.tag <= 4094 && !seen[k] {
			seen[k] = true
			vlans = append(vlans, k)
		}
	}
	for _, v := range m.o.VLANs {
		if v.Node == m.node {
			add(vlanKey{v.Bridge, v.Tag})
		}
	}
	for _, g := range guests {
		for _, n := range g.NICs {
			add(vlanKey{n.Bridge, n.Tag})
		}
	}
	return bridges, vlans
}

func (m *mapper) disksAndPools() ([]proxmox.Disk, []proxmox.ZPool) {
	var disks []proxmox.Disk
	var pools []proxmox.ZPool
	for _, d := range m.o.Disks {
		if d.Node == m.node {
			disks = append(disks, d)
		}
	}
	for _, p := range m.o.ZPools {
		if p.Node == m.node {
			pools = append(pools, p)
		}
	}
	return disks, pools
}

func bridgeNative(iface string) string { return types.NativeBridge + "/" + iface }
func vlanNative(k vlanKey) string {
	return types.NativeVLAN + "/" + k.bridge + "/" + strconv.Itoa(k.tag)
}

func (m *mapper) emitNetworks(bridges []proxmox.Bridge, vlans []vlanKey, nodeOK bool) {
	var unread []contract.Rel
	if !nodeOK {
		unread = []contract.Rel{contract.RelRunsOn}
	}
	m.bridges = map[string]bool{}
	for _, b := range bridges {
		attrs := map[string]string{}
		if c := maskedCIDR(b.CIDR); c != "" {
			attrs["cidr"] = c
		}
		n := bridgeNative(b.Iface)
		if m.e.Facet(types.Facet{Native: n, Kind: contract.KindNetwork, Form: "bridge", Label: b.Iface, Attrs: attrs,
			Unread: unread}) {
			m.bridges[b.Iface] = true
		}
	}
	for _, v := range vlans {
		var ur []contract.Rel
		if !m.bridges[v.bridge] {
			ur = []contract.Rel{contract.RelMemberOf}
		}
		m.e.Facet(types.Facet{Native: vlanNative(v), Kind: contract.KindNetwork, Form: "vlan",
			Label: v.bridge + "." + strconv.Itoa(v.tag), Attrs: map[string]string{"vlan": strconv.Itoa(v.tag)}, Unread: ur})
	}
	for _, v := range vlans {
		m.e.Link(vlanNative(v), bridgeNative(v.bridge), contract.RelMemberOf, types.ReasonVLANOnBridge)
	}
}

// maskedCIDR returns a bridge address's network prefix in canonical form,
// or "".
func maskedCIDR(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return ""
	}
	return p.Masked().String()
}

func (m *mapper) emitNode(bridges []proxmox.Bridge) {
	var ip string
	for _, n := range m.o.Nodes {
		if n.Name == m.node {
			ip = n.IP
		}
	}
	f := types.Facet{Native: m.nodeNative, Kind: contract.KindHost, Form: "physical", Label: m.node,
		Attrs:  map[string]string{"os": "linux", "run": "unknown"},
		Claims: []types.Claim{{Field: types.FieldNodeName, Value: m.node}, {Field: types.FieldNodeIP, Value: ip}},
		Status: contract.StatusFail, HasStatus: true}
	if m.online {
		f.Attrs["run"], f.Status = "running", contract.StatusOk
	}
	if !m.e.Facet(f) {
		return
	}
	for _, b := range bridges {
		m.e.Link(m.nodeNative, bridgeNative(b.Iface), contract.RelConnectedVia, types.ReasonNodeOnBridge)
		m.e.Link(bridgeNative(b.Iface), m.nodeNative, contract.RelRunsOn, types.ReasonBridgeOnNode)
	}
}

// emitShares emits one share ref facet per distinct NFS or CIFS target and
// returns the share native of each storage ID that has one.
func (m *mapper) emitShares(storages []proxmox.Storage) map[string]string {
	out := map[string]string{}
	for _, s := range storages {
		proto, path := "", ""
		switch s.Type {
		case "nfs":
			proto, path = types.NativeNFS, s.Export
		case "cifs":
			proto, path = types.NativeSMB, s.Share
		default:
			continue
		}
		claim, native, ok := types.ShareClaim(proto, s.Server, path)
		if !ok {
			continue
		}
		if !m.e.Has(native) {
			m.e.Facet(types.Facet{Native: native, Kind: contract.KindShare, Ref: true,
				Claims: []types.Claim{{Field: types.FieldShare, Value: claim}}})
		}
		if m.e.Has(native) {
			out[s.ID] = native
		}
	}
	return out
}

// diskName is a node disk's native value: its device path without /dev/.
func diskName(dev string) string { return strings.TrimPrefix(dev, "/dev/") }

func diskHealth(h string) string {
	switch strings.ToUpper(h) {
	case "PASSED", "OK":
		return "ok"
	case "FAILED":
		return "fail"
	}
	return ""
}

func poolHealth(h string) string {
	switch strings.ToUpper(h) {
	case "ONLINE":
		return "ok"
	case "DEGRADED":
		return "warn"
	case "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED", "SUSPENDED":
		return "fail"
	}
	return ""
}

// healthFacet sets a storage facet's health attribute and status.
func healthFacet(f *types.Facet, h string) {
	if h == "" {
		return
	}
	f.Attrs["health"] = h
	f.Status, f.HasStatus = contract.ParseStatus(h), true
}

func fill(has bool, pct int) (string, bool) {
	if !has || pct < 0 || pct > 100 {
		return "", false
	}
	return strconv.Itoa(pct), true
}

func (m *mapper) emitDisks(disks []proxmox.Disk) {
	for _, d := range disks {
		f := types.Facet{Native: types.NativeDisk + "/" + diskName(d.Dev), Kind: contract.KindStorage, Form: "disk",
			Label: diskName(d.Dev), Attrs: map[string]string{}, Unread: slices.Clone(m.onNode)}
		healthFacet(&f, diskHealth(d.Health))
		uid, refused := types.DiskUID(d.WWN, d.Serial)
		if refused {
			m.diag.Counts[collect.CountDiskSerialRefused]++
		}
		if uid != "" {
			f.Claims = []types.Claim{{Field: types.FieldDisk, Value: uid}}
		}
		if m.e.Facet(f) {
			m.e.Link(f.Native, m.nodeNative, contract.RelRunsOn, types.ReasonDiskOnNode)
		}
	}
}

// poolDisk returns the disk native a pool's leaf device name names: the
// device itself, or the whole disk of a partition (sda1, nvme0n1p3).
func (m *mapper) poolDisk(dev string) (string, bool) {
	d := diskName(dev)
	for _, c := range []string{d, partitionParent(d)} {
		if n := types.NativeDisk + "/" + c; c != "" && m.e.Has(n) {
			return n, true
		}
	}
	return "", false
}

// partitionParent strips a partition suffix: sda1 to sda, nvme0n1p3 to
// nvme0n1, mmcblk0p1 to mmcblk0; "" when there is none.
func partitionParent(d string) string {
	i := len(d)
	for i > 0 && d[i-1] >= '0' && d[i-1] <= '9' {
		i--
	}
	if i == len(d) || i == 0 {
		return ""
	}
	if d[i-1] == 'p' && i >= 2 && d[i-2] >= '0' && d[i-2] <= '9' {
		return d[:i-1]
	}
	if d[i-1] >= 'a' && d[i-1] <= 'z' && !strings.HasPrefix(d, "nvme") && !strings.HasPrefix(d, "mmcblk") {
		return d[:i]
	}
	return ""
}

func (m *mapper) emitPools(pools []proxmox.ZPool) {
	for _, p := range pools {
		f := types.Facet{Native: types.NativeZPool + "/" + p.Name, Kind: contract.KindStorage, Form: "pool",
			Label: p.Name, Attrs: map[string]string{}, Unread: slices.Clone(m.onNode)}
		healthFacet(&f, poolHealth(p.Health))
		if v, ok := fill(p.HasFill, p.FillPct); ok {
			f.Attrs["fill_pct"] = v
		}
		var targets []string
		for _, d := range p.Devs {
			if n, ok := m.poolDisk(d); ok {
				targets = append(targets, n)
			} else if !slices.Contains(f.Unread, contract.RelStoredOn) {
				f.Unread = append(f.Unread, contract.RelStoredOn)
			}
		}
		slices.Sort(f.Unread)
		if !m.e.Facet(f) {
			continue
		}
		m.e.Link(f.Native, m.nodeNative, contract.RelRunsOn, types.ReasonStorageOnNode)
		for _, t := range targets {
			m.e.Link(f.Native, t, contract.RelStoredOn, types.ReasonPoolOnDisk)
		}
	}
}

func (m *mapper) emitStorages(storages []proxmox.Storage, shareOf map[string]string) {
	for _, s := range storages {
		f := types.Facet{Native: types.NativeStorage + "/" + s.ID, Kind: contract.KindStorage, Form: "pve-storage",
			Label: s.ID, Attrs: map[string]string{}, Unread: slices.Clone(m.onNode)}
		if v, ok := fill(s.HasFill, s.FillPct); ok {
			f.Attrs["fill_pct"] = v
		}
		if s.Node == m.node && !m.storageGap {
			h := "warn"
			if s.Active {
				h = "ok"
			}
			healthFacet(&f, h)
		}
		// An NFS, CIFS or ZFS storage sits on something; when that is not
		// emitted its stored-on relation is unread, never empty.
		var to, reason string
		backed := true
		switch s.Type {
		case "nfs", "cifs":
			to, reason = shareOf[s.ID], types.ReasonStorageOnShare
		case "zfspool":
			pool, _, _ := strings.Cut(s.Pool, "/")
			if n := types.NativeZPool + "/" + pool; pool != "" && m.e.Has(n) {
				to = n
			}
			reason = types.ReasonStorageOnPool
		default:
			backed = false
		}
		if backed && to == "" {
			f.Unread = append(f.Unread, contract.RelStoredOn)
		}
		slices.Sort(f.Unread)
		if !m.e.Facet(f) {
			continue
		}
		m.e.Link(f.Native, m.nodeNative, contract.RelRunsOn, types.ReasonStorageOnNode)
		if to != "" {
			m.e.Link(f.Native, to, contract.RelStoredOn, reason)
		}
	}
}

// guestOS maps a Proxmox ostype to the os attribute ("" when unknown).
func guestOS(kind proxmox.GuestKind, ostype string) string {
	if kind == proxmox.GuestLXC {
		return "linux"
	}
	o := strings.ToLower(ostype)
	switch {
	case o == "l24" || o == "l26":
		return "linux"
	case strings.HasPrefix(o, "win") || strings.HasPrefix(o, "w2k") || o == "wxp" || o == "wvista":
		return "windows"
	case o == "solaris":
		return "other"
	}
	return ""
}

// guestNative returns vm/<vmid> or ct/<vmid>.
func guestNative(g proxmox.GuestV2) (string, string, bool) {
	if g.VMID < 1 || g.VMID > 999999999 {
		return "", "", false
	}
	switch g.Kind {
	case proxmox.GuestQEMU:
		return types.NativeVM + "/" + strconv.Itoa(g.VMID), "vm", true
	case proxmox.GuestLXC:
		return types.NativeCT + "/" + strconv.Itoa(g.VMID), "lxc", true
	}
	return "", "", false
}

// founding returns a guest's one strong uid (design 10.1 founding set): a
// QEMU guest's smbios1 uuid, else its vmgenid; an LXC guest's net0 hwaddr
// with its creation time. Guest-agent data never adds a uid.
func founding(g proxmox.GuestV2) (types.Claim, bool) {
	switch g.Kind {
	case proxmox.GuestQEMU:
		if v, ok := types.SMBIOSUID(g.SMBIOS); ok {
			return types.Claim{Field: types.FieldSMBIOS, Value: v}, true
		}
		if v, ok := types.VMGenUID(g.VMGenID); ok {
			return types.Claim{Field: types.FieldVMGen, Value: v}, true
		}
	case proxmox.GuestLXC:
		for _, n := range g.NICs {
			if n.Index == 0 {
				if v, ok := types.CTUID(n.MAC, g.CTime); ok {
					return types.Claim{Field: types.FieldCTUID, Value: v}, true
				}
			}
		}
	}
	return types.Claim{}, false
}

// nicNet returns the network a NIC is linked to (its VLAN when tagged and
// emitted, else its bridge when emitted), the link's reason, and the
// network its network-scoped claims (IPs, a locally administered MAC) are
// scoped by. A tagged NIC's claims are scoped by its VLAN only: with the
// VLAN not emitted, scope is "" (the claims are left out) even though the
// NIC still links to its bridge, since two VLANs of one VLAN-aware bridge
// are separate networks and a bridge scope could merge across them.
func (m *mapper) nicNet(n proxmox.NIC) (link, reason, scope string) {
	tagged := n.Tag != 0
	if tagged && n.Tag >= 1 && n.Tag <= 4094 {
		if v := vlanNative(vlanKey{n.Bridge, n.Tag}); m.e.Has(v) {
			return v, types.ReasonNICOnVLAN, v
		}
	}
	if b := bridgeNative(n.Bridge); n.Bridge != "" && m.e.Has(b) {
		if tagged {
			return b, types.ReasonNICOnBridge, ""
		}
		return b, types.ReasonNICOnBridge, b
	}
	return "", "", ""
}

func (m *mapper) emitGuests(guests []proxmox.GuestV2) {
	for _, g := range guests {
		native, form, ok := guestNative(g)
		if !ok {
			m.e.Count(types.CountNameRefused, 1)
			continue
		}
		f := types.Facet{Native: native, Kind: contract.KindHost, Form: form, Label: g.Name, Attrs: map[string]string{}}
		if os := guestOS(g.Kind, g.OSType); os != "" {
			f.Attrs["os"] = os
		}
		run := "unknown"
		switch {
		case !m.online:
		case g.Template, g.Status == proxmox.ProcessStopped:
			run, f.Status, f.HasStatus = "stopped", contract.StatusInfo, true
		case g.Status == proxmox.ProcessRunning:
			run, f.Status, f.HasStatus = "running", contract.StatusOk, true
		}
		f.Attrs["run"] = run
		if c, ok := founding(g); ok {
			f.Claims = append(f.Claims, c)
		}
		type link struct{ to, reason string }
		var nets []link
		unread := map[contract.Rel]bool{}
		macNet := map[string]string{}
		for _, n := range g.NICs {
			to, reason, net := m.nicNet(n)
			if to != "" {
				nets = append(nets, link{to, reason})
			}
			if net == "" {
				// No network, or a tagged NIC whose VLAN is missing: its
				// connected-via edge to that network could not be made.
				unread[contract.RelConnectedVia] = true
			}
			if mac, err := contract.NormMAC(n.MAC); err == nil {
				macNet[mac] = net
			}
			// With net "" the Emitter leaves a locally administered MAC
			// out; a universally administered one is not network-scoped.
			f.Claims = append(f.Claims, types.Claim{Field: types.FieldNICMAC, Value: n.MAC, Net: net})
			if net == "" {
				// An IP is scoped by its NIC's network (a tagged NIC's
				// VLAN): with it not emitted an unscoped or bridge-scoped
				// IP could merge across unrelated networks, so it is left
				// out.
				continue
			}
			for _, ip := range n.StaticIPs {
				f.Claims = append(f.Claims, types.Claim{Field: types.FieldStaticIP, Value: ip, Net: net})
			}
		}
		if g.Agent.Read {
			for _, ifc := range g.Agent.IFs {
				mac, err := contract.NormMAC(ifc.MAC)
				net, known := macNet[mac]
				if err != nil || !known || net == "" {
					continue
				}
				for _, ip := range ifc.IPs {
					f.Claims = append(f.Claims, types.Claim{Field: types.FieldGuestIP, Value: ip, Net: net})
				}
			}
		}
		f.Claims = append(f.Claims, types.Claim{Field: types.FieldGuestName, Value: g.Name})
		reason := types.ReasonDiskOnStorage
		if g.Kind == proxmox.GuestLXC {
			reason = types.ReasonMountOnStorage
		}
		var stores []string
		for _, s := range g.Storages {
			if n := types.NativeStorage + "/" + s; m.e.Has(n) {
				stores = append(stores, n)
			} else {
				unread[contract.RelStoredOn] = true
			}
		}
		if m.guestGap[g.VMID] {
			unread[contract.RelStoredOn], unread[contract.RelConnectedVia] = true, true
		}
		if !m.e.Has(m.nodeNative) {
			unread[contract.RelRunsOn] = true
		}
		for r := range unread {
			f.Unread = append(f.Unread, r)
		}
		slices.Sort(f.Unread)
		if !m.e.Facet(f) {
			continue
		}
		m.e.Link(native, m.nodeNative, contract.RelRunsOn, types.ReasonGuestOnNode)
		for _, l := range nets {
			m.e.Link(native, l.to, contract.RelConnectedVia, l.reason)
		}
		for _, s := range stores {
			m.e.Link(native, s, contract.RelStoredOn, reason)
		}
	}
}
