package proxmox

import "time"

// Observation v2 (A2 design 8.1.4): the allowlisted view of one Proxmox
// source (a cluster, or a standalone node) that the A2 reader (lane L2)
// decodes and the pure mapper (lane L4) turns into a batch. This file holds
// the shapes and caps only; the decoders that fill them are L2's. Every
// field is one the design's path and config allowlists keep (8.1, 8.1.2):
// no credential, description, hook, raw lxc key, user, token or ACL ever
// has a field here. The v1 Observation (qemu.go) stays for pve-preview.

// Caps of one v2 read (design 8.1.1, 8.1.2). A decoder over a cap refuses
// the whole answer; the request budget makes the fetch Incomplete.
const (
	// MaxRequestsV2 caps the requests of one fetch
	// (5 + 5*nodes + guests + agentGuests + pools); past it the fetch is
	// Incomplete with reason request-budget.
	MaxRequestsV2 = 2048
	// MaxInFlightV2 caps the requests in flight per source.
	MaxInFlightV2 = 4
	// MaxRequestsPerSecondV2 caps the request rate per source.
	MaxRequestsPerSecondV2 = 10
	// RequestTimeoutV2 caps one request.
	RequestTimeoutV2 = 10 * time.Second
	// MaxGuestsV2 caps the guests of one source.
	MaxGuestsV2 = 1000
	// MaxNodesV2 caps the nodes of one source.
	MaxNodesV2 = 64
	// MaxNICsPerGuest caps net0..31 (QEMU) and net0..31 (LXC).
	MaxNICsPerGuest = 32
	// MaxDisksPerGuest caps the disk and mount-point entries kept per guest.
	MaxDisksPerGuest = 32
	// MaxStoragesPerNode caps the storages listed per node.
	MaxStoragesPerNode = 256
	// MaxDisksPerNode caps the node disks listed per node.
	MaxDisksPerNode = 256
	// MaxAgentIPs caps the guest-agent IPs kept per guest.
	MaxAgentIPs = 16
)

// GuestKind is a guest's type.
type GuestKind string

// Guest kinds.
const (
	GuestQEMU GuestKind = "qemu"
	GuestLXC  GuestKind = "lxc"
)

// GapReason says why an area was not read (design 9.3).
type GapReason string

// Gap reasons.
const (
	// GapForbidden: the token lacks the privilege (a 403).
	GapForbidden GapReason = "forbidden"
	// GapTimeout: the request ran past its timeout.
	GapTimeout GapReason = "timeout"
	// GapFailed: any other failure (status, decode, transport).
	GapFailed GapReason = "failed"
)

// Gap is one area the read could not cover. What names the area by a fixed
// word (such as "storage", "disks", "agent", "network", "zfs", "config");
// Node is the node it belongs to, "" for a cluster-wide area. Neither ever
// holds response content.
type Gap struct {
	What   string
	Node   string
	Reason GapReason
	// VMID is the guest of a per-guest area (config, agent); 0 otherwise.
	VMID int
}

// Node is one cluster member from /cluster/status (or the standalone node).
type Node struct {
	Name   string
	Online bool
	// IP is the node's address as the cluster reports it, "" when absent.
	IP string
}

// NIC is one guest network interface from netN (QEMU: model=MAC; LXC:
// hwaddr).
type NIC struct {
	// Index is N of netN.
	Index  int
	MAC    string
	Bridge string
	// Tag is the VLAN tag, 0 when untagged.
	Tag int
	// StaticIPs are the ipconfigN ip=/ip6= (QEMU) or ip=/ip6= (LXC)
	// addresses without prefix length, never "dhcp" or "auto".
	StaticIPs []string
}

// AgentIF is one interface the guest agent reported: its MAC and IPs only
// (the interface name and statistics are never kept).
type AgentIF struct {
	MAC string
	IPs []string
}

// Agent is the guest-agent part of a guest.
type Agent struct {
	// Enabled is the config's agent enabled bit.
	Enabled bool
	// Read says network-get-interfaces answered this fetch.
	Read bool
	IFs  []AgentIF
}

// GuestV2 is one QEMU or LXC guest.
type GuestV2 struct {
	VMID int
	Kind GuestKind
	Node string
	// Name is the QEMU name or LXC hostname; "" when absent or unsafe.
	Name     string
	Status   Process
	Template bool
	OSType   string
	// SMBIOS is the smbios1 uuid= value (QEMU only), as written.
	SMBIOS string
	// VMGenID is the vmgenid value (QEMU only), as written.
	VMGenID string
	// CTime is meta ctime= in Unix seconds, 0 when absent.
	CTime int64
	NICs  []NIC
	// Storages are the distinct storage IDs the guest's disks, rootfs and
	// mount points use (the part before ':'; CD-ROM media dropped; host
	// paths never kept), sorted.
	Storages []string
	Agent    Agent
}

// Storage is one storage, from /storage joined with /nodes/{n}/storage.
type Storage struct {
	ID string
	// Node is the node of a node-local storage, "" for a shared one.
	Node   string
	Type   string
	Server string
	// Export is an NFS export path; Share a CIFS share name.
	Export string
	Share  string
	// Pool is a ZFS pool name.
	Pool   string
	Shared bool
	Active bool
	// FillPct is used/total in percent; HasFill says it was read.
	FillPct int
	HasFill bool
}

// Bridge is one node bridge from /nodes/{n}/network.
type Bridge struct {
	Node      string
	Iface     string
	VLANAware bool
	// CIDR is the bridge's address in CIDR form, "" when it has none.
	CIDR string
}

// VLAN is one VLAN seen on a node: a VLAN interface or a guest NIC tag on a
// bridge.
type VLAN struct {
	Node   string
	Bridge string
	Tag    int
}

// Disk is one node disk from /nodes/{n}/disks/list.
type Disk struct {
	Node   string
	Dev    string
	Serial string
	WWN    string
	Health string
}

// ZPool is one ZFS pool of a node.
type ZPool struct {
	Node    string
	Name    string
	Health  string
	FillPct int
	HasFill bool
	// Devs are the pool's leaf device names, sorted.
	Devs []string
}

// ObservationV2 is one decoded v2 read of a Proxmox source.
type ObservationV2 struct {
	// Cluster is the cluster name, "" for a standalone node.
	Cluster  string
	Nodes    []Node
	Guests   []GuestV2
	Storages []Storage
	Bridges  []Bridge
	VLANs    []VLAN
	Disks    []Disk
	ZPools   []ZPool
	Gaps     []Gap
	// At is taken before the first request.
	At time.Time
}

// ObservedAt returns the read time (the collector's Observation).
func (o ObservationV2) ObservedAt() time.Time { return o.At }
