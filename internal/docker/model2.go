package docker

import "time"

// Model v2 (A2 design 8.2): the allowlisted view of one Docker engine that
// the A2 readers (lane L3: proxy, SSH forced command v2, exporter v2)
// decode and the pure mapper (lane L4) turns into a batch. This file holds
// the shapes and caps only; the decoders are L3's. Env, Cmd, Entrypoint,
// other labels, volume options beyond the share fields, bind-mount sources
// and the /info proxy, registry, label, swarm and plugin fields never have
// a field here. The v1 decoders still produce Observation (model.go), a
// subset.

// Caps of one v2 read (design 8.2). Over a cap the whole answer is refused
// (Failed over-limit); MaxResponseBytes (4 MiB) and MaxPorts, MaxNetworks
// (per container) carry over from v1.
const (
	// MaxMapContainers caps the containers the mapper takes (the decoder
	// keeps up to MaxContainers).
	MaxMapContainers = 1000
	// MaxMountsPerContainer caps the named-volume mounts per container.
	MaxMountsPerContainer = 32
	// MaxEngineNetworks caps the networks of one engine.
	MaxEngineNetworks = 256
	// MaxVolumes caps the named volumes of one engine.
	MaxVolumes = 1024
	// MaxHostMACs caps the universally administered host MACs kept.
	MaxHostMACs = 16
	// MaxSubnets caps the IPAM subnets kept per network.
	MaxSubnets = 16
)

// Caps says which parts of the model a transport can read: a v1 SSH line
// or exporter reads containers only (Caps{}), the proxy no host MACs, SSH
// no volume shares.
type Caps struct {
	// Engine: /info identity (ID, Name, OSType).
	Engine bool
	// NetAttach: per-container network IP and MAC.
	NetAttach bool
	// Networks: the engine's networks.
	Networks bool
	// Volumes: the engine's named volumes.
	Volumes bool
	// Mounts: per-container named-volume mounts.
	Mounts bool
	// Shares: NFS and CIFS volume targets (proxy and exporter only).
	Shares bool
	// HostMACs: the host's interface MACs (SSH and exporter only).
	HostMACs bool
}

// Engine is the engine identity from /info.
type Engine struct {
	// ID is the engine ID (a UUID, or the older colon form).
	ID   string
	Name string
	OS   string
	// HostMACs are the host's universally administered MACs, deduplicated
	// and sorted, at most MaxHostMACs.
	HostMACs []string
}

// NetAttach is one container's attachment to a network.
type NetAttach struct {
	Name string
	IP   string
	IP6  string
	MAC  string
}

// ContainerV2 is the v2 allowlisted view of one container.
type ContainerV2 struct {
	Name  string
	Image string
	State State
	Ports []Port
	// Nets are sorted by Name, unique.
	Nets []NetAttach
	// Vols are the named volumes mounted (bind sources never kept), sorted,
	// unique.
	Vols    []string
	Project string
	Service string
	// TraefikHosts are the host names the container's Traefik router rules
	// (traefik.http.routers.*.rule labels) match, for A4: the arguments of
	// Host(...) and HostSNI(...) matchers only, each kept when it passes
	// contract.NormFQDN or contract.NormHostname (canonical, lower-cased),
	// sorted, unique, at most MaxTraefikHosts. The rule itself is never
	// kept: Header, HeaderRegexp, Headers, Query, QueryRegexp, ClientIP,
	// Method, Path, PathPrefix, PathRegexp and HostRegexp arguments can hold
	// shared secrets (an API-key header, a session cookie, a token path)
	// that redact.Text leaves as they are. The L3 decoder parses each rule,
	// keeps the host arguments and drops everything else; a rule with no
	// host argument kept, or one it cannot parse, is dropped whole and
	// counted (collect.CountTraefikDropped).
	TraefikHosts []string
	// TraefikPort is the kept traefik.http.services.*.loadbalancer.server.port
	// label: decimal 1 to 65535, "" when absent or dropped.
	TraefikPort string
}

// MaxTraefikHosts caps the Traefik host names kept per container.
const MaxTraefikHosts = 16

// Network is one engine network.
type Network struct {
	Name     string
	Driver   string
	Subnets  []string
	Internal bool
}

// ShareProto is a volume share's protocol.
type ShareProto string

// Share protocols.
const (
	ShareNFS ShareProto = "nfs"
	ShareSMB ShareProto = "smb"
)

// Share is a volume's network target: server and path only (design 8.2.4;
// Options.o is read for addr= alone, never kept).
type Share struct {
	Proto  ShareProto
	Server string
	// Path is the NFS export (":/" stripped to "/") or the "/share" of a
	// CIFS //server/share.
	Path string
}

// Volume is one named volume.
type Volume struct {
	Name   string
	Driver string
	// Share is set for a local-driver NFS or CIFS volume.
	Share *Share
}

// GapReason says why a part was not read.
type GapReason string

// Gap reasons.
const (
	GapForbidden GapReason = "forbidden"
	GapTimeout   GapReason = "timeout"
	GapFailed    GapReason = "failed"
)

// Gap is one part the read could not cover; What is a fixed word
// ("networks", "volumes", "mounts", "host-macs"), never response content.
type Gap struct {
	What   string
	Reason GapReason
}

// ObservationV2 is one decoded v2 read of a Docker engine.
type ObservationV2 struct {
	Host       string
	Source     string // SourceSSH, SourceProxy or SourceExporter
	Caps       Caps
	Engine     Engine
	Containers []ContainerV2 // sorted by Name, unique
	Networks   []Network     // sorted by Name, unique
	Volumes    []Volume      // sorted by Name, unique
	Gaps       []Gap
	// At is taken before the read.
	At time.Time
	// SMBIOS is the exporter's DMI product UUID, guest-read and so never a
	// claim: the mapper keeps it in its diagnostics for merge suggestions
	// only (design 8.2.5, 10.2). "" from other transports.
	SMBIOS string
}

// ObservedAt returns the read time (the collector's Observation).
func (o ObservationV2) ObservedAt() time.Time { return o.At }
