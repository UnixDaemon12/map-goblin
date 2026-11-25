// Package types holds the A2 source-type tables (design 10.1, 10.2, 17):
// the proxmox and docker graph.SourceType rows, registered for production
// in init, and the Emitter both mappers build their batches through, so a
// mapper never emits what its table refuses (design 1.6, 10.6).
//
// One scope is one Proxmox node or one Docker engine (design 17.1). Each
// table's MaxFacets is set from graph.SizeBound with the mappers' real
// length bounds (KindRule.MaxNative, ClassBudget), so the design-12 size
// rule holds; TestSourceTypeSectionBudget checks it. A node or engine with
// more objects than its scope's cap is refused whole by its mapper.
//
// This package imports no collector package, so the collector may import
// it; the count and code words it writes equal the collector's (checked in
// the tests).
package types

import (
	"fmt"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Source type names (the scope string is atlas.<type>.<n>).
const (
	Proxmox = "proxmox"
	Docker  = "docker"
)

// Proxmox native-key types (design 10.1; one scope per node, so no node
// name appears in a key other than the node's own).
const (
	NativeNode    = "node"
	NativeVM      = "vm"
	NativeCT      = "ct"
	NativeStorage = "storage"
	NativeDisk    = "disk"
	NativeZPool   = "zpool"
	NativeBridge  = "bridge"
	NativeVLAN    = "vlan"
	NativeNFS     = "nfs"
	NativeSMB     = "smb"
)

// Docker native-key types (design 10.2).
const (
	NativeEngine = "engine"
	NativeCtr    = "ctr"
	NativePort   = "port"
	NativeNet    = "net"
	NativeVol    = "vol"
)

// Proxmox fields (design 10.1).
const (
	FieldSMBIOS    = "smbios"
	FieldVMGen     = "vmgen"
	FieldCTUID     = "ct-uid"
	FieldDisk      = "disk"
	FieldNICMAC    = "nic-mac"
	FieldStaticIP  = "static-ip"
	FieldNodeIP    = "node-ip"
	FieldGuestIP   = "guest-ip"
	FieldNodeName  = "node-name"
	FieldGuestName = "guest-name"
	FieldShare     = "share"
)

// Docker fields (design 10.2). FieldShare is shared with proxmox.
const (
	FieldEngineID     = "engine-id"
	FieldCtrUID       = "ctr-uid"
	FieldEngineMAC    = "engine-mac"
	FieldEngineName   = "engine-name"
	FieldCtrIP        = "ctr-ip"
	FieldCtrMAC       = "ctr-mac"
	FieldMacvlanMAC   = "macvlan-mac"
	FieldPortEndpoint = "port-endpoint"
)

// Proxmox edge reasons (design 10.1).
const (
	ReasonGuestOnNode    = "pve.guest-on-node"
	ReasonDiskOnStorage  = "pve.disk-on-storage"
	ReasonMountOnStorage = "pve.mount-on-storage"
	ReasonStorageOnNode  = "pve.storage-on-node"
	ReasonDiskOnNode     = "pve.disk-on-node"
	ReasonStorageOnShare = "pve.storage-on-share"
	ReasonStorageOnPool  = "pve.storage-on-pool"
	ReasonPoolOnDisk     = "pve.pool-on-disk"
	ReasonNICOnBridge    = "pve.nic-on-bridge"
	ReasonNICOnVLAN      = "pve.nic-on-vlan"
	ReasonNodeOnBridge   = "pve.node-on-bridge"
	ReasonVLANOnBridge   = "pve.vlan-on-bridge"
	ReasonBridgeOnNode   = "pve.bridge-on-node"
)

// Docker edge reasons (design 10.2).
const (
	ReasonCtrOnEngine = "docker.ctr-on-engine"
	ReasonPortOfCtr   = "docker.port-of-ctr"
	ReasonCtrOnNet    = "docker.ctr-on-net"
	ReasonNetOnEngine = "docker.net-on-engine"
	ReasonCtrMountVol = "docker.ctr-mount-vol"
	ReasonVolOnEngine = "docker.vol-on-engine"
	ReasonVolOnShare  = "docker.vol-on-share"
)

// Native value bounds in bytes (KindRule.MaxNative): the longest value a
// mapper emits after the '/'. Batch refuses a longer one, the mapper counts
// it name-refused first, and SizeBound sizes the table by them.
const (
	// MaxNodeName: a Proxmox node name is one DNS label.
	MaxNodeName = 63
	// MaxPVEHostNative bounds node/<name>, vm/<vmid> and ct/<vmid>.
	MaxPVEHostNative = MaxNodeName
	// MaxPVEStorageNative bounds storage/<id>, disk/<dev> and zpool/<pool>.
	MaxPVEStorageNative = 64
	// MaxPVENetNative bounds bridge/<iface> and vlan/<bridge>/<tag>: an
	// interface name is at most 15 bytes, a tag four digits.
	MaxPVENetNative = 24
	// MaxShareNative bounds nfs/<host><path> and smb/<host><path>.
	MaxShareNative = 96
	// MaxCtrName bounds ctr/<name>.
	MaxCtrName = 96
	// MaxPortNative bounds port/<ctr>/<proto>/<port>.
	MaxPortNative = MaxCtrName + len("/sctp/65535")
	// MaxDockerNetNative bounds net/<name>.
	MaxDockerNetNative = 64
	// MaxVolNative bounds vol/<name>.
	MaxVolNative = 64
)

// DockerEdgesPerContainer is the realistic per-container edge bound the
// docker table's MaxEdges is sized with (design 12, 17.1): runs-on its
// engine, four network attachments and eight named-volume mounts. Every
// other docker facet lists at most two edges. The decoder's worst case
// (1 + docker.MaxNetworks + docker.MaxMountsPerContainer = 65 per
// container) is not charged to every facet: an engine whose edges pass
// MaxEdges is refused whole by the mapper (source.over-limit), never
// truncated, as for MaxFacets.
const DockerEdgesPerContainer = 1 + 4 + 8

// Batch caps (design 12, 17.1). Facets and edges are sized separately
// against the size rule MaxFacets x max(F+T+S, 2F+S) + MaxEdges x E <
// 0.75 x MaxSectionBytes, with F, T, S from SizeBound and E from
// EdgeSizeBound per edge. MaxEdges is MaxFacets times the type's
// per-facet edge bound (proxmox: six; docker: DockerEdgesPerContainer),
// and MaxFacets the largest round value the rule then allows (the tests
// print the arithmetic and check MaxFacets is within 10% of it), both
// well below MaxEntities/8. Docker: 600 x 14,823 + 7,800 x 396 =
// 11,982,600 < 12,582,912, so an ordinary engine (120 containers, 10
// networks, 60 volumes, 40 published services: 291 objects) fits twice.
const (
	ProxmoxMaxFacets = 1050
	ProxmoxMaxEdges  = 6 * ProxmoxMaxFacets
	DockerMaxFacets  = 600
	DockerMaxEdges   = DockerEdgesPerContainer * DockerMaxFacets
)

// Per-facet claim budgets (design 10.3, THOUGHTS founding set): one strong
// uid type per facet (ClassUID 1), and every class the table uses has a
// budget, so SizeBound counts a real worst case. A facet over a MAC, IP or
// endpoint budget gets none of those claims (counted trimmed); see Emitter.
var (
	proxmoxBudget = map[graph.ClaimClass]int{
		graph.ClassUID: 1, graph.ClassMAC: 6, graph.ClassIP: 8, graph.ClassHostname: 1, graph.ClassShare: 1,
	}
	dockerBudget = map[graph.ClaimClass]int{
		graph.ClassUID: 1, graph.ClassMAC: 6, graph.ClassIP: 8, graph.ClassEndpoint: 4, graph.ClassHostname: 1,
		graph.ClassShare: 1,
	}
)

// MaxClaimsPerFacet is both tables' per-facet raw claim cap: the graph's
// default budget (collect.PerFacetClaimBudget).
const MaxClaimsPerFacet = graph.SizeBoundClaims

// ProxmoxTable returns the proxmox table (design 10.1), as registered.
func ProxmoxTable() graph.SourceType {
	return graph.SourceType{
		Name: Proxmox, Rank: 10, Authority: 10,
		MaxFacets: ProxmoxMaxFacets, MaxEdges: ProxmoxMaxEdges,
		MaxBatchClaimBytes: graph.DefaultMaxBatchClaimBytes,
		MaxClaimsPerFacet:  MaxClaimsPerFacet,
		ClassBudget:        cloneBudget(proxmoxBudget),
		Kinds: map[contract.Kind]graph.KindRule{
			contract.KindHost: graph.KindRule{Natives: []string{NativeNode, NativeVM, NativeCT},
				Forms: []string{"physical", "vm", "lxc"}, Attrs: []string{"run", "os"}, Authoritative: true,
				MaxNative: MaxPVEHostNative},
			contract.KindStorage: graph.KindRule{Natives: []string{NativeStorage, NativeDisk, NativeZPool},
				Forms: []string{"pve-storage", "disk", "pool"}, Attrs: []string{"health", "fill_pct"}, Authoritative: true,
				MaxNative: MaxPVEStorageNative},
			contract.KindNetwork: graph.KindRule{Natives: []string{NativeBridge, NativeVLAN},
				Forms: []string{"bridge", "vlan"}, Attrs: []string{"vlan", "cidr"}, Authoritative: true,
				MaxNative: MaxPVENetNative},
			contract.KindShare: graph.KindRule{Natives: []string{NativeNFS, NativeSMB}, Ref: true,
				MaxNative: MaxShareNative},
		},
		Rels: []graph.RelRule{
			{Rel: contract.RelRunsOn, From: contract.KindHost, To: contract.KindHost, Reasons: []string{ReasonGuestOnNode}},
			{Rel: contract.RelStoredOn, From: contract.KindHost, To: contract.KindStorage,
				Reasons: []string{ReasonDiskOnStorage, ReasonMountOnStorage}},
			{Rel: contract.RelRunsOn, From: contract.KindStorage, To: contract.KindHost,
				Reasons: []string{ReasonStorageOnNode, ReasonDiskOnNode}},
			{Rel: contract.RelStoredOn, From: contract.KindStorage, To: contract.KindShare, Reasons: []string{ReasonStorageOnShare}},
			{Rel: contract.RelStoredOn, From: contract.KindStorage, To: contract.KindStorage,
				Reasons: []string{ReasonStorageOnPool, ReasonPoolOnDisk}},
			{Rel: contract.RelConnectedVia, From: contract.KindHost, To: contract.KindNetwork,
				Reasons: []string{ReasonNICOnBridge, ReasonNICOnVLAN, ReasonNodeOnBridge}},
			{Rel: contract.RelMemberOf, From: contract.KindNetwork, To: contract.KindNetwork, Reasons: []string{ReasonVLANOnBridge}},
			{Rel: contract.RelRunsOn, From: contract.KindNetwork, To: contract.KindHost, Reasons: []string{ReasonBridgeOnNode}},
		},
		Fields: map[string]graph.FieldRule{
			FieldSMBIOS:    {Class: graph.ClassUID, Strength: graph.Strong},
			FieldVMGen:     {Class: graph.ClassUID, Strength: graph.Strong},
			FieldCTUID:     {Class: graph.ClassUID, Strength: graph.Strong},
			FieldDisk:      {Class: graph.ClassUID, Strength: graph.Strong},
			FieldNICMAC:    {Class: graph.ClassMAC, Strength: graph.Strong},
			FieldStaticIP:  {Class: graph.ClassIP, Strength: graph.Medium},
			FieldNodeIP:    {Class: graph.ClassIP, Strength: graph.Medium},
			FieldGuestIP:   {Class: graph.ClassIP, Strength: graph.Weak},
			FieldNodeName:  {Class: graph.ClassHostname, Strength: graph.Weak},
			FieldGuestName: {Class: graph.ClassHostname, Strength: graph.Weak},
			FieldShare:     {Class: graph.ClassShare, Strength: graph.Medium},
		},
	}
}

// DockerTable returns the docker table (design 10.2), as registered. No
// field read inside a guest is Strong (design 1.2): only the engine's own
// ID and the container uid derived from it are; an exporter SMBIOS value
// is never a field.
func DockerTable() graph.SourceType {
	return graph.SourceType{
		Name: Docker, Rank: 30, Authority: 30,
		MaxFacets: DockerMaxFacets, MaxEdges: DockerMaxEdges,
		MaxBatchClaimBytes: graph.DefaultMaxBatchClaimBytes,
		MaxClaimsPerFacet:  MaxClaimsPerFacet,
		ClassBudget:        cloneBudget(dockerBudget),
		Kinds: map[contract.Kind]graph.KindRule{
			contract.KindHost:      {Natives: []string{NativeEngine}, Attrs: []string{"os"}, MaxNative: 1},
			contract.KindContainer: {Natives: []string{NativeCtr}, Attrs: []string{"run", "image"}, Authoritative: true, MaxNative: MaxCtrName},
			contract.KindService:   {Natives: []string{NativePort}, Attrs: []string{"port", "proto"}, Authoritative: true, MaxNative: MaxPortNative},
			contract.KindNetwork: {Natives: []string{NativeNet}, Forms: []string{"bridge", "private"}, Attrs: []string{"cidr"},
				Authoritative: true, MaxNative: MaxDockerNetNative},
			contract.KindStorage: {Natives: []string{NativeVol}, Forms: []string{"volume"}, Authoritative: true, MaxNative: MaxVolNative},
			contract.KindShare:   {Natives: []string{NativeNFS, NativeSMB}, Ref: true, MaxNative: MaxShareNative},
		},
		Rels: []graph.RelRule{
			{Rel: contract.RelRunsOn, From: contract.KindContainer, To: contract.KindHost, Reasons: []string{ReasonCtrOnEngine}},
			{Rel: contract.RelRunsOn, From: contract.KindService, To: contract.KindContainer, Reasons: []string{ReasonPortOfCtr}},
			{Rel: contract.RelConnectedVia, From: contract.KindContainer, To: contract.KindNetwork, Reasons: []string{ReasonCtrOnNet}},
			{Rel: contract.RelRunsOn, From: contract.KindNetwork, To: contract.KindHost, Reasons: []string{ReasonNetOnEngine}},
			{Rel: contract.RelStoredOn, From: contract.KindContainer, To: contract.KindStorage, Reasons: []string{ReasonCtrMountVol}},
			{Rel: contract.RelRunsOn, From: contract.KindStorage, To: contract.KindHost, Reasons: []string{ReasonVolOnEngine}},
			{Rel: contract.RelStoredOn, From: contract.KindStorage, To: contract.KindShare, Reasons: []string{ReasonVolOnShare}},
		},
		Fields: map[string]graph.FieldRule{
			FieldEngineID:     {Class: graph.ClassUID, Strength: graph.Strong},
			FieldCtrUID:       {Class: graph.ClassUID, Strength: graph.Strong},
			FieldEngineMAC:    {Class: graph.ClassMAC, Strength: graph.Medium},
			FieldEngineName:   {Class: graph.ClassHostname, Strength: graph.Weak},
			FieldCtrIP:        {Class: graph.ClassIP, Strength: graph.Medium},
			FieldCtrMAC:       {Class: graph.ClassMAC, Strength: graph.Medium},
			FieldMacvlanMAC:   {Class: graph.ClassMAC, Strength: graph.Medium},
			FieldPortEndpoint: {Class: graph.ClassEndpoint, Strength: graph.Medium},
			FieldShare:        {Class: graph.ClassShare, Strength: graph.Medium},
		},
	}
}

func cloneBudget(m map[graph.ClaimClass]int) map[graph.ClaimClass]int {
	out := make(map[graph.ClaimClass]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Table returns the registered table of a type this package owns.
func Table(typ string) (graph.SourceType, bool) {
	switch typ {
	case Proxmox:
		return ProxmoxTable(), true
	case Docker:
		return DockerTable(), true
	}
	return graph.SourceType{}, false
}

func init() {
	for _, t := range []graph.SourceType{ProxmoxTable(), DockerTable()} {
		if err := graph.RegisterSourceType(t); err != nil {
			panic(fmt.Sprintf("types: register %s: %v", t.Name, err))
		}
	}
}
