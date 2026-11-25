// Package collect runs the A2 connectors: one worker per source scope
// reads (Reader), maps (Mapper) and commits (Committer) under a stamped
// clock (Clock). This file is the lane L0 contract (A2 design 9.1, 9.3,
// 9.4, 9.6, 9.7): the interfaces, the identity and diagnostics shapes, and
// the reason and code lists. The Manager, workers, status and Needs-you
// board are lane L5's.
package collect

import (
	"context"
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
)

// Observation is one decoded read of one source: proxmox.ObservationV2 or
// docker.ObservationV2. A mapper asserts the concrete type it was
// registered for and fails on any other.
type Observation interface {
	// ObservedAt is the read time, taken before the first request.
	ObservedAt() time.Time
}

// Reader does one source's I/O and allowlisted decode. An error is a core
// read failure; a partial read returns the observation with its Gaps.
type Reader interface {
	Read(ctx context.Context) (Observation, error)
}

// Mapper is a pure function from one observation to one batch of scope,
// the fetch outcome and the diagnostics. It never emits what its table
// refuses (design 1.6, 10.6). An error is a batch over its limits
// (graph.ErrOverLimit) or an observation of the wrong type. The final
// argument is the caller's monotonic scan clock in nanoseconds (nil disables
// timing); mappers set it on the batch before emitting any facets.
type Mapper func(Observation, graph.Scope, Identity, func() int64) (*graph.Batch, graph.Outcome, Diag, error)

// Committer is what a worker commits through; *store.Store satisfies it.
type Committer interface {
	Commit(store.Input, contract.Time) (store.CommitResult, error)
	State() store.State
	Graph() *graph.Graph
}

var _ Committer = (*store.Store)(nil)

// Clock stamps a fetch: the wall time T and the monotonic reading since
// process start, both from one time.Now() (design 4, 9.5).
type Clock interface {
	Stamp() (contract.Time, time.Duration)
}

// Identity is what binds a source to the system it first read (design 9.6):
// for Proxmox the cluster name (the node name when standalone) and the
// sorted node set; for Docker the engine ID, with no members. A later read
// with another Name, or a node set with no overlap, is identity-changed.
type Identity struct {
	Name    string
	Members []string
}

// IsZero reports whether no identity is recorded yet.
func (id Identity) IsZero() bool { return id.Name == "" && len(id.Members) == 0 }

// Diag is what a mapper reports beside the batch: the identity this read
// showed, counts by code (CountNameRefused and the others below, never
// input), the dotted codes this read raised, and supporting evidence that
// is never a claim.
type Diag struct {
	Identity Identity
	Counts   map[string]int
	Codes    []string
	// SMBIOS is a Docker exporter's guest-read DMI UUID: supporting evidence
	// for merge suggestions only (design 10.2, 10.4), never a claim.
	SMBIOS string
}

// Failed and Incomplete outcome reasons (design 9.2 to 9.4, 8.1.1, 8.1.3,
// 8.2.2, 8.2.3): plain code words, [a-z0-9-]{1,24}, so the store keeps them
// (anything else is blanked in the journal).
const (
	ReasonUnreachable     = "unreachable"
	ReasonAuth            = "auth"
	ReasonTLSPin          = "tls-pin"
	ReasonHostKey         = "host-key"
	ReasonTimeout         = "timeout"
	ReasonBadResponse     = "bad-response"
	ReasonOverLimit       = "over-limit"
	ReasonBudget          = "budget"
	ReasonRequestBudget   = "request-budget"
	ReasonIdentityChanged = "identity-changed"
	ReasonPaused          = "paused"
	ReasonInternal        = "internal"
	ReasonExcessPrivilege = "excess-privilege"
	ReasonProxyWritable   = "proxy-writable"
	ReasonProxyBroad      = "proxy-broad"
	ReasonSSHUnrestricted = "ssh-unrestricted"
)

// Reasons returns every outcome reason, in declaration order.
func Reasons() []string {
	return []string{ReasonUnreachable, ReasonAuth, ReasonTLSPin, ReasonHostKey, ReasonTimeout, ReasonBadResponse,
		ReasonOverLimit, ReasonBudget, ReasonRequestBudget, ReasonIdentityChanged, ReasonPaused, ReasonInternal,
		ReasonExcessPrivilege, ReasonProxyWritable, ReasonProxyBroad, ReasonSSHUnrestricted}
}

// ParkedReasons returns the reasons a worker parks on: no retry until a
// reconfigure or Retry (design 9.4).
func ParkedReasons() []string {
	return []string{ReasonAuth, ReasonTLSPin, ReasonHostKey, ReasonProxyWritable, ReasonProxyBroad,
		ReasonExcessPrivilege, ReasonSSHUnrestricted, ReasonIdentityChanged}
}

// Collector status and Needs-you codes (design 9.7, 9.8, 10.4, 10.6): each
// passes contract.ValidCode. The store's own source.* and needs codes are
// shown as they are and not listed here.
const (
	CodeHeldRefusal       = "source.held-refusal"
	CodeBlindRefusal      = "source.blind-refusal"
	CodeReadNarrowed      = "source.read-narrowed"
	CodeClaimScanSlow     = "source.claim-scan-slow"
	CodeOverLimit         = "source.over-limit"
	CodeBudget            = "collect.budget"
	CodeTrimmed           = "collect.trimmed"
	CodeIdentityChanged   = "collect.identity-changed"
	CodeAuthFailed        = "source.auth-failed"
	CodePinChanged        = "source.pin-changed"
	CodeHostKeyChanged    = "source.hostkey-changed"
	CodeTableRevised      = "source.table-revised"
	CodeSourcesDamaged    = "collect.sources-damaged"
	CodeExcessPrivilege   = "proxmox.excess-privilege"
	CodeAgentUnavailable  = "proxmox.agent-unavailable"
	CodeProxyWritable     = "docker.proxy-writable"
	CodeProxyBroad        = "docker.proxy-broad"
	CodeSSHUnrestricted   = "docker.ssh-unrestricted"
	CodeEngineIDDuplicate = "docker.engine-id-duplicate"
	CodeTransportV1       = "docker.transport-v1"
	CodeSuggestMerge      = "suggest.merge"
)

// Codes returns every collector code, in declaration order.
func Codes() []string {
	return []string{CodeHeldRefusal, CodeBlindRefusal, CodeReadNarrowed, CodeClaimScanSlow, CodeOverLimit, CodeBudget,
		CodeTrimmed, CodeIdentityChanged, CodeAuthFailed, CodePinChanged, CodeHostKeyChanged, CodeTableRevised,
		CodeSourcesDamaged, CodeExcessPrivilege, CodeAgentUnavailable, CodeProxyWritable, CodeProxyBroad,
		CodeSSHUnrestricted, CodeEngineIDDuplicate, CodeTransportV1, CodeSuggestMerge}
}

// Mapper count codes (Diag.Counts; design 8.2, 9.3, 10.1 to 10.4): plain
// code words, counts only.
const (
	CountNameRefused       = "name-refused"
	CountDiskSerialRefused = "disk-serial-refused"
	CountTrimmed           = "trimmed"
	CountTraefikDropped    = "traefik-dropped"
	CountEngineIDDropped   = "engine-id-dropped"
	CountOverCap           = "over-cap"
)

// Counts returns every mapper count code, in declaration order.
func Counts() []string {
	return []string{CountNameRefused, CountDiskSerialRefused, CountTrimmed, CountTraefikDropped, CountEngineIDDropped,
		CountOverCap}
}

// Timing defaults (design 9.4 and 16.3).
const (
	DefaultInterval     = 300 * time.Second
	MinInterval         = 60 * time.Second
	MaxInterval         = 3600 * time.Second
	MaxBackoff          = 30 * time.Minute
	DefaultConcurrency  = 4
	MaxConcurrency      = 16
	ReadNowEvery        = 60 * time.Second
	ProxmoxDeadline     = 90 * time.Second
	DockerDeadline      = 30 * time.Second
	BuildDeadline       = 10 * time.Second
	ClaimScanSlow       = time.Second
	SelfCheckEvery      = 24 * time.Hour
	ShutdownWait        = 10 * time.Second
	PerFacetClaimBudget = graph.SizeBoundClaims
)
