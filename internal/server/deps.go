package server

import (
	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// SourceAdmin is what the Sources pages read and change in the sealed
// source registry; *sourcecfg.Registry satisfies it. Nil means no master
// key: the pages say so and every source POST is refused.
type SourceAdmin interface {
	Sources() []sourcecfg.Source
	Source(id string) (sourcecfg.Source, bool)
	Add(sp sourcecfg.Spec, typed map[string]sourcecfg.Secret) (sourcecfg.Source, error)
	Update(id string, sp sourcecfg.Spec, typed map[string]sourcecfg.Secret, passwordOK bool) (sourcecfg.Source, error)
	Remove(id string) error
	SetEnabled(id string, on bool) error
	Secrets(id string) (sourcecfg.Secrets, error)
	TestSecrets(id string, form sourcecfg.Spec, typed map[string]sourcecfg.Secret, passwordOK bool) (sourcecfg.Secrets, sourcecfg.Decision, error)
	EachSecret(fn func(src sourcecfg.Source, name string, s sourcecfg.Secret)) error
}

var _ SourceAdmin = (*sourcecfg.Registry)(nil)

// Collector is what the pages ask of the running collector;
// *collect.Manager satisfies it. Nil means it was not built (no master
// key, or the store did not open).
type Collector interface {
	Status(id string) (collect.SourceStatus, bool)
	Statuses() []collect.SourceStatus
	Board() []collect.Need
	SMBIOS() map[string]string
	Reconfigure(id string) error
	Pause(id string) error
	Resume(id string) error
	Remove(id string) error
	ReadNow(id string) error
	Retry(id string) error
	SameMachine(id string) error
	AcceptClock() error
	// Decide commits one admin decision (a merge suggestion's answer or a
	// Runs on placement) through the store.
	Decide(d graph.Decision) error
	// AcceptDrop accepts a source scope's narrowed read (design 9.3, 10.6).
	AcceptDrop(id, scope string) error
}

var _ Collector = (*collect.Manager)(nil)

// GraphStore is what the Inventory, Map and Needs-you pages read of the
// graph store; *store.Store satisfies it. Nil means no store is open: every
// count is unknown.
type GraphStore interface {
	Graph() *graph.Graph
	State() store.State
}

var _ GraphStore = (*store.Store)(nil)

// TestResult is what a connection test returns (A2 design 6.5): an
// outcome code, counts and the identity, never a remote body or error
// text.
type TestResult struct {
	// Outcome is "ok", or the plain reason word the read failed with
	// (collect.Reason*, or address-changed, secret-missing, internal).
	Outcome string
	// Identity is the identity the source showed: the Proxmox cluster (or
	// standalone node) name, or the Docker engine ID.
	Identity string
	// Members is the number of Proxmox nodes the source listed.
	Members int
	// Facets is the number of things one read would record (Docker).
	Facets int
	// Codes are the warning codes the read raised (for example
	// docker.proxy-broad under the admin's override).
	Codes []string
	// Privileges are a refused Proxmox token's excess privileges, each
	// "Privilege on /path" (fixed vocabulary, never a secret).
	Privileges []string
}

// ProbeResult is what the server at an address offered, read without
// sending any secret: a TLS leaf certificate's SHA-256, or an SSH host key
// (its authorized_keys form and its SHA256: fingerprint).
type ProbeResult struct {
	TLSPin      string
	HostKeyLine string
	HostKeyFP   string
}
