package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// Factory builds a source's reader from its saved record and its secrets,
// bound to the saved address and pin (design 6.5, 6.6). It dials nothing:
// the first request is the first Read (or Discover). Its error is a fixed
// sentence or sentinel; the collector logs only the reason word it maps to.
type Factory func(src sourcecfg.Source, sec sourcecfg.Secrets) (Reader, error)

// MemberSource is a Reader of a source with one scope per member (lead
// decision 17.1: one scope per Proxmox node). The collector calls Discover
// once per interval for the source's identity and member list (the node
// set), and reads each member through Member(name) in its own worker. Read
// of a MemberSource itself is never called.
type MemberSource interface {
	Reader
	// Discover returns the identity the source shows now (Name, and the
	// sorted member set in Members).
	Discover(ctx context.Context) (Identity, error)
	// Member returns the reader of one member's scope.
	Member(name string) Reader
}

// CodeReporter is an optional Reader method: the informational or
// warning codes the reader's last Read raised beside its observation (for
// example a broad proxy allowed by the admin's override keeps
// docker.proxy-broad as a standing warning).
type CodeReporter interface {
	Codes() []string
}

// closer is an optional Reader method that releases idle connections.
type closer interface{ Close() }

// Type is one registered source type: how to build its reader and its
// mapper.
type Type struct {
	NewReader Factory
	Map       Mapper
	// Deadline is the fetch deadline (design 9.4); 0: DockerDeadline for
	// docker, ProxmoxDeadline otherwise. It is never over interval/2.
	Deadline time.Duration
}

var (
	typesMu    sync.RWMutex
	registered = map[string]Type{}
)

// ErrType is a Register call with a bad name, a nil reader or mapper, or a
// name already registered.
var ErrType = errors.New("collect: bad or duplicate source type registration")

var typeName = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)

// Register adds a source type's reader factory and mapper for the
// collector (design 9.1). cmd/atlas registers the production types before
// it starts the Manager; a Manager built with Config.Types uses those
// instead. It panics on a bad or duplicate registration, as
// graph.RegisterSourceType's callers do.
func Register(typ string, newReader Factory, m Mapper) {
	if err := register(typ, Type{NewReader: newReader, Map: m}); err != nil {
		panic(err)
	}
}

func register(typ string, t Type) error {
	if !typeName.MatchString(typ) || t.NewReader == nil || t.Map == nil {
		return ErrType
	}
	typesMu.Lock()
	defer typesMu.Unlock()
	if _, dup := registered[typ]; dup {
		return ErrType
	}
	registered[typ] = t
	return nil
}

// Registered returns a copy of the registered types.
func Registered() map[string]Type {
	typesMu.RLock()
	defer typesMu.RUnlock()
	out := make(map[string]Type, len(registered))
	for k, v := range registered {
		out[k] = v
	}
	return out
}

// FetchError is a reader error the collector commits as Failed with Reason,
// a plain code word (design 9.3), raising Code beside it when set. Its text
// is the reason and code only: it never holds a remote body, an address or
// a secret.
type FetchError struct {
	Reason string
	Code   string
	// Detail is fixed-vocabulary detail an admin page may show beside the
	// code (an excess-privilege refusal's "privilege on path" list, see
	// ExcessPrivileges). It never holds a secret, an address or error text,
	// and it is never logged.
	Detail []string
}

func (e *FetchError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("collect: fetch failed (%s, %s)", e.Reason, e.Code)
	}
	return "collect: fetch failed (" + e.Reason + ")"
}

// Fail returns a FetchError for reason and code.
func Fail(reason, code string) error { return &FetchError{Reason: reason, Code: code} }
