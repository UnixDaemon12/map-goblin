package collect

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/docker/dockerssh"
	"github.com/UnixDaemon12/atlas/internal/docker/engine"
	"github.com/UnixDaemon12/atlas/internal/docker/exportclient"
	"github.com/UnixDaemon12/atlas/internal/proxmox"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// RequestTimeout is the per-request timeout of the A2 readers (design 9.4).
const RequestTimeout = 10 * time.Second

// readerFail maps a reader package's reason word to a FetchError ("" or
// a word the store would blank is internal).
func readerFail(reason string) error {
	if !validCodeWord(reason) {
		reason = ReasonInternal
	}
	return Fail(reason, codeOfReason(reason))
}

// ErrMemberGone is a member read of a member the source no longer lists (a
// Proxmox node removed from its cluster). It never parks the source: the
// member's worker commits OutcomeRemoved for its scope and stops (design
// 9.3, 17.1).
var ErrMemberGone = errors.New("collect: the member is no longer part of the source")

// maxPrivDetail caps the excess privileges an excess-privilege refusal
// carries for the pages.
const maxPrivDetail = 32

// excessFail is the excess-privilege refusal, carrying each excess
// privilege as "Privilege on /path" (Proxmox's fixed privilege names and
// the token's ACL paths; never a secret) for the Test and source pages.
func excessFail(excess []proxmox.PathPrivilege) error {
	fe := &FetchError{Reason: ReasonExcessPrivilege, Code: CodeExcessPrivilege}
	for _, p := range excess {
		if len(fe.Detail) == maxPrivDetail {
			fe.Detail = append(fe.Detail, "and more")
			break
		}
		if !privWord(p.Privilege, false) || !privWord(p.Path, true) {
			continue
		}
		fe.Detail = append(fe.Detail, p.Privilege+" on "+p.Path)
	}
	return fe
}

// privWord keeps a privilege name ([A-Za-z.]) or an ACL path
// ([A-Za-z0-9/_.-], starting with "/") of at most 128 bytes.
func privWord(s string, path bool) bool {
	if s == "" || len(s) > 128 || (path && s[0] != '/') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '.':
		case path && (c >= '0' && c <= '9' || c == '/' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// ExcessPrivileges returns the excess privileges an excess-privilege
// refusal carries ("Privilege on /path"), or nil.
func ExcessPrivileges(err error) []string {
	var fe *FetchError
	if errors.As(err, &fe) && fe.Reason == ReasonExcessPrivilege {
		return slices.Clone(fe.Detail)
	}
	return nil
}

// NewProxmoxReader is the proxmox Factory (design 8.1, 17.1): a
// MemberSource whose members are the cluster's nodes. The token goes only
// to the saved address and pin: sourcecfg.Dial checks the secrets'
// binding here and again in the reader's Bind hook, before any connection.
func NewProxmoxReader(src sourcecfg.Source, sec sourcecfg.Secrets) (Reader, error) {
	if src.Type != sourcecfg.TypeProxmox || src.Transport != sourcecfg.TransportAPI {
		return nil, Fail(ReasonInternal, "")
	}
	addr, pin, bind := src.Addr, src.Pin, sec.Binding()
	tgt, err := sourcecfg.Dial(addr, pin, bind)
	if err != nil {
		return nil, err
	}
	s, ok := sec.Get(sourcecfg.SecretToken)
	if !ok {
		return nil, sourcecfg.ErrSecretMissing
	}
	raw := s.Reveal()
	tok, err := proxmox.NewToken(src.User, raw)
	clear(raw)
	if err != nil {
		return nil, Fail(ReasonAuth, CodeAuthFailed)
	}
	rd, err := proxmox.NewReader(proxmox.ReaderConfig{BaseURL: tgt.URL(), Fingerprint: pin, Token: tok,
		Timeout: RequestTimeout,
		Bind: func(base, fp string) error {
			t, err := sourcecfg.Dial(addr, fp, bind)
			if err != nil {
				return err
			}
			if t.URL() != base {
				return sourcecfg.ErrAddressChanged
			}
			return nil
		}})
	if err != nil {
		if err == sourcecfg.ErrAddressChanged {
			return nil, err
		}
		return nil, readerFail(proxmox.FailReason(err))
	}
	return &pveSource{r: rd}, nil
}

type pveSource struct{ r *proxmox.Reader }

// Read is never called on a MemberSource.
func (p *pveSource) Read(context.Context) (Observation, error) { return nil, Fail(ReasonInternal, "") }

func (p *pveSource) Close() { p.r.Close() }

// Discover lists the nodes and gives the identity (design 9.6): the cluster
// name, or the node's name when standalone, and the sorted node set.
// A token holding more than the 16.2 role is refused.
func (p *pveSource) Discover(ctx context.Context) (Identity, error) {
	d, err := p.r.Discover(ctx)
	if errors.Is(err, proxmox.ErrExcessPrivilege) || err == nil && len(d.Privileges.Excess) > 0 {
		return Identity{}, excessFail(d.Privileges.Excess)
	}
	if err != nil {
		return Identity{}, readerFail(proxmox.FailReason(err))
	}
	var id Identity
	for _, n := range d.Nodes {
		id.Members = append(id.Members, n.Name)
	}
	slices.Sort(id.Members)
	id.Name = d.Cluster
	if id.Name == "" && len(id.Members) == 1 {
		id.Name = id.Members[0]
	}
	return id, nil
}

func (p *pveSource) Member(name string) Reader { return &pveNode{r: p.r, node: name} }

type pveNode struct {
	r    *proxmox.Reader
	node string

	mu    sync.Mutex
	codes []string
}

// Read reads one node: an ObservationV2 holding that node only, which
// pvemap maps into the node's scope. A node the cluster no longer lists is
// ErrMemberGone, never a parked identity change. A token that cannot read
// guest agent addresses raises proxmox.agent-unavailable (informational,
// design 9.7): the 16.2 role holds no agent privilege.
func (n *pveNode) Read(ctx context.Context) (Observation, error) {
	nr, err := n.r.ReadNode(ctx, n.node)
	switch {
	case errors.Is(err, proxmox.ErrNodeGone):
		return nil, ErrMemberGone
	case errors.Is(err, proxmox.ErrExcessPrivilege) || err == nil && len(nr.Privileges.Excess) > 0:
		return nil, excessFail(nr.Privileges.Excess)
	case err != nil:
		return nil, readerFail(proxmox.FailReason(err))
	}
	n.mu.Lock()
	n.codes = nil
	if !nr.Privileges.Agent {
		n.codes = []string{CodeAgentUnavailable}
	}
	n.mu.Unlock()
	return nr.Obs, nil
}

// Codes returns the informational codes of the last read.
func (n *pveNode) Codes() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.codes)
}

// NewDockerReader is the docker Factory (design 8.2, 16.1): the SSH key,
// the socket proxy or the exporter, by transport. The secrets go only to
// the saved address and pin (sourcecfg.Dial before the transport is built).
// The proxy's two-tier self-check and the SSH self-check run before the
// first read and every SelfCheckEvery; a refused verdict fails the read
// with its parked reason, and a check that cannot run fails closed.
func NewDockerReader(src sourcecfg.Source, sec sourcecfg.Secrets) (Reader, error) {
	if src.Type != sourcecfg.TypeDocker {
		return nil, Fail(ReasonInternal, "")
	}
	tgt, err := sourcecfg.Dial(src.Addr, src.Pin, sec.Binding())
	if err != nil {
		return nil, err
	}
	host := src.Addr.Host()
	if host == "" {
		host = "localhost"
	}
	reveal := func(name string) (docker.Secret, bool) {
		s, ok := sec.Get(name)
		if !ok {
			return docker.Secret{}, false
		}
		raw := s.Reveal()
		defer clear(raw)
		return docker.NewSecret(raw), true
	}
	switch src.Transport {
	case sourcecfg.TransportSSH:
		key, ok := reveal(sourcecfg.SecretSSHKey)
		if !ok {
			return nil, sourcecfg.ErrSecretMissing
		}
		c, err := dockerssh.New(dockerssh.Config{Addr: tgt.HostPort(), User: src.User, Host: host, Key: key,
			HostKey: src.Pin, Timeout: DockerDeadline})
		if err != nil {
			return nil, readerFail(dockerssh.ReasonFor(err))
		}
		return &dockerReader{read: c.ReadV2, reason: dockerssh.ReasonFor, check: func(ctx context.Context) error {
			v, err := c.SelfCheck(ctx)
			if err != nil {
				return readerFail(dockerssh.ReasonFor(err))
			}
			if !v.Restricted() {
				return Fail(v.Reason(), v.Code())
			}
			return nil
		}}, nil
	case sourcecfg.TransportProxy:
		cfg := engine.Config{Endpoint: tgt.URL(), Host: host, AllowPlainHTTP: src.AllowPlainHTTP, Timeout: RequestTimeout}
		if tgt.Scheme() == sourcecfg.SchemeHTTPS {
			cfg.Fingerprint = src.Pin
			if src.CertPEM != "" {
				cfg.ClientCert = []byte(src.CertPEM)
				if k, ok := reveal(sourcecfg.SecretClientKey); ok {
					cfg.ClientKey = k
				}
			}
		}
		c, err := engine.New(cfg)
		if err != nil {
			return nil, readerFail(engine.ReasonFor(err))
		}
		allowBroad := src.AllowBroad
		d := &dockerReader{read: c.ReadV2, reason: engine.ReasonFor}
		d.check = func(ctx context.Context) error {
			v, err := c.SelfCheck(ctx)
			if err != nil {
				return readerFail(engine.ReasonFor(err))
			}
			if !v.Allows(allowBroad) {
				return Fail(v.Reason(allowBroad), v.Code())
			}
			if c := v.Code(); c != "" {
				d.setStanding(c) // a broad proxy kept by the admin's override
			}
			return nil
		}
		return d, nil
	case sourcecfg.TransportExporter:
		tok, ok := reveal(sourcecfg.SecretExporterToken)
		if !ok {
			return nil, sourcecfg.ErrSecretMissing
		}
		c, err := exportclient.New(exportclient.Config{BaseURL: tgt.URL(), Host: host, Token: tok, Fingerprint: src.Pin,
			Timeout: RequestTimeout})
		if err != nil {
			return nil, readerFail(exportclient.ReasonFor(err))
		}
		return &dockerReader{read: c.ReadV2, reason: exportclient.ReasonFor}, nil
	}
	return nil, Fail(ReasonInternal, "")
}

// dockerReader runs a self-check when due, then one v2 read.
type dockerReader struct {
	read   func(context.Context) (docker.ObservationV2, docker.Stats, error)
	reason func(error) string
	check  func(context.Context) error
	now    func() time.Time

	mu       sync.Mutex
	checked  time.Time
	standing string
}

func (d *dockerReader) setStanding(c string) {
	d.mu.Lock()
	d.standing = c
	d.mu.Unlock()
}

func (d *dockerReader) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// Read runs the self-check first when it never ran or ran SelfCheckEvery
// ago, then reads.
func (d *dockerReader) Read(ctx context.Context) (Observation, error) {
	if d.check != nil {
		d.mu.Lock()
		due := d.checked.IsZero() || d.clock().Sub(d.checked) >= SelfCheckEvery
		d.mu.Unlock()
		if due {
			if err := d.check(ctx); err != nil {
				return nil, err
			}
			d.mu.Lock()
			d.checked = d.clock()
			d.mu.Unlock()
		}
	}
	o, _, err := d.read(ctx)
	if err != nil {
		return nil, readerFail(d.reason(err))
	}
	return o, nil
}

// Codes returns the standing warning of the last self-check.
func (d *dockerReader) Codes() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.standing == "" {
		return nil
	}
	return []string{d.standing}
}
