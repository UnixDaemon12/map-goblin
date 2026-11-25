package proxmox

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// getFunc makes one GET of an allowlisted API path. A non-200 status comes
// back with a nil body and a nil error.
type getFunc func(ctx context.Context, path string) (int, []byte, error)

// errBudget is a request refused by the fetch's request budget.
var errBudget = errors.New("proxmox: request budget spent")

// The request budget of one fetch (design 8.1.1):
// 5 + 5*nodes + guests + agentGuests + pools, capped at MaxRequestsV2. A
// node read is one node's scope (design 17.1), so nodes is 1. The fixed 5
// are permissions, version, cluster status, the guest list and /storage;
// the per-node 5 are the node's storage, network, disk and ZFS lists, with
// one spare. Where /cluster/resources is unavailable the node's qemu and
// lxc lists add fallbackRequests. A Discover is the fixed part only.
const (
	fixedRequests    = 5
	perNodeRequests  = 5
	fallbackRequests = 2
)

// fetcher is one fetch: Discover, or one node's read.
type fetcher struct {
	g          getFunc
	node       string
	allowAgent bool
	clock      func() time.Time
	// guestAudit says the token's permissions hold VM.Audit over every
	// guest (judgePermissions); without it no guest list is trusted.
	guestAudit bool
	// budget is the hard cap on the fetch's requests (MaxRequestsV2 in
	// production); limit is the formula's allowance so far, grown as the
	// fetch learns its guests, agent guests and pools.
	budget int

	used  atomic.Int64
	limit atomic.Int64
	mu    sync.Mutex
	gaps  []Gap
}

// allow grows the fetch's allowance by n requests.
func (f *fetcher) allow(n int) { f.limit.Add(int64(n)) }

func (f *fetcher) get(ctx context.Context, p string) (int, []byte, error) {
	if f.used.Add(1) > min(f.limit.Load(), int64(f.budget)) {
		f.gap(Gap{What: "request-budget", Node: f.node, Reason: GapFailed})
		return 0, nil, errBudget
	}
	return f.g(ctx, p)
}

func (f *fetcher) gap(g Gap) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.gaps, g) {
		f.gaps = append(f.gaps, g)
	}
}

// fatal reports whether a failed request stops the whole fetch whatever
// area it was for: a pin mismatch, a 401, a cancelled or expired fetch, or
// a request outside the allowlist (a bug).
func fatal(ctx context.Context, status int, err error) error {
	switch {
	case errors.Is(err, ErrPin):
		return ErrPin
	case errors.Is(err, ErrNotAllowed):
		return ErrNotAllowed
	case ctx.Err() != nil:
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrTimeout
		}
		return ctx.Err()
	case err == nil && status == http.StatusUnauthorized:
		return ErrAuth
	}
	return nil
}

// coreErr is the error of an ungated core read (permissions, version) that
// did not answer 200, and of a gated read that failed other than with a 403
// (gatedResult).
func coreErr(status int, err error) error {
	switch {
	case errors.Is(err, ErrTimeout):
		return ErrTimeout
	case errors.Is(err, errTooLarge):
		return ErrResponse
	case errors.Is(err, errBudget):
		return ErrOverLimit
	case err != nil:
		return ErrTransport
	case status == http.StatusForbidden:
		return ErrAuth
	}
	return ErrStatus
}

// gapReason is the Gap reason of an optional read that did not answer 200.
func gapReason(status int, err error) GapReason {
	switch {
	case errors.Is(err, ErrTimeout):
		return GapTimeout
	case err == nil && status == http.StatusForbidden:
		return GapForbidden
	}
	return GapFailed
}

// core makes a core read: any failure stops the fetch.
func (f *fetcher) core(ctx context.Context, p string) ([]byte, error) {
	status, body, err := f.get(ctx, p)
	if e := fatal(ctx, status, err); e != nil {
		return nil, e
	}
	if err != nil || status != http.StatusOK {
		return nil, coreErr(status, err)
	}
	return body, nil
}

// optional makes an optional read. It returns the body, or nil after
// recording a Gap; a fatal failure is returned as the error.
func (f *fetcher) optional(ctx context.Context, p string, g Gap) ([]byte, error) {
	status, body, err := f.get(ctx, p)
	if e := fatal(ctx, status, err); e != nil {
		return nil, e
	}
	if err != nil || status != http.StatusOK {
		g.Reason = gapReason(status, err)
		f.gap(g)
		return nil, nil
	}
	return body, nil
}

// privileges reads and judges the token's own permissions.
func (f *fetcher) privileges(ctx context.Context) (PrivilegeReport, error) {
	b, err := f.core(ctx, pathPerms)
	if err != nil {
		return PrivilegeReport{}, err
	}
	rep, guestAudit, err := judgePermissions(b, f.allowAgent)
	if err != nil {
		return PrivilegeReport{}, ErrPrivileges
	}
	f.guestAudit = guestAudit
	if !rep.Clean() {
		return rep, ErrExcessPrivilege
	}
	return rep, nil
}

func (f *fetcher) version(ctx context.Context) (int, error) {
	b, err := f.core(ctx, pathVersion)
	if err != nil {
		return 0, err
	}
	return decodeVersion(b)
}

func (f *fetcher) discover(ctx context.Context) (Discovery, error) {
	var d Discovery
	f.allow(fixedRequests)
	rep, err := f.privileges(ctx)
	d.Privileges = rep
	if err != nil {
		return d, err
	}
	if d.Major, err = f.version(ctx); err != nil {
		return d, err
	}
	b, err := f.clusterStatus(ctx)
	if err != nil {
		return d, err
	}
	if d.Cluster, d.Nodes, err = decodeClusterStatus(b); err != nil {
		return d, err
	}
	return d, nil
}

// gated makes a core read of a privilege-gated path. A 403 there is the
// token lacking the privilege the path needs (ErrMissingPrivilege), never
// "auth": the token authenticated, and the PrivilegeReport returned beside
// the error says what is missing. "auth" stays for a 401 (token rejected).
// The ungated core reads (permissions, version) keep coreErr.
func (f *fetcher) gated(ctx context.Context, p string) ([]byte, error) {
	status, body, err := f.get(ctx, p)
	return gatedResult(ctx, status, body, err)
}

func gatedResult(ctx context.Context, status int, body []byte, err error) ([]byte, error) {
	if e := fatal(ctx, status, err); e != nil {
		return nil, e
	}
	if err == nil && status == http.StatusForbidden {
		return nil, ErrMissingPrivilege
	}
	if err != nil || status != http.StatusOK {
		return nil, coreErr(status, err)
	}
	return body, nil
}

// clusterStatus reads /cluster/status, gated on Sys.Audit on "/".
func (f *fetcher) clusterStatus(ctx context.Context) ([]byte, error) {
	return f.gated(ctx, pathCluster)
}

// readNode reads one node. Order: permissions (a token beyond the role
// stops here, before any inventory), version, cluster status (core: it
// confirms the node exists), the guest list (core, and only with VM.Audit
// over every guest: /cluster/resources, or the node's own qemu and lxc
// lists where that is unavailable), then the node's areas and each guest's
// config with at most MaxInFlightV2 in flight, then agent reads where
// allowed.
func (f *fetcher) readNode(ctx context.Context) (NodeRead, error) {
	var out NodeRead
	at := f.clock()
	if at.IsZero() {
		return out, ErrConfig
	}
	f.allow(fixedRequests + perNodeRequests)
	rep, err := f.privileges(ctx)
	out.Privileges = rep
	if err != nil {
		return out, err
	}
	if out.Major, err = f.version(ctx); err != nil {
		return out, err
	}
	obs := ObservationV2{At: at.UTC()}
	// The cluster status is required: it is the only read that says the
	// node still exists. Without it a removed node would read as an empty
	// node, so a forbidden, failed or malformed answer fails the read.
	cb, err := f.clusterStatus(ctx)
	if err != nil {
		return out, err
	}
	cluster, nodes, err := decodeClusterStatus(cb)
	if err != nil {
		return out, err
	}
	i, found := slices.BinarySearchFunc(nodes, f.node, func(n Node, s string) int { return strings.Compare(n.Name, s) })
	if !found {
		return out, ErrNodeGone
	}
	obs.Cluster, obs.Nodes = cluster, []Node{nodes[i]}
	online := nodes[i].Online
	// Proxmox filters a guest list to the guests the token can audit and
	// answers 200, so a token without VM.Audit over every guest would read
	// as a node with fewer (or no) guests. Such a list is never requested.
	if !f.guestAudit {
		out.Privileges = withGuestAuditMissing(rep)
		return out, ErrMissingPrivilege
	}
	guests, err := f.guests(ctx)
	if err != nil {
		if errors.Is(err, ErrMissingPrivilege) {
			out.Privileges = withGuestAuditMissing(rep)
		}
		return out, err
	}
	obs.Guests = guests
	f.allow(len(guests))
	if !online {
		// An offline node answers nothing; its guests stay as listed, with
		// the cluster's status (unknown), and every area is a Gap.
		f.gap(Gap{What: "node", Node: f.node, Reason: GapFailed})
		return f.finish(out, obs), nil
	}
	if err := f.readAreas(ctx, &obs, rep); err != nil {
		return out, err
	}
	return f.finish(out, obs), nil
}

// guests reads the node's guests from /cluster/resources?type=vm. Where
// that read is unavailable (a non-200 status other than 401 or 403, as on
// a standalone node without the cluster API) it falls back to the node's
// own /nodes/{n}/qemu and /nodes/{n}/lxc lists (design 8.1), both core.
// A malformed resources answer is refused, never a reason to fall back.
// All three lists are gated on VM.Audit: a 403 on any of them is
// ErrMissingPrivilege, a 401 ErrAuth.
func (f *fetcher) guests(ctx context.Context) ([]GuestV2, error) {
	status, b, err := f.get(ctx, pathResources+"?"+queryVM)
	if e := fatal(ctx, status, err); e != nil {
		return nil, e
	}
	switch {
	case err == nil && status == http.StatusOK:
		all, err := decodeResources(b)
		if err != nil {
			return nil, err
		}
		var mine []GuestV2
		for _, g := range all {
			if g.Node == f.node {
				mine = append(mine, g)
			}
		}
		return mine, nil
	case err != nil || status == http.StatusForbidden:
		_, err := gatedResult(ctx, status, nil, err)
		return nil, err
	}
	f.allow(fallbackRequests)
	var all []GuestV2
	for _, k := range []GuestKind{GuestQEMU, GuestLXC} {
		lb, err := f.gated(ctx, nodeGuestsPath(f.node, k))
		if err != nil {
			return nil, err
		}
		gs, err := decodeNodeGuests(f.node, k, lb, MaxGuestsV2-len(all))
		if err != nil {
			return nil, err
		}
		all = append(all, gs...)
	}
	return sortGuests(all)
}

func (f *fetcher) finish(out NodeRead, obs ObservationV2) NodeRead {
	f.mu.Lock()
	obs.Gaps = slices.Clone(f.gaps)
	f.mu.Unlock()
	slices.SortFunc(obs.Gaps, func(a, b Gap) int {
		if c := strings.Compare(a.What, b.What); c != 0 {
			return c
		}
		if c := strings.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		return a.VMID - b.VMID
	})
	out.Obs = obs
	return out
}

// pool runs tasks with at most MaxInFlightV2 at once; the first fatal error
// cancels the rest and is returned.
func pool(parent context.Context, tasks []func(context.Context) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
		next  atomic.Int64
	)
	for range min(MaxInFlightV2, len(tasks)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(tasks) || ctx.Err() != nil {
					return
				}
				if err := tasks[i](ctx); err != nil {
					once.Do(func() { first = err; cancel() })
					return
				}
			}
		}()
	}
	wg.Wait()
	if first == nil && parent.Err() != nil {
		// The parent ended while tasks were still pending: never a partial
		// result.
		if errors.Is(parent.Err(), context.DeadlineExceeded) {
			return ErrTimeout
		}
		return parent.Err()
	}
	return first
}

func (f *fetcher) readAreas(ctx context.Context, obs *ObservationV2, rep PrivilegeReport) error {
	n := f.node
	var mu sync.Mutex
	var netVLANs []VLAN
	configs := make([]guestConfig, len(obs.Guests))
	haveConfig := make([]bool, len(obs.Guests))
	tasks := []func(context.Context) error{
		func(ctx context.Context) error { // storage: config joined with the node's list
			cfgB, err := f.optional(ctx, pathStorage, Gap{What: "storage", Node: n})
			if err != nil || cfgB == nil {
				return err
			}
			listB, err := f.optional(ctx, nodeStoragePath(n), Gap{What: "storage", Node: n})
			if err != nil || listB == nil {
				return err
			}
			st, ok := joinStorage(n, cfgB, listB)
			if !ok {
				f.gap(Gap{What: "storage", Node: n, Reason: GapFailed})
				return nil
			}
			mu.Lock()
			obs.Storages = st
			mu.Unlock()
			return nil
		},
		func(ctx context.Context) error {
			b, err := f.optional(ctx, nodeNetworkPath(n), Gap{What: "network", Node: n})
			if err != nil || b == nil {
				return err
			}
			br, vl, err := decodeNetwork(n, b)
			if err != nil {
				f.gap(Gap{What: "network", Node: n, Reason: GapFailed})
				return nil
			}
			mu.Lock()
			obs.Bridges, netVLANs = br, vl
			mu.Unlock()
			return nil
		},
		func(ctx context.Context) error {
			b, err := f.optional(ctx, nodeDisksPath(n), Gap{What: "disks", Node: n})
			if err != nil || b == nil {
				return err
			}
			d, err := decodeDisks(n, b)
			if err != nil {
				f.gap(Gap{What: "disks", Node: n, Reason: GapFailed})
				return nil
			}
			mu.Lock()
			obs.Disks = d
			mu.Unlock()
			return nil
		},
		func(ctx context.Context) error {
			b, err := f.optional(ctx, nodeZFSPath(n), Gap{What: "zfs", Node: n})
			if err != nil || b == nil {
				return err
			}
			pools, err := decodeZFSList(n, b)
			if err != nil {
				f.gap(Gap{What: "zfs", Node: n, Reason: GapFailed})
				return nil
			}
			for i := range pools {
				if poolDetailName(pools[i].Name) {
					f.allow(1)
				}
			}
			for i := range pools {
				if !poolDetailName(pools[i].Name) {
					// Listed, but PVE's detail path takes a storage ID: the
					// pool stays with its devices unknown.
					f.gap(Gap{What: "zfs-pool", Node: n, Reason: GapFailed})
					continue
				}
				db, err := f.optional(ctx, nodeZPoolPath(n, pools[i].Name), Gap{What: "zfs-pool", Node: n})
				if err != nil {
					return err
				}
				if db == nil {
					continue
				}
				devs, err := decodeZFSDetail(pools[i].Name, db)
				if err != nil {
					f.gap(Gap{What: "zfs-pool", Node: n, Reason: GapFailed})
					continue
				}
				pools[i].Devs = devs
			}
			mu.Lock()
			obs.ZPools = pools
			mu.Unlock()
			return nil
		},
	}
	for i := range obs.Guests {
		g := obs.Guests[i]
		tasks = append(tasks, func(ctx context.Context) error {
			gap := Gap{What: "config", Node: n, VMID: g.VMID}
			b, err := f.optional(ctx, guestConfigPath(n, g.Kind, g.VMID), gap)
			if err != nil || b == nil {
				return err
			}
			var c guestConfig
			if g.Kind == GuestQEMU {
				c, err = decodeQEMUConfig(b)
			} else {
				c, err = decodeLXCConfig(b)
			}
			if err != nil {
				gap.Reason = GapFailed
				f.gap(gap)
				return nil
			}
			configs[i], haveConfig[i] = c, true
			return nil
		})
	}
	if err := pool(ctx, tasks); err != nil {
		return err
	}
	for i := range obs.Guests {
		if haveConfig[i] {
			applyConfig(&obs.Guests[i], configs[i])
		}
	}
	// Agent reads: only where the token's role allows them (16.2 never
	// does unless AllowAgentPrivilege), for running QEMU guests whose config
	// enables the agent.
	if f.allowAgent && rep.Agent {
		var agentTasks []func(context.Context) error
		for i := range obs.Guests {
			g := &obs.Guests[i]
			if g.Kind != GuestQEMU || !g.Agent.Enabled || g.Status != ProcessRunning || g.Template {
				continue
			}
			agentTasks = append(agentTasks, func(ctx context.Context) error {
				status, b, err := f.get(ctx, agentPath(n, g.VMID))
				if e := fatal(ctx, status, err); e != nil {
					return e
				}
				gap := Gap{What: "agent", Node: n, VMID: g.VMID}
				switch {
				case err == nil && status == http.StatusInternalServerError:
					// The agent is not running in the guest: normal, no IPs.
					return nil
				case err != nil || status != http.StatusOK:
					gap.Reason = gapReason(status, err)
					f.gap(gap)
					return nil
				}
				ifs, derr := decodeAgent(b)
				if derr != nil {
					gap.Reason = GapFailed
					f.gap(gap)
					return nil
				}
				g.Agent.Read, g.Agent.IFs = true, ifs
				return nil
			})
		}
		f.allow(len(agentTasks))
		if err := pool(ctx, agentTasks); err != nil {
			return err
		}
	}
	// VLANs: the node's VLAN interfaces on bridges, and every tagged guest
	// NIC on a bridge.
	vl := netVLANs
	for _, g := range obs.Guests {
		for _, nic := range g.NICs {
			if nic.Tag != 0 && nic.Bridge != "" {
				vl = append(vl, VLAN{Node: n, Bridge: nic.Bridge, Tag: nic.Tag})
			}
		}
	}
	if len(vl) > 0 {
		obs.VLANs = sortVLANs(vl)
	}
	return nil
}

func applyConfig(g *GuestV2, c guestConfig) {
	if g.Name == "" {
		g.Name = c.name
	}
	g.Template = g.Template || c.template
	g.OSType = c.ostype
	g.Agent.Enabled = c.agent
	g.SMBIOS = c.smbios
	g.VMGenID = c.vmgenid
	g.CTime = c.ctime
	g.NICs = c.nics
	g.Storages = c.storages
}

// joinStorage joins the storage config with the node's storage list. A
// listed storage with no config refuses the area.
func joinStorage(node string, cfgB, listB []byte) ([]Storage, bool) {
	cfg, err := decodeStorageConfig(cfgB)
	if err != nil {
		return nil, false
	}
	list, err := decodeNodeStorage(listB)
	if err != nil {
		return nil, false
	}
	out := make([]Storage, 0, len(list))
	for _, s := range list {
		c, ok := cfg[s.id]
		if !ok {
			return nil, false
		}
		st := Storage{ID: s.id, Node: node, Type: c.typ, Server: c.server, Export: c.export, Share: c.share,
			Pool: c.pool, Shared: c.shared || s.shared, Active: s.active && (s.enabled || !s.enabledKnown)}
		if st.Shared {
			st.Node = ""
		}
		if s.hasTotal {
			st.FillPct, st.HasFill = fillPct(s.used, s.total), true
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b Storage) int { return strings.Compare(a.ID, b.ID) })
	return out, true
}

// Answer is one canned API answer for ObserveAnswers.
type Answer struct {
	Status int
	Body   []byte
}

// ObserveAnswers runs one node's read over canned answers instead of the
// network: the same order, decoders, gaps and refusals as ReadNode. answers
// maps an allowlisted API path (without /api2/json, with its exact query)
// to its answer; a path with no answer is a 404. It is how golden fixtures
// become observations (lane L4 builds its mapper goldens from it) and opens
// no connection.
func ObserveAnswers(node string, at time.Time, answers map[string]Answer, allowAgent bool) (NodeRead, error) {
	if !ValidNode(node) {
		return NodeRead{}, ErrNode
	}
	g := func(ctx context.Context, p string) (int, []byte, error) {
		if !Allowed(p) {
			return 0, nil, ErrNotAllowed
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		a, ok := answers[p]
		if !ok {
			return http.StatusNotFound, nil, nil
		}
		if a.Status != http.StatusOK {
			return a.Status, nil, nil
		}
		if len(a.Body) > MaxResponseBytes {
			return http.StatusOK, nil, errTooLarge
		}
		return http.StatusOK, a.Body, nil
	}
	f := &fetcher{g: g, node: node, allowAgent: allowAgent, clock: func() time.Time { return at }, budget: MaxRequestsV2}
	return f.readNode(context.Background())
}
