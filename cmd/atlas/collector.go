package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/collect/dockermap"
	"github.com/UnixDaemon12/atlas/internal/collect/pvemap"
	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
	"github.com/UnixDaemon12/atlas/internal/vault"
)

// graphDirName is the graph store's folder in the data directory.
const graphDirName = "graph"

var registerOnce sync.Once

// registerTypes registers the A2 source types with the collector: the
// Proxmox reader (one scope per node) with pvemap, and the Docker readers
// with dockermap behind the engine-ID duplicate check (design 10.4 step 6).
func registerTypes() {
	registerOnce.Do(func() {
		collect.Register(sourcecfg.TypeProxmox, collect.NewProxmoxReader, pvemap.Map)
		collect.Register(sourcecfg.TypeDocker, collect.NewDockerReader, newEngineDups().Map)
	})
}

// engineDups maps each Docker read with engine-id and ctr-uid claims
// dropped when another Docker scope last showed the same engine ID (a
// cloned VM), so two engines never R1-merge on a copied ID.
type engineDups struct {
	mu   sync.Mutex
	uids map[string]string // scope -> engine uid of its last read
}

func newEngineDups() *engineDups { return &engineDups{uids: map[string]string{}} }

func (d *engineDups) Map(obs collect.Observation, sc graph.Scope, id collect.Identity, scanClock func() int64) (*graph.Batch, graph.Outcome, collect.Diag, error) {
	var uid string
	switch o := obs.(type) {
	case docker.ObservationV2:
		uid = dockermap.EngineUID(o)
	case *docker.ObservationV2:
		if o != nil {
			uid = dockermap.EngineUID(*o)
		}
	}
	d.mu.Lock()
	d.uids[sc.String()] = uid
	dup := dockermap.Duplicates(d.uids)[sc.String()]
	d.mu.Unlock()
	return dockermap.Mapper(dockermap.Options{DropEngineUIDs: dup})(obs, sc, id, scanClock)
}

// collector is serve's source registry, graph store and collector (A2
// design 9.8). Any of them may be nil: no master key means none.
type collector struct {
	reg *sourcecfg.Registry
	st  *store.Store
	mgr *collect.Manager
}

// envSourceGetenv answers the environment source names for
// sourcecfg.SyncEnv: ATLAS_<TYPE>_<NAME> from <NAME>_FILE when that is set
// (the credential file rules of secret), else from the environment. A file
// that cannot be read is logged by setting name and answers "".
func envSourceGetenv(getenv func(string) string, logf func(string, string, ...any)) func(string) string {
	var mu sync.Mutex
	memo := map[string]string{}
	return func(name string) string {
		if strings.HasSuffix(name, "_FILE") || !strings.HasPrefix(name, "ATLAS_") {
			return getenv(name)
		}
		mu.Lock()
		defer mu.Unlock()
		if v, ok := memo[name]; ok {
			return v
		}
		v, err := secret(getenv, name, func(format string, args ...any) { logf("warn", format, args...) })
		if err != nil {
			logf("warn", "%v", err)
			v = ""
		}
		memo[name] = v
		return v
	}
}

// openCollector opens the sealed source registry, registers every secret
// with the scrubber, opens the graph store with the master key's graph
// sealer and builds the collector (design 9.8 steps 2 and 3). Nothing
// starts reading until start. What goes wrong is logged by code or setting
// name and leaves the parts that did open.
func openCollector(getenv func(string) string, dir string, key vault.Key, sc *scrubber, concurrency int,
	logf func(string, string, ...any)) *collector {
	registerTypes()
	envGet := envSourceGetenv(getenv, logf)
	// The environment's own secret values are masked even when they do not
	// make a valid source.
	for _, name := range []string{"ATLAS_PROXMOX_TOKEN", "ATLAS_DOCKER_TOKEN"} {
		if v := envGet(name); v != "" {
			sc.add(v)
		}
	}
	c := &collector{}
	reg, err := sourcecfg.Open(filepath.Join(dir, sourcecfg.FileName), key)
	if reg == nil {
		logf("error", "the source registry cannot be opened without a master key")
		return c
	}
	damaged := err != nil
	switch {
	case errors.Is(err, sourcecfg.ErrOtherKey):
		logf("error", "%s was sealed with another master key; the collector is stopped (code %s)", sourcecfg.FileName, collect.CodeSourcesDamaged)
	case err != nil:
		logf("error", "%s is damaged; the collector is stopped and the file is left as it is (code %s)", sourcecfg.FileName, collect.CodeSourcesDamaged)
	default:
		if err := reg.SyncEnv(envGet); err != nil {
			logf("warn", "environment sources: %v", err)
		}
	}
	if err := collect.RegisterSecrets(reg, sc.add); err != nil {
		logf("error", "a saved source secret does not open; the collector is stopped (code %s)", collect.CodeSourcesDamaged)
		damaged = true
	}
	c.reg = reg
	sealer, err := key.Sealer()
	if err != nil {
		logf("error", "the graph store cannot be opened without a master key")
		return c
	}
	gdir := filepath.Join(dir, graphDirName)
	if err := os.MkdirAll(gdir, 0o700); err != nil {
		logf("error", "cannot create the graph folder %s", gdir)
		return c
	}
	st, err := store.Open(gdir, sealer, func(format string, args ...any) { logf("warn", format, args...) })
	if err != nil {
		logf("error", "the graph store cannot be opened (%v)", err)
		return c
	}
	c.st = st
	if s := st.State(); !s.OK() {
		logf("error", "the graph store is held (code %s); the collector does not start until it is fixed", heldCode(s))
	}
	mgr, err := collect.New(collect.Config{Store: st, Sources: reg, SourcesDamaged: damaged, Logf: logf,
		Concurrency: concurrency})
	if err != nil {
		logf("error", "the collector cannot be built")
		return c
	}
	c.mgr = mgr
	return c
}

func heldCode(s store.State) string {
	if s.Held != "" {
		return s.Held
	}
	return "broken"
}

// start starts the collector under ctx (design 9.8 step 6).
func (c *collector) start(ctx context.Context) {
	if c == nil || c.mgr == nil {
		return
	}
	_ = c.mgr.Start(ctx)
}

// stop stops the collector, waiting for its workers (nothing is committed
// after), then closes the graph store (design 9.8: shutdown).
func (c *collector) stop(logf func(string, string, ...any)) {
	if c == nil {
		return
	}
	if c.mgr != nil {
		c.mgr.Stop()
		c.mgr = nil
	}
	if c.st != nil {
		if err := c.st.Close(); err != nil {
			logf("warn", "the graph store did not close cleanly (%v)", err)
		}
		c.st = nil
	}
}
