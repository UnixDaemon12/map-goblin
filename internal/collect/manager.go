package collect

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// Sources is what the Manager reads and changes in the source registry;
// *sourcecfg.Registry satisfies it.
type Sources interface {
	Sources() []sourcecfg.Source
	Source(id string) (sourcecfg.Source, bool)
	Secrets(id string) (sourcecfg.Secrets, error)
	NodeScope(id, node string) (int, error)
	ReleaseNode(id string, scope int) error
	SetIdentity(id string, ident sourcecfg.Identity) error
	SetEnabled(id string, on bool) error
	Remove(id string) error
	Purge(id string) error
}

var _ Sources = (*sourcecfg.Registry)(nil)

// Config configures a Manager.
type Config struct {
	// Store is where every commit goes (*store.Store in serve).
	Store Committer
	// Sources is the source registry.
	Sources Sources
	// SourcesDamaged says sources.sealed could not be opened: the Manager
	// starts no worker and shows collect.sources-damaged (design 9.8).
	SourcesDamaged bool
	// Clock stamps fetches; nil is a SystemClock.
	Clock Clock
	// Logf receives log lines: source IDs, scope strings, codes, counts and
	// durations, never a label, address, name, secret or error text.
	Logf func(level, format string, args ...any)
	// Concurrency is the global fetch concurrency (1..MaxConcurrency;
	// 0 is DefaultConcurrency).
	Concurrency int
	// Types overrides the registered source types (tests).
	Types map[string]Type

	// Test seams; nil is the real thing.
	After         func(time.Duration) <-chan time.Time
	Rand          func() float64
	ScanClock     func() int64 // monotonic nanoseconds
	Now           func() time.Time
	BuildDeadline time.Duration
}

// Manager errors: fixed sentences.
var (
	ErrNotRunning = errors.New("collect: the collector is not running")
	ErrReadNow    = errors.New("collect: a read was asked less than a minute ago")
	ErrNoPending  = errors.New("collect: this source has no new identity to record")
	ErrConfig     = errors.New("collect: bad collector configuration")
	ErrNotParked  = errors.New("collect: the source is not stopped")
	ErrNoScope    = errors.New("collect: the source does not read that scope")
)

// Manager runs one worker per scope of every enabled source (design 9.2,
// 17.1): fetch, map, check, commit and status, one fetch at a time per
// scope, at most Concurrency fetches at once.
type Manager struct {
	cfg   Config
	types map[string]Type
	sem   chan struct{}
	clock Clock

	// ctl serialises the control operations (start, reconfigure, pause,
	// resume, remove, the tick), so a scope is never committed by a worker
	// and the Manager at once.
	ctl sync.Mutex

	mu       sync.Mutex // guards the fields below
	ctx      context.Context
	cancel   context.CancelFunc
	started  bool
	runs     map[string]*run
	status   map[string]*srcStatus
	smbios   map[string]string
	wake     chan struct{} // closed and replaced to wake waiting workers
	lastOK   time.Time     // wall time of the last commit
	readNow  map[string]time.Time
	typeSecs map[string]float64
	typeN    map[string]int
	scanSecs map[string]float64
	commitS  float64
	commitN  int
	// pauseDone holds each scope of a paused source whose Failed(paused)
	// the store took since the pause (or that needs none); reconcile
	// commits the others (a refused or crash-lost pause commit).
	pauseDone map[string]bool

	inflight atomic.Int64
	wg       sync.WaitGroup // runs and the tick
}

// New returns a Manager; Start starts it.
func New(cfg Config) (*Manager, error) {
	if cfg.Store == nil || cfg.Sources == nil {
		return nil, ErrConfig
	}
	n := cfg.Concurrency
	if n == 0 {
		n = DefaultConcurrency
	}
	if n < 1 || n > MaxConcurrency {
		return nil, ErrConfig
	}
	m := &Manager{cfg: cfg, sem: make(chan struct{}, n), runs: map[string]*run{}, status: map[string]*srcStatus{},
		smbios: map[string]string{}, wake: make(chan struct{}), readNow: map[string]time.Time{},
		typeSecs: map[string]float64{}, typeN: map[string]int{}, scanSecs: map[string]float64{}, pauseDone: map[string]bool{}}
	m.types = cfg.Types
	if m.types == nil {
		m.types = Registered()
	}
	m.clock = cfg.Clock
	if m.clock == nil {
		m.clock = NewSystemClock()
	}
	if cfg.Logf == nil {
		m.cfg.Logf = func(string, string, ...any) {}
	}
	if cfg.After == nil {
		m.cfg.After = time.After
	}
	if cfg.Rand == nil {
		m.cfg.Rand = rand.Float64
	}
	if cfg.ScanClock == nil {
		start := time.Now()
		m.cfg.ScanClock = func() int64 { return int64(time.Since(start)) }
	}
	if cfg.Now == nil {
		m.cfg.Now = time.Now
	}
	if cfg.BuildDeadline <= 0 {
		m.cfg.BuildDeadline = BuildDeadline
	}
	return m, nil
}

// ParseConcurrency reads ATLAS_COLLECT_CONCURRENCY: empty is the default,
// else a whole number 1..16. The error names the setting only.
func ParseConcurrency(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultConcurrency, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxConcurrency {
		return 0, errors.New("ATLAS_COLLECT_CONCURRENCY must be a whole number from 1 to 16")
	}
	return n, nil
}

// Start reconciles the store with the registry (removed sources' scopes,
// design 9.8) and starts a run for every enabled source, and the hourly
// tick. It returns at once; Stop ends it. A damaged sources file, or a
// store that is held or broken, starts nothing (design 9.8 steps 2 and 4).
func (m *Manager) Start(ctx context.Context) error {
	m.ctl.Lock()
	defer m.ctl.Unlock()
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return ErrConfig
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.started = true
	m.mu.Unlock()
	if m.cfg.SourcesDamaged {
		m.cfg.Logf("error", "collector not started: code=%s", CodeSourcesDamaged)
		return nil
	}
	if !m.cfg.Store.State().OK() {
		m.cfg.Logf("error", "collector not started: the graph store is held or broken")
		return nil
	}
	m.initStatus()
	m.reconcile()
	for _, src := range m.cfg.Sources.Sources() {
		if !src.Removed && src.Enabled {
			m.startRun(src)
		}
	}
	m.wg.Add(1)
	go m.tickLoop()
	return nil
}

// Stop cancels every fetch and waits for the workers, at most ShutdownWait.
// Nothing is committed after it returns (design 9.8: shutdown). It reports
// whether every worker returned in time.
func (m *Manager) Stop() bool {
	m.mu.Lock()
	if !m.started || m.cancel == nil {
		m.mu.Unlock()
		return true
	}
	m.cancel()
	runs := m.allRuns()
	m.mu.Unlock()
	for _, r := range runs {
		r.setMode(modeStop)
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(ShutdownWait):
		m.cfg.Logf("error", "collector: workers did not stop within %s", ShutdownWait)
		return false
	}
}

func (m *Manager) allRuns() []*run {
	out := make([]*run, 0, len(m.runs))
	for _, r := range m.runs {
		out = append(out, r)
	}
	return out
}

// running reports whether the Manager runs workers.
func (m *Manager) running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.started && m.ctx != nil && m.ctx.Err() == nil && !m.cfg.SourcesDamaged
}

// initStatus fills each source's status from the registry and the graph:
// state, scopes and last good read (status is not persisted).
func (m *Manager) initStatus() {
	var lastOK map[string]time.Time
	if g := m.cfg.Store.Graph(); g != nil {
		lastOK = map[string]time.Time{}
		for _, s := range g.Sources() {
			if !s.State.LastOK.IsZero() {
				lastOK[s.Scope] = s.State.LastOK.Time()
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, src := range m.cfg.Sources.Sources() {
		st := m.statusOf(src.ID, src.Type)
		switch {
		case src.Removed:
			st.state = StateRemoved
		case !src.Enabled:
			st.state = StatePaused
		}
		for _, sc := range scopesOf(src) {
			st.scopes[sc.String()] = true
			if t := lastOK[sc.String()]; t.After(st.lastGood) {
				st.lastGood = t
			}
		}
	}
}

// statusOf returns (making) a source's status; m.mu held.
func (m *Manager) statusOf(id, typ string) *srcStatus {
	st := m.status[id]
	if st == nil {
		st = newStatus(id, typ)
		m.status[id] = st
	}
	return st
}

// scopesOf returns the scopes a source owns: one per member (a Proxmox
// node, NodeScopes), or its own number for a single-scope source.
func scopesOf(src sourcecfg.Source) []graph.Scope {
	var out []graph.Scope
	if src.Type == sourcecfg.TypeProxmox || len(src.NodeScopes) > 0 {
		for _, n := range src.NodeScopes {
			if sc, err := graph.OwnScope(src.Type, n); err == nil {
				out = append(out, sc)
			}
		}
		slices.SortFunc(out, func(a, b graph.Scope) int { return strings.Compare(a.String(), b.String()) })
		return out
	}
	if sc, err := graph.OwnScope(src.Type, src.N); err == nil {
		out = append(out, sc)
	}
	return out
}

// startRun starts a source's run; m.ctl held.
func (m *Manager) startRun(src sourcecfg.Source) {
	typ, ok := m.types[src.Type]
	m.mu.Lock()
	st := m.statusOf(src.ID, src.Type)
	if !ok {
		st.state = StateUnavailable
		m.mu.Unlock()
		m.cfg.Logf("warn", "source=%s not started: type not registered", src.ID)
		return
	}
	r := newRun(m, src, typ, m.ctx)
	m.runs[src.ID] = r
	st.state, st.parked, st.pending = StateRunning, "", false
	st.clearLevel(LevelBlocking)
	m.mu.Unlock()
	r.start()
}

// stopRun stops a source's run with mode and waits for its workers;
// m.ctl held. It returns the scopes its workers committed at exit.
func (m *Manager) stopRun(id string, mode stopMode) map[string]bool {
	m.mu.Lock()
	r := m.runs[id]
	delete(m.runs, id)
	m.mu.Unlock()
	if r == nil {
		return nil
	}
	r.setMode(mode)
	r.wait()
	return r.exited()
}

// Reconfigure restarts a source after a save (design 9.2): the fetch in
// flight is cancelled and never committed, the reader is built again from
// the saved settings, a parked source is unparked, and the first read comes
// after 5 to 30 s. A source paused or removed is only stopped.
func (m *Manager) Reconfigure(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.ctl.Lock()
	defer m.ctl.Unlock()
	src, ok := m.cfg.Sources.Source(id)
	if !ok {
		return sourcecfg.ErrNotFound
	}
	m.stopRun(id, modeStop)
	m.mu.Lock()
	st := m.statusOf(src.ID, src.Type)
	for _, sc := range scopesOf(src) {
		st.scopes[sc.String()] = true
	}
	m.mu.Unlock()
	if !src.Removed && src.Enabled {
		m.startRun(src)
	}
	return nil
}

// Pause stops reading a source (design 9.2): the fetch in flight is
// cancelled and never committed, then each scope commits one Failed
// (paused), so its data is honestly stale.
func (m *Manager) Pause(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.ctl.Lock()
	defer m.ctl.Unlock()
	src, ok := m.cfg.Sources.Source(id)
	if !ok {
		return sourcecfg.ErrNotFound
	}
	if !src.Enabled {
		return nil
	}
	if err := m.cfg.Sources.SetEnabled(id, false); err != nil {
		return err
	}
	done := m.stopRun(id, modePause)
	removed := m.removedScopes()
	for _, sc := range scopesOf(src) {
		if done[sc.String()] || removed[sc.String()] {
			// A retired member's scope (a node that left) stays removed.
			m.markPaused(sc.String())
			continue
		}
		if m.commitDirect(src, sc, graph.Outcome{Kind: graph.OutcomeFailed, Reason: ReasonPaused}) {
			m.markPaused(sc.String())
		}
	}
	m.mu.Lock()
	m.statusOf(src.ID, src.Type).state = StatePaused
	m.mu.Unlock()
	return nil
}

// Resume starts reading a paused source again.
func (m *Manager) Resume(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.ctl.Lock()
	defer m.ctl.Unlock()
	if err := m.cfg.Sources.SetEnabled(id, true); err != nil {
		return err
	}
	src, ok := m.cfg.Sources.Source(id)
	if !ok {
		return sourcecfg.ErrNotFound
	}
	m.unmarkPaused(src)
	m.stopRun(id, modeStop)
	m.startRun(src)
	return nil
}

// removedScopes are the scopes whose last outcome the graph shows as a
// removal.
func (m *Manager) removedScopes() map[string]bool {
	out := map[string]bool{}
	if g := m.cfg.Store.Graph(); g != nil {
		for _, s := range g.Sources() {
			if s.State.Removed {
				out[s.Scope] = true
			}
		}
	}
	return out
}

// markPaused records that a scope's Failed(paused) was committed.
func (m *Manager) markPaused(sc string) {
	m.mu.Lock()
	m.pauseDone[sc] = true
	m.mu.Unlock()
}

// unmarkPaused forgets a source's pause commits (it reads again, or is
// removed).
func (m *Manager) unmarkPaused(src sourcecfg.Source) {
	m.mu.Lock()
	for _, sc := range scopesOf(src) {
		delete(m.pauseDone, sc.String())
	}
	m.mu.Unlock()
}

// repairPaused commits Failed(paused) for every scope of a paused source
// whose pause commit the store never took (refused, or lost to a crash or
// stop between SetEnabled and the commit), so its data is honestly stale
// (design 9.2); m.ctl held. A scope the graph shows already failing,
// removed or absent needs none. Without a graph (a test committer) the
// commit is made once per process.
func (m *Manager) repairPaused(g *graph.Graph) {
	var sums map[string]graph.SourceSummary
	if g != nil {
		sums = map[string]graph.SourceSummary{}
		for _, s := range g.Sources() {
			sums[s.Scope] = s
		}
	}
	for _, src := range m.cfg.Sources.Sources() {
		if src.Removed || src.Enabled {
			continue
		}
		m.mu.Lock()
		running := m.runs[src.ID] != nil
		m.mu.Unlock()
		if running {
			continue
		}
		for _, sc := range scopesOf(src) {
			key := sc.String()
			m.mu.Lock()
			done := m.pauseDone[key]
			m.mu.Unlock()
			if done {
				continue
			}
			if sums != nil {
				s, ok := sums[key]
				if !ok || s.State.Removed || s.State.Failures > 0 {
					m.markPaused(key)
					continue
				}
			}
			if m.commitDirect(src, sc, graph.Outcome{Kind: graph.OutcomeFailed, Reason: ReasonPaused}) {
				m.markPaused(key)
			}
		}
	}
}

// Remove removes a source (design 9.2): the registry marks it removed (and
// drops its secrets), each worker's fetch in flight is cancelled and never
// committed, and each of its scopes commits OutcomeRemoved, stamped after.
// The store releases the scopes at a later tick, and the record is purged
// then. An environment source the environment still sets is refused
// (sourcecfg.ErrEnvManaged), and nothing changes.
func (m *Manager) Remove(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.ctl.Lock()
	defer m.ctl.Unlock()
	if err := m.cfg.Sources.Remove(id); err != nil {
		return err
	}
	src, ok := m.cfg.Sources.Source(id)
	if !ok {
		return sourcecfg.ErrNotFound
	}
	done := m.stopRun(id, modeRemove)
	m.unmarkPaused(src)
	for _, sc := range scopesOf(src) {
		if !done[sc.String()] {
			m.commitDirect(src, sc, graph.Outcome{Kind: graph.OutcomeRemoved})
		}
	}
	m.mu.Lock()
	st := m.statusOf(src.ID, src.Type)
	st.state, st.parked, st.pending = StateRemoved, "", false
	st.codes = map[string]map[string]*ActiveCode{}
	for _, sc := range scopesOf(src) {
		delete(m.smbios, sc.String())
	}
	m.mu.Unlock()
	return nil
}

// ReadNow queues a read of every scope of a source, at most once a minute
// (design 9.4). A parked source is not read: Retry unparks it.
func (m *Manager) ReadNow(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.mu.Lock()
	r := m.runs[id]
	now := m.cfg.Now()
	if last, ok := m.readNow[id]; ok && now.Sub(last) < ReadNowEvery && now.Sub(last) > -ReadNowEvery {
		m.mu.Unlock()
		return ErrReadNow
	}
	if r == nil {
		m.mu.Unlock()
		return ErrNotRunning
	}
	m.readNow[id] = now
	m.mu.Unlock()
	r.wakeAll()
	return nil
}

// Retry unparks a source after the admin fixed what parked it, and reads
// it now (design 9.4). A source that is not parked is ErrNotParked and
// nothing happens: Read now (once a minute) reads it, so Retry can never
// bypass that limit nor rebuild the reader (and rerun its self-check) at
// will.
func (m *Manager) Retry(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.mu.Lock()
	r := m.runs[id]
	m.mu.Unlock()
	if r == nil {
		return ErrNotRunning
	}
	if why, _, _ := r.parked(); why == "" {
		return ErrNotParked
	}
	m.mu.Lock()
	if st := m.status[id]; st != nil {
		st.parked, st.pending, st.state = "", false, StateRunning
		st.clearLevel(LevelBlocking)
	}
	m.mu.Unlock()
	r.unpark()
	r.wakeAll()
	return nil
}

// Decide commits one admin decision (design 10.4: a merge suggestion's
// Yes, No or Runs on) through the store. Its ID and time are the store's.
func (m *Manager) Decide(d graph.Decision) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.ctl.Lock()
	defer m.ctl.Unlock()
	t, mono := m.clock.Stamp()
	if _, err := m.commit(store.Input{Kind: store.InputDecide, Decision: d, Mono: mono}, t); err != nil {
		m.cfg.Logf("warn", "collector: a %s decision was not committed (store refused)", d.Kind)
		return err
	}
	m.cfg.Logf("info", "collector: a %s decision was committed", d.Kind)
	return nil
}

// AcceptDrop is the admin's accept-drop for one scope of a source (design
// 9.3, 10.6): the store's DecideAcceptDrop lets the scope's next complete
// fetch pass the guard, and the worker takes that read's gaps as the new
// normal, so source.read-narrowed clears.
func (m *Manager) AcceptDrop(id, scope string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.mu.Lock()
	st := m.status[id]
	owned := st != nil && st.scopes[scope]
	r := m.runs[id]
	m.mu.Unlock()
	if !owned {
		return ErrNoScope
	}
	if err := m.Decide(graph.Decision{Kind: graph.DecideAcceptDrop, Scope: scope}); err != nil {
		return err
	}
	m.mu.Lock()
	st.clear(scope, CodeReadNarrowed)
	st.clear(scope, CodeTableRevised)
	m.mu.Unlock()
	if r != nil {
		r.mu.Lock()
		w := r.workers[scope]
		r.mu.Unlock()
		if w != nil {
			w.acceptDrop.Store(true)
		}
	}
	return nil
}

// SameMachine is the admin's "same machine (reinstalled)" answer to
// collect.identity-changed (design 9.6): the new identity is recorded and
// the source resumes.
func (m *Manager) SameMachine(id string) error {
	if !m.running() {
		return ErrNotRunning
	}
	m.mu.Lock()
	r := m.runs[id]
	m.mu.Unlock()
	if r == nil {
		return ErrNotRunning
	}
	ident, ok := r.pendingIdentity()
	if !ok {
		return ErrNoPending
	}
	if err := m.cfg.Sources.SetIdentity(id, toCfg(ident)); err != nil {
		return err
	}
	r.setIdentity(ident)
	return m.Retry(id)
}

// AcceptClock is the admin's answer to the store's clock-forward (design
// 9.5): the store takes the new time and the waiting workers resume.
func (m *Manager) AcceptClock() error {
	ac, ok := m.cfg.Store.(interface{ AcceptClock() })
	if !ok {
		return ErrConfig
	}
	ac.AcceptClock()
	m.mu.Lock()
	close(m.wake)
	m.wake = make(chan struct{})
	m.mu.Unlock()
	return nil
}

// clockWake returns the channel closed at the next AcceptClock.
func (m *Manager) clockWake() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wake
}

// Status returns one source's status.
func (m *Manager) Status(id string) (SourceStatus, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status[id]
	if st == nil {
		return SourceStatus{}, false
	}
	return st.view(), true
}

// Statuses returns every source's status, by ID.
func (m *Manager) Statuses() []SourceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SourceStatus, 0, len(m.status))
	for _, st := range m.status {
		out = append(out, st.view())
	}
	slices.SortFunc(out, func(a, b SourceStatus) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// SMBIOS returns each Docker scope's exporter SMBIOS value (Diag.SMBIOS),
// for merge suggestions (suggest.Input.SMBIOS). Supporting evidence only.
func (m *Manager) SMBIOS() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.smbios))
	for k, v := range m.smbios {
		out[k] = v
	}
	return out
}

// Board returns the Needs-you items (design 9.7): the store's held code
// and needs codes as the store gives them, collect.sources-damaged, and
// every source code at level needs or blocking (parked reasons included).
// Merge suggestions are added by the page from suggest.Merges.
func (m *Manager) Board() []Need {
	var out []Need
	st := m.cfg.Store.State()
	if st.Held != "" {
		out = append(out, Need{Code: st.Held, Level: LevelBlocking})
	}
	if st.Broken {
		out = append(out, Need{Code: "broken", Level: LevelBlocking})
	}
	for _, c := range st.Needs {
		out = append(out, Need{Code: c, Level: LevelNeeds})
	}
	if m.cfg.SourcesDamaged {
		out = append(out, Need{Code: CodeSourcesDamaged, Level: LevelBlocking})
	}
	for _, s := range m.Statuses() {
		for _, c := range s.Codes {
			if c.Level == LevelNeeds || c.Level == LevelBlocking {
				out = append(out, Need{Code: c.Code, Source: s.ID, Scope: c.Scope, Level: c.Level, Since: c.Since,
					Counts: c.Counts, Detail: c.Detail})
			}
		}
	}
	return out
}

// tickLoop commits the hourly InputTick (purges, scope release) and then
// reconciles removed sources (design 9.4, 9.8).
func (m *Manager) tickLoop() {
	defer m.wg.Done()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.cfg.After(TickEvery):
		}
		m.Tick()
	}
}

// Tick commits one InputTick and reconciles removed sources: a scope a
// removed source still holds that was never committed as removed is
// removed now, and a removed source whose scopes the store has released is
// purged from the registry.
func (m *Manager) Tick() {
	m.ctl.Lock()
	defer m.ctl.Unlock()
	if m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	t, mono := m.clock.Stamp()
	if _, err := m.commit(store.Input{Kind: store.InputTick, Mono: mono}, t); err != nil {
		m.cfg.Logf("warn", "collector: tick not committed (store refused)")
	}
	m.reconcile()
}

// reconcile removes orphan own scopes and purges released removed
// sources; m.ctl held. An own scope of a registered type that no live
// source owns (its source was removed, and a crash came before its removal
// commit) is committed as removed. Only a healthy registry gets here.
func (m *Manager) reconcile() {
	g := m.cfg.Store.Graph()
	m.repairPaused(g)
	if g == nil {
		return
	}
	for _, src := range m.cfg.Sources.Sources() {
		if !src.Removed && len(src.NodeScopes) > 0 {
			m.releaseNodes(src.ID)
		}
	}
	owned := map[string]bool{}
	var removed []sourcecfg.Source
	for _, src := range m.cfg.Sources.Sources() {
		if src.Removed {
			removed = append(removed, src)
			continue
		}
		for _, sc := range scopesOf(src) {
			owned[sc.String()] = true
		}
	}
	m.mu.Lock()
	runs := m.allRuns()
	m.mu.Unlock()
	for _, r := range runs {
		for sc := range r.scopeSet() {
			owned[sc] = true
		}
	}
	present := map[string]bool{}
	orphanLive := map[string]bool{} // type -> has an orphan scope still held
	for _, s := range g.Sources() {
		present[s.Scope] = true
		typ, ok := ownType(s.Scope)
		if !ok || s.Class != graph.ClassOwn || owned[s.Scope] {
			continue
		}
		if _, reg := m.types[typ]; !reg {
			continue
		}
		orphanLive[typ] = true
		if s.State.Removed {
			continue
		}
		sc, err := graph.ParseScope(s.Scope, "", 0)
		if err != nil {
			continue
		}
		m.commitDirect(sourcecfg.Source{ID: "", Spec: sourcecfg.Spec{Type: typ}}, sc,
			graph.Outcome{Kind: graph.OutcomeRemoved})
	}
	for _, src := range removed {
		release := true
		if src.LegacyRemoved() {
			// Legacy removed records did not retain their node mappings.
			release = !orphanLive[src.Type]
		} else {
			for _, sc := range scopesOf(src) {
				if present[sc.String()] {
					release = false
				}
			}
		}
		if release {
			if err := m.cfg.Sources.Purge(src.ID); err == nil {
				m.mu.Lock()
				delete(m.status, src.ID)
				m.mu.Unlock()
				m.cfg.Logf("info", "source=%s purged: its scopes were released", src.ID)
			}
		}
	}
}

// releaseNodes drops only reservations with neither a store scope nor a worker.
// m.ctl prevents run replacement; scopeMu closes the allocation-to-worker gap.
func (m *Manager) releaseNodes(id string) {
	m.mu.Lock()
	r := m.runs[id]
	m.mu.Unlock()
	if r != nil {
		r.scopeMu.Lock()
		defer r.scopeMu.Unlock()
	}
	// The worker set is read before the graph: a worker that leaves in
	// between has already committed (exit defers leave), so its scope is
	// in the graph read that follows.
	present := map[string]bool{}
	if r != nil {
		for sc := range r.scopeSet() {
			present[sc] = true
		}
	}
	g := m.cfg.Store.Graph()
	if g == nil {
		return
	}
	for _, s := range g.Sources() {
		present[s.Scope] = true
	}
	src, ok := m.cfg.Sources.Source(id)
	if !ok || src.Removed {
		return
	}
	for _, n := range src.NodeScopes {
		sc, err := graph.OwnScope(src.Type, n)
		if err != nil || present[sc.String()] {
			continue
		}
		if err := m.cfg.Sources.ReleaseNode(id, n); err != nil {
			m.cfg.Logf("warn", "source=%s scope=%s released reservation was not saved", id, sc)
			continue
		}
		m.mu.Lock()
		delete(m.statusOf(id, src.Type).scopes, sc.String())
		delete(m.pauseDone, sc.String())
		m.mu.Unlock()
	}
}

// ownType returns the type of an own scope string atlas.<type>.<n>.
func ownType(scope string) (string, bool) {
	rest, ok := strings.CutPrefix(scope, "atlas.")
	if !ok {
		return "", false
	}
	typ, n, ok := strings.Cut(rest, ".")
	if !ok || typ == "" || n == "" || strings.Contains(n, ".") {
		return "", false
	}
	return typ, true
}

// commitDirect commits one outcome for a scope that has no worker (its
// run stopped, or never started): a pause, a removal or an orphan's
// removal; m.ctl held.
func (m *Manager) commitDirect(src sourcecfg.Source, sc graph.Scope, out graph.Outcome) bool {
	t, mono := m.clock.Stamp()
	res, err := m.commit(store.Input{Kind: store.InputFetch, Scope: sc, Outcome: out, Mono: mono}, t)
	who := src.ID
	if who == "" {
		who = "-"
	}
	if err != nil {
		m.cfg.Logf("warn", "source=%s scope=%s outcome=%s not committed (store refused)", who, sc, out.Kind)
		return false
	}
	m.cfg.Logf("info", "source=%s scope=%s outcome=%s reason=%s", who, sc, res.Applied, out.Reason)
	if src.ID != "" {
		m.mu.Lock()
		st := m.statusOf(src.ID, src.Type)
		st.record(OutcomeRecord{T: t.Time(), Scope: sc.String(), Kind: out.Kind.String(), Reason: out.Reason,
			Applied: res.Applied.String()})
		st.fetches[out.Kind.String()]++
		m.mu.Unlock()
	}
	return true
}

// commit commits through the store, timing it for the metrics.
func (m *Manager) commit(in store.Input, t contract.Time) (store.CommitResult, error) {
	start := time.Now()
	res, err := m.cfg.Store.Commit(in, t)
	d := time.Since(start).Seconds()
	m.mu.Lock()
	m.commitS += d
	m.commitN++
	if err == nil {
		m.lastOK = m.cfg.Now()
	}
	m.mu.Unlock()
	return res, err
}

func toCfg(id Identity) sourcecfg.Identity {
	return sourcecfg.Identity{Name: id.Name, Members: slices.Clone(id.Members)}
}

func fromCfg(id sourcecfg.Identity) Identity {
	return Identity{Name: id.Name, Members: slices.Clone(id.Members)}
}

// identityChanged reports whether read is another system than rec (design
// 9.6): another name, or member sets that do not overlap. A zero side is
// never a change (nothing to compare).
func identityChanged(rec, read Identity) bool {
	if rec.IsZero() || read.IsZero() {
		return false
	}
	if rec.Name != read.Name {
		return true
	}
	if len(rec.Members) == 0 || len(read.Members) == 0 {
		return false
	}
	for _, a := range read.Members {
		if slices.Contains(rec.Members, a) {
			return false
		}
	}
	return true
}

func sameIdentity(a, b Identity) bool {
	return a.Name == b.Name && slices.Equal(a.Members, b.Members)
}
