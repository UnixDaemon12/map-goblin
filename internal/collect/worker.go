package collect

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/proxmox"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// stopMode is what a worker commits when its run stops.
type stopMode int

const (
	modeNone   stopMode = iota
	modeStop            // shutdown or reconfigure: nothing
	modePause           // one Failed (paused)
	modeRemove          // OutcomeRemoved
)

// run is one source's set of workers: one per scope, and for a
// MemberSource a discovery loop that starts a worker per member.
type run struct {
	m        *Manager
	src      sourcecfg.Source
	typ      Type
	interval time.Duration
	deadline time.Duration
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	scopeMu  sync.Mutex // node allocation and reservation release
	mu       sync.Mutex // guards the fields below
	mode     stopMode
	reader   Reader
	workers  map[string]*worker // by scope string
	done     map[string]bool    // scopes whose worker committed at exit
	ident    Identity
	pending  *Identity
	parkWhy  string
	parkCode string
	parkGen  int
	wakeDisc chan struct{}
}

func newRun(m *Manager, src sourcecfg.Source, typ Type, parent context.Context) *run {
	ctx, cancel := context.WithCancel(parent)
	iv := intervalOf(src.Interval)
	return &run{m: m, src: src, typ: typ, interval: iv, deadline: deadlineOf(src.Type, typ, iv), ctx: ctx,
		cancel: cancel, workers: map[string]*worker{}, done: map[string]bool{}, ident: fromCfg(src.Identity),
		wakeDisc: make(chan struct{}, 1)}
}

// start starts the run's workers (and discovery loop).
func (r *run) start() {
	r.m.wg.Add(1)
	go func() {
		defer r.m.wg.Done()
		<-r.ctx.Done()
		r.wg.Wait()
	}()
	if r.src.Type == sourcecfg.TypeProxmox || r.isMemberType() {
		// Known node scopes read at once on their own schedule; discovery
		// finds new nodes and checks the identity.
		for node, n := range r.src.NodeScopes {
			if sc, err := graph.OwnScope(r.src.Type, n); err == nil {
				r.addWorker(sc, node, false)
			}
		}
		r.wg.Add(1)
		go r.discoverLoop()
		return
	}
	sc, err := graph.OwnScope(r.src.Type, r.src.N)
	if err != nil {
		r.m.cfg.Logf("warn", "source=%s not started: no scope", r.src.ID)
		return
	}
	r.addWorker(sc, "", false)
}

// isMemberType reports whether the type's reader is a MemberSource; it
// builds the reader to find out (no request is made).
func (r *run) isMemberType() bool {
	rd, err := r.getReader()
	if err != nil {
		return false
	}
	_, ok := rd.(MemberSource)
	return ok
}

func (r *run) addWorker(sc graph.Scope, member string, now bool) {
	r.m.mu.Lock()
	r.m.statusOf(r.src.ID, r.src.Type).scopes[sc.String()] = true
	r.m.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mode != modeNone || r.ctx.Err() != nil {
		return
	}
	if _, ok := r.workers[sc.String()]; ok {
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	w := &worker{r: r, scope: sc, member: member, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), now: now}
	r.workers[sc.String()] = w
	r.wg.Add(1)
	go w.loop()
}

// setMode stops the run: each worker cancels its fetch in flight (never
// committed) and commits what mode says on its way out.
func (r *run) setMode(mode stopMode) {
	r.mu.Lock()
	if r.mode == modeNone {
		r.mode = mode
	}
	ws := slices.Collect(maps.Values(r.workers))
	r.mu.Unlock()
	for _, w := range ws {
		w.cancel()
	}
	r.cancel()
}

func (r *run) stopMode() stopMode {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode
}

// wait waits for the run's workers and closes its reader.
func (r *run) wait() {
	r.wg.Wait()
	r.mu.Lock()
	rd := r.reader
	r.reader = nil
	r.mu.Unlock()
	if c, ok := rd.(closer); ok {
		c.Close()
	}
}

func (r *run) exited() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.done)
}

func (r *run) scopeSet() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]bool{}
	for k := range r.workers {
		out[k] = true
	}
	return out
}

func (r *run) wakeAll() {
	r.mu.Lock()
	ws := slices.Collect(maps.Values(r.workers))
	r.mu.Unlock()
	for _, w := range ws {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
	select {
	case r.wakeDisc <- struct{}{}:
	default:
	}
}

// getReader returns the source's reader, building it on first use (and
// again after a failed build). Secrets come bound to the saved address and
// pin; a factory whose transport finds them bound elsewhere refuses with
// sourcecfg.ErrAddressChanged before it dials.
func (r *run) getReader() (Reader, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reader != nil {
		return r.reader, nil
	}
	sec, err := r.m.cfg.Sources.Secrets(r.src.ID)
	if err != nil {
		return nil, err
	}
	rd, err := r.typ.NewReader(r.src, sec)
	if err != nil {
		return nil, err
	}
	if rd == nil {
		return nil, Fail(ReasonInternal, "")
	}
	r.reader = rd
	return rd, nil
}

// park parks the source for reason (design 9.4): every worker commits one
// Failed with it, then waits for Retry or a reconfigure. detail is the
// code's fixed-vocabulary detail for the pages (excess privileges).
func (r *run) park(reason, code string, pending *Identity, detail ...string) {
	r.mu.Lock()
	if r.parkWhy == reason && pending == nil {
		r.mu.Unlock()
		return
	}
	r.parkWhy, r.parkCode = reason, code
	r.parkGen++
	if pending != nil {
		p := *pending
		r.pending = &p
	}
	r.mu.Unlock()
	r.m.mu.Lock()
	st := r.m.statusOf(r.src.ID, r.src.Type)
	st.state, st.parked = StateParked, reason
	st.pending = pending != nil
	if code != "" {
		st.raise("", code, LevelBlocking, nil, r.m.cfg.Now(), detail...)
	}
	r.m.mu.Unlock()
	r.m.cfg.Logf("warn", "source=%s parked reason=%s code=%s", r.src.ID, reason, code)
	r.wakeAll()
}

func (r *run) parked() (reason, code string, gen int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.parkWhy, r.parkCode, r.parkGen
}

func (r *run) unpark() {
	r.mu.Lock()
	r.parkWhy, r.parkCode, r.pending = "", "", nil
	r.parkGen++
	rd := r.reader
	r.reader = nil // build again: the fix may be in the saved settings
	r.mu.Unlock()
	if c, ok := rd.(closer); ok {
		c.Close()
	}
}

func (r *run) identity() Identity {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ident
}

func (r *run) setIdentity(id Identity) {
	r.mu.Lock()
	r.ident = id
	r.mu.Unlock()
}

func (r *run) pendingIdentity() (Identity, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		return Identity{}, false
	}
	return *r.pending, true
}

// record keeps the identity of a first good read, or a changed member set
// that still overlaps (design 9.6), in the registry.
func (r *run) record(id Identity) {
	if err := r.m.cfg.Sources.SetIdentity(r.src.ID, toCfg(id)); err != nil {
		r.m.cfg.Logf("warn", "source=%s identity not saved", r.src.ID)
		return
	}
	r.setIdentity(id)
}

// acquire takes a global fetch slot.
func (m *Manager) acquire(ctx context.Context) bool {
	select {
	case m.sem <- struct{}{}:
		m.inflight.Add(1)
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) release() {
	m.inflight.Add(-1)
	<-m.sem
}

// discoverLoop runs a MemberSource's discovery each interval: the
// identity check (design 9.6) and one worker per member's scope (17.1).
func (r *run) discoverLoop() {
	defer r.wg.Done()
	m := r.m
	wait := firstRun(m.cfg.Rand())
	fails := 0
	for {
		var timer <-chan time.Time
		if wait >= 0 {
			timer = m.cfg.After(wait)
		}
		select {
		case <-r.ctx.Done():
			return
		case <-timer:
		case <-r.wakeDisc:
		}
		if r.ctx.Err() != nil {
			return
		}
		if why, _, _ := r.parked(); why != "" {
			wait = -1
			continue
		}
		ok := r.discover()
		switch {
		case r.ctx.Err() != nil:
			return
		case ok:
			fails = 0
			wait = jitter(r.interval, m.cfg.Rand())
		default:
			if why, _, _ := r.parked(); why != "" {
				wait = -1
				continue
			}
			fails++
			wait = backoff(fails, r.interval, m.cfg.Rand())
		}
	}
}

// discover runs one discovery; it reports success.
func (r *run) discover() bool {
	m := r.m
	rd, err := r.getReader()
	if err != nil {
		reason, code := reasonOf(err, nil)
		r.failed(reason, code, ExcessPrivileges(err))
		return false
	}
	ms, ok := rd.(MemberSource)
	if !ok {
		return false
	}
	if !m.acquire(r.ctx) {
		return false
	}
	dctx, cancel := context.WithTimeout(r.ctx, r.deadline)
	ident, err := safeDiscover(dctx, ms)
	cancel()
	m.release()
	if r.ctx.Err() != nil {
		return false
	}
	if err != nil {
		reason, code := reasonOf(err, dctx)
		r.failed(reason, code, ExcessPrivileges(err))
		return false
	}
	ident.Members = slices.Sorted(slices.Values(ident.Members))
	rec := r.identity()
	if identityChanged(rec, ident) {
		r.park(ReasonIdentityChanged, CodeIdentityChanged, &ident)
		return false
	}
	if rec.IsZero() || !sameIdentity(rec, ident) {
		r.record(ident)
	}
	m.mu.Lock()
	st := m.statusOf(r.src.ID, r.src.Type)
	st.clear("", CodeOverLimit)
	st.clear("", CodeDiscoveryFailed)
	m.mu.Unlock()
	// A member the source no longer lists (a node removed from the
	// cluster) is retired: its worker stops, and its scope commits
	// OutcomeRemoved, so its items go stale and away (design 9.3, 17.1).
	for member, w := range r.memberWorkers() {
		if !slices.Contains(ident.Members, member) {
			w.retireNow()
		}
	}
	r.scopeMu.Lock()
	defer r.scopeMu.Unlock()
	for _, member := range ident.Members {
		n, err := m.cfg.Sources.NodeScope(r.src.ID, member)
		if err != nil && !errors.Is(err, sourcecfg.ErrScopeCap) {
			m.cfg.Logf("warn", "source=%s a member's scope was not saved", r.src.ID)
			continue
		}
		if err != nil {
			// The store keeps at most store.MaxScopes scopes: a node past
			// the cap is not read, and the source shows it.
			m.mu.Lock()
			m.statusOf(r.src.ID, r.src.Type).raise("", CodeOverLimit, LevelNeeds, map[string]int{"scope-cap": 1}, m.cfg.Now())
			m.mu.Unlock()
			m.cfg.Logf("warn", "source=%s a member has no scope: code=%s", r.src.ID, CodeOverLimit)
			continue
		}
		sc, err := graph.OwnScope(r.src.Type, n)
		if err != nil {
			continue
		}
		// Discovery already waited its first-run delay: a new member's
		// worker reads at once.
		r.addWorker(sc, member, true)
	}
	return true
}

// failed notes a source-level failure (a reader that cannot be built, a
// failed discovery): a parked reason parks the source; any other is shown
// on the source (an outcome with no scope, and source.discovery-failed on
// Needs-you) until the next good discovery, since no member is read
// meanwhile.
func (r *run) failed(reason, code string, detail []string) {
	if parked(reason) {
		r.park(reason, code, nil, detail...)
		return
	}
	m := r.m
	now := m.cfg.Now()
	m.mu.Lock()
	st := m.statusOf(r.src.ID, r.src.Type)
	st.record(OutcomeRecord{T: now, Kind: graph.OutcomeFailed.String(), Reason: reason, Applied: "not-committed"})
	st.raise("", CodeDiscoveryFailed, LevelNeeds, nil, now, reason)
	m.mu.Unlock()
	m.cfg.Logf("warn", "source=%s discovery failed reason=%s code=%s", r.src.ID, reason, CodeDiscoveryFailed)
}

// memberWorkers returns the run's member workers by member name.
func (r *run) memberWorkers() map[string]*worker {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]*worker{}
	for _, w := range r.workers {
		if w.member != "" {
			out[w.member] = w
		}
	}
	return out
}

func safeDiscover(ctx context.Context, ms MemberSource) (id Identity, err error) {
	defer func() {
		if recover() != nil {
			err = errPanic
		}
	}()
	return ms.Discover(ctx)
}

var errPanic = Fail(ReasonInternal, "")

// worker owns every commit of one scope (design 9.2): it never starts a
// fetch before the previous one is committed, and stamps each fetch before
// its first request, so the scope's T only grows.
type worker struct {
	r      *run
	scope  graph.Scope
	member string
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}

	fails    int
	parkGen  int
	prevGaps map[string]bool // nil before the first good fetch
	narrowed map[string]bool
	blind    int
	// clockWait: the last fetch waited for the admin's clock answer.
	clockWait bool
	// now: the first fetch runs at once (a member discovery just found).
	now bool
	// retire: the member left the source; the worker commits
	// OutcomeRemoved for its scope and stops.
	retire atomic.Bool
	// mapBusy: a mapper of this scope is still running (past the build
	// deadline): no new fetch starts until it returns (design 9.4).
	mapBusy atomic.Bool
	// acceptDrop: the admin accepted the narrowed areas (POST
	// /needs/accept-drop); the next good fetch takes its gaps as the new
	// normal.
	acceptDrop atomic.Bool
}

// retireWait is fetch's answer for a member that left: exit now.
const retireWait = time.Duration(-2)

// retireNow retires a member's worker: its fetch in flight is cancelled
// and never committed, then exit commits OutcomeRemoved.
func (w *worker) retireNow() {
	w.retire.Store(true)
	w.cancel()
}

func (w *worker) loop() {
	defer w.r.wg.Done()
	m := w.r.m
	wait := firstRun(m.cfg.Rand())
	if w.now {
		wait = 0
	}
	for {
		var timer <-chan time.Time
		if wait >= 0 {
			timer = m.cfg.After(wait)
		}
		var accepted <-chan struct{}
		if w.clockWait {
			accepted = m.clockWake()
		}
		select {
		case <-w.ctx.Done():
			w.exit()
			return
		case <-timer:
		case <-w.wake:
		case <-accepted:
		}
		if w.ctx.Err() != nil {
			w.exit()
			return
		}
		if wait = w.fetch(); wait == retireWait {
			w.exit()
			return
		}
	}
}

// exit commits what the run's stop mode says, stamped now, after the
// cancelled fetch returned (design 9.2: never the cancelled fetch).
func (w *worker) exit() {
	r := w.r
	mode := r.stopMode()
	retired := w.retire.Load() && mode != modeStop
	if retired {
		defer w.leave()
	}
	var out graph.Outcome
	switch {
	case mode == modeStop:
		return
	case retired || mode == modeRemove:
		out = graph.Outcome{Kind: graph.OutcomeRemoved}
		if retired && w.removedInStore() {
			return
		}
	case mode == modePause:
		out = graph.Outcome{Kind: graph.OutcomeFailed, Reason: ReasonPaused}
	default:
		return
	}
	if w.commitOutcome(nil, out, nil, Diag{}, 0, nil) {
		r.mu.Lock()
		r.done[w.scope.String()] = true
		r.mu.Unlock()
		if out.Kind == graph.OutcomeFailed {
			r.m.markPaused(w.scope.String())
		}
	}
}

// leave takes a retired member's worker out of its run and its scope's
// codes and gaps out of the status.
func (w *worker) leave() {
	r, m := w.r, w.r.m
	sc := w.scope.String()
	r.mu.Lock()
	if r.workers[sc] == w {
		delete(r.workers, sc)
	}
	r.mu.Unlock()
	m.mu.Lock()
	st := m.statusOf(r.src.ID, r.src.Type)
	delete(st.codes, sc)
	delete(st.gaps, sc)
	m.mu.Unlock()
	m.cfg.Logf("info", "source=%s scope=%s member left the source: retired", r.src.ID, sc)
}

// removedInStore reports whether the store's graph already shows the
// scope's last outcome as a removal (a restart re-reading a departed node).
func (w *worker) removedInStore() bool {
	g := w.r.m.cfg.Store.Graph()
	if g == nil {
		return false
	}
	for _, s := range g.Sources() {
		if s.Scope == w.scope.String() {
			return s.State.Removed
		}
	}
	return false
}

// fetch runs one fetch and returns the wait before the next (-1: parked,
// wait for Retry).
func (w *worker) fetch() time.Duration {
	r, m := w.r, w.r.m
	st := m.cfg.Store.State()
	w.clockWait = false
	if !st.OK() {
		return r.interval
	}
	if slices.Contains(st.Needs, store.NeedClockForward) {
		w.clockWait = true
		// The store holds a forward clock jump: commits wait for the
		// admin's Accept the new time (design 9.5).
		m.mu.Lock()
		s := m.statusOf(r.src.ID, r.src.Type)
		if s.state == StateRunning {
			s.state = StateWaitClock
		}
		m.mu.Unlock()
		return r.interval
	}
	m.mu.Lock()
	if s := m.statusOf(r.src.ID, r.src.Type); s.state == StateWaitClock {
		s.state = StateRunning
	}
	m.mu.Unlock()
	if why, code, gen := r.parked(); why != "" {
		if w.parkGen != gen {
			w.parkGen = gen
			w.commitOutcome(nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: why}, nil, Diag{}, 0,
				&fetchFail{reason: why, code: code})
		}
		return -1
	}
	t, mono := m.clock.Stamp()
	start := time.Now()
	if w.mapBusy.Load() {
		// The last mapper of this scope is still running past its build
		// deadline: no new read until it returns (design 9.4).
		return w.failed(t, mono, ReasonBudget, CodeBudget, 0)
	}
	obs, codes, dctx, release, err := w.read()
	if w.ctx.Err() != nil {
		release()
		return 0 // cancelled: never committed; the loop exits
	}
	if errors.Is(err, ErrMemberGone) {
		release()
		w.retire.Store(true)
		return retireWait
	}
	if err != nil {
		release()
		reason, code := reasonOf(err, dctx)
		return w.failed(t, mono, reason, code, time.Since(start), ExcessPrivileges(err)...)
	}
	b, out, diag, ferr := w.mapObs(obs, release)
	if w.ctx.Err() != nil {
		return 0
	}
	if ferr != nil {
		return w.failed(t, mono, ferr.reason, ferr.code, time.Since(start))
	}
	// Identity binding (design 9.6) before anything of this read lands.
	rec := r.identity()
	if identityChanged(rec, diag.Identity) {
		id := diag.Identity
		r.park(ReasonIdentityChanged, CodeIdentityChanged, &id)
		w.parkGen = w.currentGen()
		return w.failedCommit(t, mono, ReasonIdentityChanged, CodeIdentityChanged, time.Since(start))
	}
	if rec.IsZero() && !diag.Identity.IsZero() && w.member == "" {
		r.record(diag.Identity)
	}
	diag.Codes = append(diag.Codes, codes...)
	gaps := gapNotes(obs, w.member)
	return w.commitFetch(t, mono, b, out, diag, gaps, time.Since(start))
}

func (w *worker) currentGen() int {
	_, _, g := w.r.parked()
	return g
}

// read takes a fetch slot and reads under the fetch deadline, recovering a
// panic. It returns the reader's extra codes, the deadline context and the
// slot's release (safe to call more than once): the slot is held through
// the mapping, so a mapper past its build deadline still counts against
// the global concurrency until it returns.
func (w *worker) read() (Observation, []string, context.Context, func(), error) {
	r, m := w.r, w.r.m
	none := func() {}
	rd, err := r.getReader()
	if err != nil {
		return nil, nil, nil, none, err
	}
	if w.member != "" {
		ms, ok := rd.(MemberSource)
		if !ok {
			return nil, nil, nil, none, Fail(ReasonInternal, "")
		}
		rd = ms.Member(w.member)
		if rd == nil {
			return nil, nil, nil, none, Fail(ReasonInternal, "")
		}
	}
	if !m.acquire(w.ctx) {
		return nil, nil, nil, none, w.ctx.Err()
	}
	var once sync.Once
	release := func() { once.Do(m.release) }
	fctx, cancel := context.WithTimeout(w.ctx, r.deadline)
	defer cancel()
	obs, err := safeRead(fctx, rd)
	if err == nil && obs == nil {
		err = Fail(ReasonBadResponse, "")
	}
	var codes []string
	if cr, ok := rd.(CodeReporter); ok {
		codes = cr.Codes()
	}
	return obs, codes, fctx, release, err
}

func safeRead(ctx context.Context, rd Reader) (obs Observation, err error) {
	defer func() {
		if recover() != nil {
			obs, err = nil, errPanic
		}
	}()
	return rd.Read(ctx)
}

// fetchFail is a fetch's Failed reason and code.
type fetchFail struct{ reason, code string }

type mapResult struct {
	b    *graph.Batch
	out  graph.Outcome
	diag Diag
	err  error
}

// mapObs runs the mapper under the build deadline (design 9.4: Failed
// budget past it), recovering a panic (Failed internal). The mapper takes
// no context, so one past the deadline is left
// to finish: it keeps the fetch slot (release) and marks the scope busy
// until it returns, so stuck mappers never pile up beyond one per scope
// nor run outside the global concurrency.
func (w *worker) mapObs(obs Observation, release func()) (*graph.Batch, graph.Outcome, Diag, *fetchFail) {
	m := w.r.m
	ch := make(chan mapResult, 1)
	ident := w.r.identity()
	w.mapBusy.Store(true)
	go func() {
		defer w.mapBusy.Store(false)
		defer release()
		defer func() {
			if recover() != nil {
				ch <- mapResult{err: errPanic}
			}
		}()
		b, out, d, err := w.r.typ.Map(obs, w.scope, ident, m.cfg.ScanClock)
		ch <- mapResult{b: b, out: out, diag: d, err: err}
	}()
	var res mapResult
	select {
	case res = <-ch:
	case <-time.After(m.cfg.BuildDeadline):
		return nil, graph.Outcome{}, Diag{}, &fetchFail{ReasonBudget, CodeBudget}
	case <-w.ctx.Done():
		return nil, graph.Outcome{}, Diag{}, &fetchFail{ReasonInternal, ""}
	}
	if res.err != nil {
		switch {
		case errors.Is(res.err, graph.ErrOverLimit):
			return nil, graph.Outcome{}, res.diag, &fetchFail{ReasonOverLimit, CodeOverLimit}
		case res.err == errPanic:
			m.cfg.Logf("error", "source=%s scope=%s mapper panicked", w.r.src.ID, w.scope)
			return nil, graph.Outcome{}, res.diag, &fetchFail{ReasonInternal, ""}
		}
		reason := res.out.Reason
		if res.out.Kind != graph.OutcomeFailed || !validCodeWord(reason) {
			reason = ReasonInternal
		}
		return nil, graph.Outcome{}, res.diag, &fetchFail{reason, codeOfReason(reason)}
	}
	if res.b == nil || res.b.Scope() != w.scope {
		return nil, graph.Outcome{}, res.diag, &fetchFail{ReasonInternal, ""}
	}
	if res.out.Kind == graph.OutcomeFailed {
		reason := res.out.Reason
		if !validCodeWord(reason) {
			reason = ReasonInternal
		}
		return nil, graph.Outcome{}, res.diag, &fetchFail{reason, codeOfReason(reason)}
	}
	if res.out.Kind != graph.OutcomeComplete && res.out.Kind != graph.OutcomeIncomplete {
		return nil, graph.Outcome{}, res.diag, &fetchFail{ReasonInternal, ""}
	}
	if res.out.Reason != "" && !validCodeWord(res.out.Reason) {
		res.out.Reason = ""
	}
	return res.b, res.out, res.diag, nil
}

// failed commits a Failed fetch (parking the source for a parked reason)
// and returns the wait.
func (w *worker) failed(t contract.Time, mono time.Duration, reason, code string, took time.Duration,
	detail ...string) time.Duration {
	if parked(reason) {
		w.r.park(reason, code, nil, detail...)
		w.parkGen = w.currentGen()
	}
	return w.failedCommit(t, mono, reason, code, took)
}

func (w *worker) failedCommit(t contract.Time, mono time.Duration, reason, code string, took time.Duration) time.Duration {
	r, m := w.r, w.r.m
	w.commitAt(t, mono, nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: reason}, nil, Diag{}, took,
		&fetchFail{reason, code})
	if parked(reason) {
		return -1
	}
	w.fails++
	return backoff(w.fails, r.interval, m.cfg.Rand())
}

// commitFetch commits a mapped fetch and returns the wait.
func (w *worker) commitFetch(t contract.Time, mono time.Duration, b *graph.Batch, out graph.Outcome, diag Diag,
	gaps map[string]string, took time.Duration) time.Duration {
	r, m := w.r, w.r.m
	ok := w.commitAt(t, mono, b, out, gaps, diag, took, nil)
	if !ok {
		w.fails++
		return backoff(w.fails, r.interval, m.cfg.Rand())
	}
	w.fails = 0
	return jitter(r.interval, m.cfg.Rand())
}

// commitOutcome commits an outcome stamped now (a stop commit or a parked
// scope's one Failed).
func (w *worker) commitOutcome(b *graph.Batch, out graph.Outcome, gaps map[string]string, diag Diag,
	took time.Duration, ff *fetchFail) bool {
	t, mono := w.r.m.clock.Stamp()
	return w.commitAt(t, mono, b, out, gaps, diag, took, ff)
}

// commitAt commits one outcome of the scope at T and updates its status,
// metrics and log line. It reports whether the store took the commit as
// asked (an over-limit fetch committed as Failed over-limit is false).
func (w *worker) commitAt(t contract.Time, mono time.Duration, b *graph.Batch, out graph.Outcome, gaps map[string]string,
	diag Diag, took time.Duration, ff *fetchFail) bool {
	r, m := w.r, w.r.m
	in := store.Input{Kind: store.InputFetch, Scope: w.scope, Batch: b, Outcome: out, Mono: mono}
	res, err := m.commit(in, t)
	fellBack := false
	if err != nil && b != nil && (errors.Is(err, graph.ErrBuildLimit) || errors.Is(err, store.ErrScopeCap) ||
		errors.Is(err, graph.ErrOverLimit)) {
		// Over the global build or scope cap (design 9.2, 12): the fetch is
		// refused whole, committed as Failed over-limit.
		b, out, ff = nil, graph.Outcome{Kind: graph.OutcomeFailed, Reason: ReasonOverLimit},
			&fetchFail{ReasonOverLimit, CodeOverLimit}
		in = store.Input{Kind: store.InputFetch, Scope: w.scope, Outcome: out, Mono: mono}
		res, err = m.commit(in, t)
		fellBack = true
	}
	if err != nil {
		m.cfg.Logf("warn", "source=%s scope=%s outcome=%s not committed (store refused)", r.src.ID, w.scope, out.Kind)
		w.noteRefused(t, out, err)
		return false
	}
	w.noteCommit(t, b, out, res, gaps, diag, took, ff)
	return !fellBack
}

// noteRefused shows a commit the store refused on the source: an outcome
// applied as "refused", and source.over-limit (scope-cap) when the store
// holds its maximum of scopes (a removed source's scopes are kept until
// their tombstones are purged), so the source never reads on with nothing
// shown (design 9.2, 9.7).
func (w *worker) noteRefused(t contract.Time, out graph.Outcome, err error) {
	r, m := w.r, w.r.m
	sc := w.scope.String()
	now := m.cfg.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.statusOf(r.src.ID, r.src.Type)
	st.scopes[sc] = true
	st.record(OutcomeRecord{T: t.Time(), Scope: sc, Kind: out.Kind.String(), Reason: out.Reason, Applied: "refused"})
	if errors.Is(err, store.ErrScopeCap) {
		st.raise(sc, CodeOverLimit, LevelNeeds, map[string]int{"scope-cap": 1}, now)
	}
}

// noteCommit updates status, metrics and the log after a commit.
func (w *worker) noteCommit(t contract.Time, b *graph.Batch, out graph.Outcome, res store.CommitResult,
	gaps map[string]string, diag Diag, took time.Duration, ff *fetchFail) {
	r, m := w.r, w.r.m
	sc := w.scope.String()
	var refused, held map[string]int
	blind := false
	facets := 0
	scanNS := int64(0)
	if b != nil {
		refused = b.Refused()
		held = b.Held()
		blind = len(b.Blind()) > 0
		facets = b.Len()
		scanNS = b.ScanTime()
	}
	clockBack := false
	if res.Graph != nil {
		for _, s := range res.Graph.Sources() {
			if s.Scope == sc {
				clockBack = s.State.ClockBack
				break
			}
		}
	}
	now := m.cfg.Now()
	refusedTotal := 0
	for _, n := range refused {
		refusedTotal += n
	}
	m.mu.Lock()
	st := m.statusOf(r.src.ID, r.src.Type)
	st.scopes[sc] = true
	st.record(OutcomeRecord{T: t.Time(), Scope: sc, Kind: out.Kind.String(), Reason: out.Reason,
		Applied: res.Applied.String(), Facets: facets, Refused: maps.Clone(refused), Took: took})
	st.fetches[out.Kind.String()]++
	for k, v := range refused {
		st.refused[k] += v
	}
	if b != nil {
		m.typeSecs[r.src.Type] += took.Seconds()
		m.typeN[r.src.Type]++
		m.scanSecs[r.src.Type] += float64(scanNS) / 1e9
		if diag.SMBIOS != "" {
			m.smbios[sc] = diag.SMBIOS
		} else {
			delete(m.smbios, sc)
		}
	}
	if out.Kind == graph.OutcomeComplete || out.Kind == graph.OutcomeIncomplete {
		if t.Time().After(st.lastGood) {
			st.lastGood = t.Time()
		}
	}
	next := map[string]*ActiveCode{}
	if b == nil {
		// A failed fetch keeps the data codes of the last read (it says
		// nothing new about them) and adds its own.
		for c, a := range st.codes[sc] {
			if a.Level != LevelBlocking && codeOfReasonCode(c) == "" {
				cp := *a
				next[c] = &cp
			}
		}
		// A parked reason's code is the source's (park), not each scope's.
		if ff != nil && ff.code != "" && !parked(ff.reason) {
			next[ff.code] = &ActiveCode{Level: levelOf(ff.code)}
		}
	} else {
		for _, c := range diag.Codes {
			if contractCode(c) {
				next[c] = &ActiveCode{Level: levelOf(c)}
			}
		}
		if len(diag.Counts) > 0 && next[CodeTrimmed] != nil {
			next[CodeTrimmed].Counts = maps.Clone(diag.Counts)
		}
		if blind {
			w.blind++
		} else {
			w.blind = 0
		}
		if w.blind >= blindRun {
			next[CodeBlindRefusal] = &ActiveCode{Level: LevelNeeds, Counts: map[string]int{"fetches": w.blind}}
		}
		if len(held) > 0 {
			next[CodeHeldRefusal] = &ActiveCode{Level: LevelNeeds, Counts: held}
		}
		if time.Duration(scanNS) > ClaimScanSlow {
			next[CodeClaimScanSlow] = &ActiveCode{Level: LevelWarning}
		}
		if len(gaps) > 0 {
			st.gaps[sc] = maps.Clone(gaps)
		} else {
			delete(st.gaps, sc)
		}
		if w.acceptDrop.Swap(false) {
			// The admin accepted the narrowed areas: this read's gaps
			// are the new normal.
			w.prevGaps, w.narrowed = nil, nil
		}
		// read-narrowed: an area read in the last good fetch that this one
		// could not read (design 9.3); an area never read is no code.
		if w.prevGaps != nil {
			for a := range gaps {
				if !w.prevGaps[a] {
					if w.narrowed == nil {
						w.narrowed = map[string]bool{}
					}
					w.narrowed[a] = true
				}
			}
		}
		for a := range w.narrowed {
			if _, ok := gaps[a]; !ok {
				delete(w.narrowed, a)
			}
		}
		if w.prevGaps == nil || len(w.narrowed) == 0 {
			w.prevGaps = map[string]bool{}
			for a := range gaps {
				w.prevGaps[a] = true
			}
		}
		if len(w.narrowed) > 0 {
			next[CodeReadNarrowed] = &ActiveCode{Level: LevelNeeds, Counts: map[string]int{"areas": len(w.narrowed)}}
		}
		w.fails = 0
	}
	if clockBack {
		next[codeClockBack] = &ActiveCode{Level: LevelNeeds}
	} else {
		delete(next, codeClockBack)
	}
	st.setCodes(sc, next, now)
	if b != nil && st.parked == "" {
		// A good read clears the source-level failure codes.
		for c := range st.codes[""] {
			if c != CodeOverLimit {
				st.clear("", c)
			}
		}
	}
	m.mu.Unlock()
	if out.Kind == graph.OutcomeFailed {
		m.cfg.Logf("warn", "source=%s scope=%s outcome=failed reason=%s took=%s", r.src.ID, sc, out.Reason,
			took.Round(time.Millisecond))
		return
	}
	m.cfg.Logf("info", "source=%s scope=%s outcome=%s applied=%s facets=%d refused=%d took=%s", r.src.ID, sc,
		out.Kind, res.Applied, facets, refusedTotal, took.Round(time.Millisecond))
	if len(held) > 0 {
		heldTotal := 0
		for _, n := range held {
			heldTotal += n
		}
		m.cfg.Logf("info", "source=%s scope=%s code=%s refused=%d", r.src.ID, sc, CodeHeldRefusal, heldTotal)
	}
}

// codeOfReasonCode reports the reason a failure code stands for ("" for a
// data code).
func codeOfReasonCode(code string) string {
	for _, r := range Reasons() {
		if codeOfReason(r) == code && code != "" {
			return r
		}
	}
	return ""
}

// contractCode reports whether c is a dotted code the collector may show.
func contractCode(c string) bool { return contract.ValidCode(c) }

// reasonOf maps a fetch error to its Failed reason and code (design 9.3).
// It never keeps the error's text.
func reasonOf(err error, fctx context.Context) (string, string) {
	var fe *FetchError
	switch {
	case errors.As(err, &fe):
		reason := fe.Reason
		if !validCodeWord(reason) {
			reason = ReasonInternal
		}
		code := fe.Code
		if code == "" || !contract.ValidCode(code) {
			code = codeOfReason(reason)
		}
		return reason, code
	case errors.Is(err, context.DeadlineExceeded) || fctx != nil && fctx.Err() == context.DeadlineExceeded:
		return ReasonTimeout, ""
	case errors.Is(err, sourcecfg.ErrAddressChanged), errors.Is(err, sourcecfg.ErrSecretMissing):
		return ReasonAuth, CodeAuthFailed
	}
	return ReasonInternal, ""
}

// gapNotes returns the areas a read could not cover, as fixed words (the
// reader's Gap.What, "/guest" for a per-guest area), each with its reason
// word, for source.read-narrowed and the coverage "not read (why)".
func gapNotes(obs Observation, member string) map[string]string {
	out := map[string]string{}
	add := func(area, why string) {
		if !validCodeWord(why) {
			why = "failed"
		}
		if len(area) > 0 && len(area) <= 40 {
			if _, ok := out[area]; !ok {
				out[area] = why
			}
		}
	}
	switch o := obs.(type) {
	case proxmox.ObservationV2:
		for _, g := range o.Gaps {
			if member != "" && g.Node != "" && g.Node != member {
				continue
			}
			if g.VMID != 0 {
				add(g.What+"/guest", string(g.Reason))
				continue
			}
			add(g.What, string(g.Reason))
		}
	case docker.ObservationV2:
		for _, g := range o.Gaps {
			add(g.What, string(g.Reason))
		}
	case Gapped:
		for _, g := range o.GapAreas() {
			add(g, "failed")
		}
	}
	return out
}

// Gapped is an optional Observation method for a type the collector does
// not know: the areas the read could not cover, as fixed words.
type Gapped interface{ GapAreas() []string }
