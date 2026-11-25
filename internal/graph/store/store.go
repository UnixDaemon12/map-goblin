// Package store keeps the graph at rest (design section 5): sealed input
// files (the ID key, the decisions, one file per source scope, a checkpoint
// of the ID assignment) and a sealed journal of commits. A commit is
// computed in memory by the pure core (graph.Ingest, graph.Build,
// graph.Diff), journaled first, then its input files are written, then the
// new immutable graph is published. Every Open re-runs the build of the
// last commit and checks it against the journal, so recovery after a crash
// is "re-run one pure function".
//
// The store reads no clock: every time comes from the caller. It logs codes,
// counts, commit and journal line numbers only, never labels, keys, native
// keys or attribute values, and its errors carry no input.
package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Store limits and timings (documented defaults).
const (
	// MaxScopes is the most source scopes a store keeps (design 5.2).
	MaxScopes = 64
	// CheckpointEvery is the least time, in commit T, between two
	// checkpoints while commits arrive (design 5.2: at most every 5
	// minutes when dirty, at clean stop, after recovery).
	CheckpointEvery = 300
	// ClockSlack is how far a commit's time may run ahead of the
	// monotonic time elapsed since the last commit before the store holds
	// purges and expiries for the admin (SECU-5).
	ClockSlack = 300
)

// File roles (sealed additional data) and names.
const (
	roleIDKey        = "id-key"
	roleDecisions    = "decisions"
	roleState        = "state"
	rolePrefixSource = "source:"
	// rolePrefixRelease names, in a begin record's files, a scope the
	// commit releases: its source files are deleted (A1Q-5).
	rolePrefixRelease = "release:"

	fileIDKey         = "id-key.json"
	fileDecisions     = "decisions.json"
	fileDecisionsPrev = "decisions.prev.json"
	fileState         = "state.json"
	fileStatePrev     = "state.prev.json"
	dirSources        = "sources"
	dirJournal        = "journal"
	fileLock          = "LOCK"
	// fileRekey marks a rekey in progress: written before Rekey re-seals
	// anything, removed once it has re-sealed the ID key (A1S-6).
	fileRekey = "REKEY"

	maxIDKeyBytes = 4 << 10
)

// Held codes: the store is open, holds no graph and writes nothing until
// the admin acts (design 5.6). A held store is never overwritten.
const (
	HeldIDKeyMissing     = "id-key-missing"
	HeldIDKeyDamaged     = "id-key-damaged"
	HeldOtherKey         = "other-key"
	HeldDecisionsMissing = "decisions-missing"
	HeldDecisionsDamaged = "decisions-damaged"
	HeldKeyCheck         = "key-check"
	HeldSourcesOverCap   = "sources-over-cap"
	// HeldRekey: a rekey stopped part way (its REKEY marker is there):
	// run it again with both keys; if none was running, remove REKEY.
	HeldRekey = "rekey-incomplete"
)

// Needs-you codes: the store works, and the admin should look.
const (
	NeedIDsRebuilt       = "ids-rebuilt"
	NeedJournalDamaged   = "journal-damaged"
	NeedSourceDamaged    = "source-damaged"
	NeedSourceLost       = "source-lost"
	NeedDecisionsRebuilt = "decisions-rebuilt"
	NeedRecovered        = "recovered"
	NeedClockForward     = "clock-forward"
)

// Errors; they carry no input.
var (
	ErrNoSealer = errors.New("store: no master key (no graph without one)")
	ErrHeld     = errors.New("store: held")
	ErrBroken   = errors.New("store: a write failed; reopen to recover")
	ErrClosed   = errors.New("store: closed")
	ErrInput    = errors.New("store: bad commit input")
	ErrScopeCap = errors.New("store: too many source scopes")
)

// Logf receives the store's log lines: codes, counts, commit and journal
// line numbers, and the base name of a damaged checkpoint or decisions
// copy (R1112-N-4); never a path.
type Logf func(format string, args ...any)

// InputKind is what a commit applies.
type InputKind uint8

// Commit inputs (design 5.4).
const (
	// The zero InputKind is no input: Commit refuses it (ErrInput).
	_ InputKind = iota
	// InputFetch is one fetch outcome of one scope, a source removal
	// (OutcomeRemoved) or a revocation (OutcomeRevoked).
	InputFetch
	// InputDecide adds one decision; the store mints its ID.
	InputDecide
	// InputUndecide removes one decision.
	InputUndecide
	// InputTick is the hourly purge at the maximum committed T.
	InputTick
)

// Input is one commit's input.
type Input struct {
	Kind InputKind
	// Scope, Batch and Outcome describe a fetch (graph.Ingest). Scope may
	// be zero when Batch is set.
	Scope   graph.Scope
	Batch   *graph.Batch
	Outcome graph.Outcome
	// Decision is the decision InputDecide adds; its ID and Created are
	// left zero (the store sets them from the commit).
	Decision graph.Decision
	// Remove is the decision InputUndecide removes.
	Remove contract.ID
	// Mono is an optional monotonic clock reading (any fixed origin within
	// one process run) taken with the commit's time; the store compares it
	// with the wall-clock time to catch a forward jump. Zero: none.
	Mono time.Duration
}

// CommitResult is what a commit did.
type CommitResult struct {
	// Commit is the commit's number; unchanged when nothing needed writing
	// (a tick that purged nothing).
	Commit uint64
	// T is the commit's T (the purge and expiry clock).
	T     contract.Time
	Graph *graph.Graph
	// Applied is a fetch's outcome as processed (graph.IngestResult).
	Applied graph.OutcomeKind
	// Decision is the minted ID of an added decision.
	Decision contract.ID
	// Records is the number of journal lines written.
	Records int
	Report  graph.Report
}

// State is the store's condition.
type State struct {
	// Held is a held code, or "" when the store works.
	Held string
	// Needs lists needs-you codes, sorted.
	Needs []string
	// Broken says a write after the journal failed: the store refuses
	// commits and Changes until it is reopened, which settles the commit
	// (A1K-STO-2).
	Broken bool
}

// OK reports whether the store works: it is neither held nor broken.
func (st State) OK() bool { return st.Held == "" && !st.Broken }

// options are the store's tunables (tests shrink them).
type options struct {
	segMax          int64
	chunk           int
	checkpointEvery int64
	journalKeep     int64
	journalMax      int64
}

func defaultOptions() options {
	return options{segMax: SegmentMax, chunk: maxChunk, checkpointEvery: CheckpointEvery, journalKeep: JournalKeep, journalMax: JournalMax}
}

// Store is an open graph folder. One goroutine at a time commits (the
// store mutex); Graph is lock-free.
type Store struct {
	dir   string
	f     fsys
	seal  Sealer
	logf  Logf
	opt   options
	lockc io.Closer

	mu     sync.Mutex
	held   string
	needs  map[string]bool
	broken bool
	closed bool

	key       graph.IDKey
	store     [16]byte
	sections  map[string]*graph.Section
	secCommit map[string]uint64
	decisions *graph.Decisions
	decCommit uint64
	g         atomic.Pointer[graph.Graph]
	commit    uint64
	maxT      contract.Time
	jr        *journal
	ckCommit  uint64
	ckT       contract.Time
	// ckFiles holds the commits of the checkpoint copies in state.json and
	// state.prev.json (0: missing or unusable), and ckThere whether
	// anything is at state.json; retention keeps the older copy replayable
	// (retainFrom, A1K-STO-1).
	ckFiles [2]uint64
	ckThere bool
	dirty   bool

	coalesce map[coalesceKey]*coalesceVal

	clockHeld bool
	haveMono  bool
	lastMono  time.Duration
	lastWall  contract.Time

	// loose lists files found with group or other bits while recovery
	// loaded them; tidy tightens them once no hold is possible.
	loose []looseFile
}

// looseFile binds a later permission repair to the inode actually read.
type looseFile struct {
	path string
	info fs.FileInfo
}

type coalesceKey struct {
	entity contract.ID
	field  string
}

type coalesceVal struct {
	last    contract.Time
	pending int64
}

// Open opens (or creates) the graph folder dir with the sealer for the
// master key's graph subkey, recovering from any crash (design 5.5, 5.6).
// It fails for a missing sealer, a folder that is a symbolic link, or a
// LOCK held by another process. A store that cannot be trusted opens held:
// State says why, Graph is nil, and Commit refuses.
func Open(dir string, s Sealer, logf Logf) (*Store, error) {
	st, err := open(dir, s, logf, osFS{}, defaultOptions())
	return st, scrub(err)
}

func open(dir string, s Sealer, logf Logf, f fsys, opt options) (*Store, error) {
	if s == nil || !isKeyID(s.KeyID()) {
		return nil, ErrNoSealer
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// The graph folder: created when missing, refused when it is not a
	// plain folder; a loose mode is tightened by recovery's tidy, once no
	// hold is possible (A1Q-10).
	if _, err := f.lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if _, err := ensureDir(f, dir); err != nil {
			return nil, err
		}
		// The new folder's entry is synced in its parent, so a power loss
		// cannot lose a store once its files are synced (A1K-STO-7). Best
		// effort, as the vault does: the parent is not the store's, and a
		// folder that cannot be opened or synced keeps the store working,
		// said in the log (R11R-16); a later Open finds the folder and does
		// not try again.
		if err := f.syncDir(filepath.Dir(dir)); err != nil {
			logf("store: the graph folder's parent was not synced")
		}
	} else if err != nil {
		return nil, err
	} else if err := plainDir(f, dir); err != nil {
		return nil, err
	}
	lk, err := f.lock(filepath.Join(dir, fileLock))
	if err != nil {
		return nil, err
	}
	st := &Store{dir: dir, f: f, seal: s, logf: logf, opt: opt, lockc: lk, needs: map[string]bool{},
		sections: map[string]*graph.Section{}, secCommit: map[string]uint64{}, coalesce: map[coalesceKey]*coalesceVal{}}
	if err := st.recover(); err != nil {
		_ = lk.Close()
		return nil, err
	}
	return st, nil
}

// String prints the store without its contents or key.
func (s *Store) String() string { return "graph store" }

// Graph returns the published graph, or nil while held. It never blocks.
func (s *Store) Graph() *graph.Graph { return s.g.Load() }

// State returns the store's condition.
func (s *Store) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return State{Held: s.held, Needs: slices.Sorted(maps.Keys(s.needs)), Broken: s.broken}
}

// Decisions returns a copy of the stored decisions, sorted by ID (nil
// while none is stored). Read-only: it changes nothing.
func (s *Store) Decisions() []graph.Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decisions == nil {
		return nil
	}
	return s.decisions.List()
}

// Commit applies one input at time t (from Atlas's clock; a fetch's start
// for a fetch): compute and seal every byte in memory, journal, write the
// input files, publish (design 5.4). Any error before the journal write
// leaves everything as it was (only the clock reading is kept). A write
// error after it marks the store broken: the next Open settles the commit.
func (s *Store) Commit(in Input, t contract.Time) (CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.commitLocked(in, t)
	return r, scrub(err)
}

func (s *Store) commitLocked(in Input, t contract.Time) (CommitResult, error) {
	if err := s.writable(); err != nil {
		return CommitResult{}, err
	}
	c, err := s.prepare(in, t)
	if err != nil {
		return CommitResult{}, err
	}
	return s.finish(c)
}

// prepare reads the clock and turns an input into a pending commit: the
// new sections or decisions and the begin record. It writes nothing.
func (s *Store) prepare(in Input, t contract.Time) (*pending, error) {
	if t.IsZero() {
		return nil, ErrInput
	}
	commitT, fetchT := s.clock(t, in.Mono)
	c := &pending{commit: s.commit + 1, t: commitT, sections: maps.Clone(s.sections), decisions: s.decisions}
	var err error
	switch in.Kind {
	case InputFetch:
		err = s.prepFetch(c, in, fetchT)
	case InputDecide:
		err = s.prepDecide(c, in)
	case InputUndecide:
		err = s.prepUndecide(c, in)
	case InputTick:
		s.prepTick(c)
	default:
		err = ErrInput
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Checkpoint writes state.json now if anything changed since the last one.
func (s *Store) Checkpoint() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	if !s.dirty {
		return nil
	}
	return scrub(s.checkpoint())
}

// AcceptClock is the admin's answer to NeedClockForward: the next commit's
// time is taken as it comes, and purges and expiries run on it again.
func (s *Store) AcceptClock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clockHeld = false
	delete(s.needs, NeedClockForward)
}

// Close writes a checkpoint when one is due (clean stop) and releases the
// LOCK. A held or broken store writes nothing.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.held == "" && !s.broken && s.dirty {
		err = s.checkpoint()
	}
	if e := s.lockc.Close(); err == nil {
		err = e
	}
	return scrub(err)
}

func (s *Store) writable() error {
	switch {
	case s.closed:
		return ErrClosed
	case s.held != "":
		return ErrHeld
	case s.broken:
		return ErrBroken
	}
	return nil
}

// clock returns the commit's T (never earlier than the last commit's) and
// the T Ingest uses (the fetch's start, compared per scope; CONS-4). A
// forward jump beyond the monotonic time elapsed plus ClockSlack holds the
// purge clock where it was until AcceptClock (SECU-5), and fetches are
// clamped to it meanwhile, so nothing moves toward deletion on a clock the
// admin has not accepted.
func (s *Store) clock(t contract.Time, mono time.Duration) (commitT, fetchT contract.Time) {
	if mono > 0 {
		if s.haveMono && t.After(s.lastWall) && !s.maxT.IsZero() {
			elapsed := int64((mono - s.lastMono) / time.Second)
			if t.Unix()-s.lastWall.Unix() > elapsed+ClockSlack {
				if !s.clockHeld {
					s.logf("store: clock jumped forward; purges held")
				}
				s.clockHeld = true
				s.needs[NeedClockForward] = true
			}
		}
		s.haveMono, s.lastMono, s.lastWall = true, mono, t
	}
	if s.clockHeld && !s.maxT.IsZero() {
		if t.After(s.maxT) {
			t = s.maxT
		}
		return s.maxT, t
	}
	if s.maxT.After(t) {
		return s.maxT, t
	}
	return t, t
}

// pending is one commit computed in memory.
type pending struct {
	commit uint64
	t      contract.Time
	begin  beginRec
	// sections is the whole set after the commit; changed lists the scopes
	// whose files it writes, in order.
	sections  map[string]*graph.Section
	changed   []string
	decisions *graph.Decisions
	decWrite  bool
	// ops are decision.added and decision.removed records.
	ops         []decisionOp
	sourceCodes []string
	storeCodes  []storeEvent
	cause       string
	applied     graph.OutcomeKind
	minted      contract.ID
	prune       int
	tick        bool
	// released lists the scopes the commit releases (removed or revoked,
	// every item purged): dropped from sections, their files deleted.
	released []string
	// coalesce holds the coalescing windows to apply once the commit is
	// durable: fields written restart their window, fields left out add
	// to their pending count.
	coKept, coDropped []coalesceKey
	// Recovery only: the assignment to build on, and no Diff (the graph
	// before the crash is not known).
	prevAssign *graph.Assignment
	noDiff     bool
}

type decisionOp struct {
	code string
	d    graph.Decision
}

type storeEvent struct {
	code   string
	counts map[string]int64
}

func (s *Store) prepFetch(c *pending, in Input, fetchT contract.Time) error {
	scope := in.Scope
	if in.Batch != nil {
		scope = in.Batch.Scope()
	}
	name := scope.String()
	if scope.IsZero() || !validScopeName(name) {
		return ErrInput
	}
	prev := s.sections[name]
	if prev == nil && len(s.sections) >= MaxScopes {
		return ErrScopeCap
	}
	if prev == nil && scope.Class() == graph.ClassPeer {
		// Peers have their own budget (A1G-6): at most graph.MaxPeerScopes
		// peer scopes, so peer data can never push a build over a cap.
		n := 0
		for _, sec := range s.sections {
			if sec.Scope.Class() == graph.ClassPeer {
				n++
			}
		}
		if n >= graph.MaxPeerScopes {
			return ErrScopeCap
		}
	}
	_, acceptDrop := s.decisions.AcceptDrop(name)
	res, err := graph.Ingest(graph.IngestInput{Prev: prev, Scope: scope, Batch: in.Batch, Outcome: in.Outcome,
		T: fetchT, AcceptDrop: acceptDrop})
	if err != nil {
		return err
	}
	c.sections[name] = res.Section
	c.changed = []string{name}
	c.applied = res.Applied
	c.sourceCodes = res.Codes
	c.cause = "scan"
	files := []string{rolePrefixSource + name}
	if res.AcceptDropUsed {
		d, _ := s.decisions.AcceptDrop(name)
		ds := s.decisions.Clone()
		if err := ds.Remove(d.ID); err != nil {
			return err
		}
		c.decisions, c.decWrite = ds, true
		c.ops = append(c.ops, decisionOp{CodeDecisionRemoved, d})
		files = append(files, roleDecisions)
	}
	reason := in.Outcome.Reason
	if !validCodeWord(reason) {
		reason = ""
	}
	c.begin = beginRec{Input: inputFetch, Scope: name, Outcome: res.Applied.String(), Reason: reason, Fetch: fetchT, Files: files}
	return nil
}

func (s *Store) prepDecide(c *pending, in Input) error {
	x := in.Decision
	if x.ID != "" || !x.Created.IsZero() {
		return ErrInput
	}
	idx := 0
	next := func() contract.ID {
		idx++
		return s.key.Decision(c.commit, idx)
	}
	x.ID, x.Created = s.key.Decision(c.commit, 0), c.t
	ds := s.decisions.Clone()
	ch, err := ds.Add(x, s.g.Load(), next)
	if err != nil {
		return err
	}
	c.ops = append(c.ops, decisionOp{CodeDecisionAdded, x})
	for _, d := range ch.Removed {
		c.ops = append(c.ops, decisionOp{CodeDecisionRemoved, d})
	}
	for _, d := range ch.Added {
		c.ops = append(c.ops, decisionOp{CodeDecisionAdded, d})
	}
	c.decisions, c.decWrite, c.minted, c.cause = ds, true, x.ID, "decision"
	c.begin = beginRec{Input: inputDecision, Files: []string{roleDecisions}}
	return nil
}

func (s *Store) prepUndecide(c *pending, in Input) error {
	var found *graph.Decision
	for _, d := range s.decisions.List() {
		if d.ID == in.Remove {
			found = &d
			break
		}
	}
	if found == nil {
		return graph.ErrDecisionMissing
	}
	ds := s.decisions.Clone()
	if err := ds.Remove(in.Remove); err != nil {
		return err
	}
	c.ops = append(c.ops, decisionOp{CodeDecisionRemoved, *found})
	c.decisions, c.decWrite, c.cause = ds, true, "decision"
	c.begin = beginRec{Input: inputDecision, Files: []string{roleDecisions}}
	return nil
}

func (s *Store) prepTick(c *pending) {
	// Against the durable T, not the tick's: an idle tick commits nothing
	// and leaves maxT where it was, and a later commit's T is never below
	// maxT, so a window over at maxT can coalesce nothing again (V-STORE-5).
	s.pruneCoalesce(s.maxT)
	var files []string
	for _, name := range slices.Sorted(maps.Keys(s.sections)) {
		ns, tr := graph.Tick(s.sections[name], c.t)
		if ns.Released() {
			// Removed or revoked and every item purged: the scope is
			// released, so it no longer counts toward MaxScopes (A1Q-5).
			delete(c.sections, name)
			c.released = append(c.released, name)
			files = append(files, rolePrefixRelease+name)
			continue
		}
		// Tick only deletes stubs; a count change must be durable even when
		// no public item transition was emitted.
		if len(tr) > 0 || len(ns.Stubs) != len(s.sections[name].Stubs) {
			c.sections[name] = ns
			c.changed = append(c.changed, name)
			files = append(files, rolePrefixSource+name)
		}
	}
	if len(c.released) > 0 {
		c.storeCodes = append(c.storeCodes, storeEvent{CodeScopeReleased, map[string]int64{"scopes": int64(len(c.released))}})
	}
	c.cause, c.tick = "tick", true
	c.begin = beginRec{Input: inputTick, Files: files}
	c.prune = prunable(s.jr.segs, s.retainFrom(), c.t, s.opt.journalKeep, s.opt.journalMax)
	if c.prune > 0 {
		// The record names the first seq the journal keeps, so a journal
		// that starts later had its head deleted unjournaled (A1Q-1).
		c.storeCodes = append(c.storeCodes, storeEvent{CodeJournalPruned, map[string]int64{"segments": int64(c.prune),
			countFirstSeq: int64(s.jr.segs[c.prune].firstSeq)}})
	}
}

// sortedSections returns the sections in scope order.
func sortedSections(m map[string]*graph.Section) []*graph.Section {
	out := make([]*graph.Section, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, m[k])
	}
	return out
}

// computed is a pending commit's build and diff.
type computed struct {
	g       *graph.Graph
	delta   graph.Delta
	changes []graph.Change
	rep     graph.Report
	// idle: a tick that changed nothing (no commit is written).
	idle bool
}

// compute builds the graph a pending commit gives and diffs it with the
// published one. It writes nothing.
func (s *Store) compute(c *pending) (*computed, error) {
	old := s.g.Load()
	prevAssign := c.prevAssign
	if prevAssign == nil && old != nil {
		prevAssign = old.Assignment()
	}
	g, delta, rep, err := graph.Build(graph.Inputs{Sections: sortedSections(c.sections), Decisions: c.decisions,
		Assignment: prevAssign, Key: s.key, T: c.t})
	if err != nil {
		return nil, err
	}
	out := &computed{g: g, delta: delta, rep: rep}
	if !c.noDiff {
		out.changes = graph.Diff(old, g)
	}
	out.idle = c.tick && len(c.changed) == 0 && len(c.released) == 0 && delta.Empty() && len(out.changes) == 0 && c.prune == 0
	return out, nil
}

// finish builds, journals, writes and publishes a prepared commit.
func (s *Store) finish(c *pending) (CommitResult, error) {
	// 1. Compute in memory: build, diff, and every byte the commit writes,
	// sealed. Any error here refuses the commit and writes nothing.
	cp, err := s.compute(c)
	if err != nil {
		return CommitResult{}, err
	}
	if cp.idle {
		return CommitResult{Commit: s.commit, T: s.maxT, Graph: s.g.Load()}, nil
	}
	g, rep := cp.g, cp.rep
	enc, err := s.encode(c, g, cp.delta, cp.changes)
	if err != nil {
		return CommitResult{}, err
	}
	// 2. Journal.
	if bad, err := s.jr.write(enc.journal); err != nil {
		if bad {
			s.broken = true
		}
		s.logf("store: commit %d: journal write failed", c.commit)
		return CommitResult{}, err
	}
	// 3. Input files, in the begin record's order.
	for _, fw := range enc.files {
		if err := s.writeFile(fw); err != nil {
			s.broken = true
			s.logf("store: commit %d: input write failed", c.commit)
			return CommitResult{}, err
		}
	}
	// Released scopes' files go after the journal says so; recovery
	// deletes what a crash left (A1Q-5).
	if err := s.deleteReleased(c.released); err != nil {
		s.broken = true
		s.logf("store: commit %d: release failed", c.commit)
		return CommitResult{}, err
	}
	// 4. Publish.
	s.sections = c.sections
	for _, name := range c.changed {
		s.secCommit[name] = c.commit
	}
	for _, name := range c.released {
		delete(s.secCommit, name)
	}
	if c.decWrite {
		s.decisions, s.decCommit = c.decisions, c.commit
	}
	s.g.Store(g)
	s.commit, s.maxT, s.dirty = c.commit, c.t, true
	s.applyCoalesce(c)
	s.logf("store: commit %d: %d records", c.commit, enc.lines)
	// Retention, after the commit that journals it.
	if c.prune > 0 {
		s.pruneJournal(c.prune)
	}
	// 5. Checkpoint, at most every CheckpointEvery of commit time.
	if c.t.Unix()-s.ckT.Unix() >= s.opt.checkpointEvery || s.ckT.IsZero() {
		if err := s.checkpoint(); err != nil {
			s.logf("store: commit %d: checkpoint failed", c.commit)
		}
	}
	return CommitResult{Commit: c.commit, T: c.t, Graph: g, Applied: c.applied, Decision: c.minted,
		Records: enc.lines, Report: rep}, nil
}

// encoded is a commit ready to write: its sealed journal lines placed in
// segments and its sealed input files.
type encoded struct {
	journal *journalWrite
	files   []fileWrite
	lines   int
}

// fileWrite is one sealed input file to write atomically, keeping the
// current one as prev.
type fileWrite struct {
	path, prev string
	data       []byte
}

// encode turns a computed commit into its bytes (design 7.6's "commit
// encode and seal"): the journal records, sealed line by line and placed in
// segments, then the source files and decisions.json, sealed, in the begin
// record's order. It writes nothing.
func (s *Store) encode(c *pending, g *graph.Graph, delta graph.Delta, changes []graph.Change) (*encoded, error) {
	c.begin.Commit, c.begin.Time, c.begin.Decisions = c.commit, c.t, s.decCommit
	c.begin.Sources = s.sourceCommits()
	c.begin.Removed = removedScopes(c.sections)
	plains, err := s.records(c, g, delta, changes)
	if err != nil {
		return nil, err
	}
	enc := &encoded{lines: len(plains)}
	for _, name := range c.changed {
		fw, err := s.sectionFile(c.sections[name], c.commit, c.t)
		if err != nil {
			return nil, err
		}
		enc.files = append(enc.files, fw)
	}
	if c.decWrite {
		fw, err := s.decisionsFile(c.decisions, c.commit, c.t)
		if err != nil {
			return nil, err
		}
		enc.files = append(enc.files, fw)
	}
	if enc.journal, err = s.jr.place(plains, c.commit, c.t); err != nil {
		return nil, err
	}
	return enc, nil
}

// sourceCommits lists, sorted by scope, the commit of every source file the
// store holds: what the next begin record names (A1Q-1).
func (s *Store) sourceCommits() []srcCommit {
	out := make([]srcCommit, 0, len(s.secCommit))
	for _, sc := range slices.Sorted(maps.Keys(s.secCommit)) {
		out = append(out, srcCommit{Scope: sc, Commit: s.secCommit[sc]})
	}
	return out
}

// removedScopes lists, sorted, the scopes whose section is removed or
// revoked (A1S-2): what a begin record and the checkpoint name, so a
// fallback applies the removal again.
func removedScopes(m map[string]*graph.Section) []string {
	var out []string
	for sc, sec := range m {
		if sec.State.Removed {
			out = append(out, sc)
		}
	}
	slices.Sort(out)
	return out
}

// deleteReleased deletes the source files (current and prev) of released
// scopes; a missing one is fine.
func (s *Store) deleteReleased(scopes []string) error {
	if len(scopes) == 0 {
		return nil
	}
	for _, sc := range scopes {
		for _, prev := range []bool{false, true} {
			if err := s.f.remove(s.sourcePath(sc, prev)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return s.f.syncDir(s.path(dirSources))
}

func (s *Store) sourcePath(scope string, prev bool) string {
	if prev {
		return filepath.Join(s.dir, dirSources, scope+".prev.json")
	}
	return filepath.Join(s.dir, dirSources, scope+".json")
}

// sectionFile seals a scope's source file.
func (s *Store) sectionFile(sec *graph.Section, commit uint64, t contract.Time) (fileWrite, error) {
	name := sec.Scope.String()
	plain, err := graph.MarshalSection(sec, commit, t)
	if err != nil {
		return fileWrite{}, err
	}
	raw, err := sealFile(s.seal, rolePrefixSource+name, s.store[:], plain, graph.MaxSectionBytes)
	if err != nil {
		return fileWrite{}, err
	}
	return fileWrite{path: s.sourcePath(name, false), prev: s.sourcePath(name, true), data: raw}, nil
}

// decisionsFile seals decisions.json.
func (s *Store) decisionsFile(d *graph.Decisions, commit uint64, t contract.Time) (fileWrite, error) {
	plain, err := graph.MarshalDecisions(d, commit, t)
	if err != nil {
		return fileWrite{}, err
	}
	raw, err := sealFile(s.seal, roleDecisions, s.store[:], plain, graph.MaxDecisionsBytes)
	if err != nil {
		return fileWrite{}, err
	}
	return fileWrite{path: filepath.Join(s.dir, fileDecisions), prev: filepath.Join(s.dir, fileDecisionsPrev), data: raw}, nil
}

// writeFile writes one sealed input file (the sources folder is made when
// missing).
func (s *Store) writeFile(fw fileWrite) error {
	if filepath.Base(filepath.Dir(fw.path)) == dirSources {
		if _, err := ensureDir(s.f, filepath.Dir(fw.path)); err != nil {
			return err
		}
	}
	return writeAtomic(s.f, fw.path, fw.prev, fw.data)
}

func (s *Store) writeSection(sec *graph.Section, commit uint64, t contract.Time) error {
	fw, err := s.sectionFile(sec, commit, t)
	if err != nil {
		return err
	}
	return s.writeFile(fw)
}

func (s *Store) writeDecisions(d *graph.Decisions, commit uint64, t contract.Time) error {
	fw, err := s.decisionsFile(d, commit, t)
	if err != nil {
		return err
	}
	return s.writeFile(fw)
}

// checkpoint writes state.json: the assignment, the key check, the commit
// and its T, the commit of every kept scope's source file and of
// decisions.json (V-STORE-7: a file older than these is refused at Open
// even with the whole journal gone), and the removed or revoked scopes
// (A1S-2).
func (s *Store) checkpoint() error {
	g := s.g.Load()
	if g == nil {
		return nil
	}
	cp := graph.Checkpoint{Sources: map[string]uint64{}, Decisions: s.decCommit, Removed: removedScopes(s.sections)}
	for sc, c := range s.secCommit {
		if c > 0 {
			cp.Sources[sc] = c
		}
	}
	plain, err := graph.MarshalAssignment(g.Assignment(), s.key.Check(), s.commit, s.maxT, cp)
	if err != nil {
		return err
	}
	raw, err := sealFile(s.seal, roleState, s.store[:], plain, graph.MaxAssignmentBytes)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.f, filepath.Join(s.dir, fileState), filepath.Join(s.dir, fileStatePrev), raw); err != nil {
		return err
	}
	if s.ckThere {
		// writeAtomic made the copy at state.json state.prev.json; with
		// nothing there, state.prev.json stayed as it was.
		s.ckFiles[1] = s.ckFiles[0]
	}
	s.ckFiles[0], s.ckThere = s.commit, true
	s.ckCommit, s.ckT, s.dirty = s.commit, s.maxT, false
	return nil
}

// retainFrom is the commit retention may prune through: the older
// checkpoint copy on disk, not only the newest, so that when state.json is
// damaged the journal still continues state.prev.json and recovery replays
// from it instead of deriving IDs again (A1K-STO-1).
func (s *Store) retainFrom() uint64 {
	c := s.ckCommit
	for _, x := range s.ckFiles {
		if x > 0 {
			c = min(c, x)
		}
	}
	return c
}

// pruneJournal removes the n oldest segments (already journaled).
func (s *Store) pruneJournal(n int) {
	for k := 0; k < n; k++ {
		name := filepath.Join(s.dir, dirJournal, s.jr.segs[0].name)
		if err := s.f.remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.logf("store: journal prune failed")
			return
		}
		s.jr.segs = s.jr.segs[1:]
	}
	_ = s.f.syncDir(filepath.Join(s.dir, dirJournal))
}

// records builds a commit's line plaintexts: begin, change records
// (collapsed and coalesced), the assign record and end.
func (s *Store) records(c *pending, g *graph.Graph, delta graph.Delta, changes []graph.Change) ([][]byte, error) {
	var evs []changeRec
	add := func(code string, entity contract.ID, counts map[string]int64, d changeDelta) {
		typ, state, sev := eventShape(code)
		evs = append(evs, changeRec{Commit: c.commit, Cause: c.cause, Delta: d, Event: contract.Event{Tool: "atlas",
			Type: typ, State: state, Severity: sev, Code: code, Entity: entity, Counts: counts, Time: c.t}})
	}
	for _, sc := range c.storeCodes {
		add(sc.code, "", sc.counts, changeDelta{})
	}
	for _, code := range c.sourceCodes {
		add(code, "", nil, changeDelta{})
	}
	for _, op := range c.ops {
		doc, err := decisionDoc(op.d, c.commit, c.t)
		if err != nil {
			return nil, err
		}
		add(op.code, "", nil, changeDelta{Decision: doc})
	}
	set := map[contract.ID]bool{}
	for _, r := range delta.Set {
		set[r.ID] = true
	}
	var display []changeRec
	for _, id := range delta.Untomb {
		if !set[id] {
			display = append(display, s.change(c, graph.Change{Code: graph.CodePurged, Entity: id}))
		}
	}
	for _, ch := range changes {
		if ch.Code == graph.CodeChanged {
			var ok bool
			if ch, ok = s.coalesceChange(c, ch); !ok {
				continue
			}
		}
		display = append(display, s.change(c, ch))
	}
	evs = append(evs, collapse(display)...)
	hash := g.Hash()
	recs := make([][]byte, 0, len(evs)+3)
	b, err := c.begin.encode()
	if err != nil {
		return nil, err
	}
	recs = append(recs, b)
	for i := range evs {
		evs[i].Event.ID = s.key.Event(c.commit, i, hash)
		b, err := evs[i].encode()
		if err != nil {
			return nil, err
		}
		recs = append(recs, b)
	}
	if !delta.Empty() {
		b, err := encodeAssign(c.commit, delta)
		if err != nil {
			return nil, err
		}
		recs = append(recs, b)
	}
	var plains [][]byte
	for _, r := range recs {
		plains = append(plains, chunk(r, s.opt.chunk)...)
	}
	// The end record counts every line of the commit, its own included;
	// its length depends on that count, so settle it by fixed point.
	for k := 1; ; {
		end, err := endRec{Commit: c.commit, Records: len(plains) + k, Graph: hash}.encode()
		if err != nil {
			return nil, err
		}
		if lines := chunk(end, s.opt.chunk); len(lines) == k {
			return append(plains, lines...), nil
		} else {
			k = len(lines)
		}
	}
}

// change turns a graph.Change into a display record.
func (s *Store) change(c *pending, ch graph.Change) changeRec {
	typ, state, sev := eventShape(ch.Code)
	var counts map[string]int64
	if ch.Code == graph.CodeChanged {
		if v := s.coalescedCount(ch); v > 0 {
			counts = map[string]int64{"coalesced": v}
		}
	}
	return changeRec{Commit: c.commit, Cause: c.cause, Event: contract.Event{Tool: "atlas", Type: typ, State: state,
		Severity: sev, Code: ch.Code, Entity: ch.Entity, Counts: counts, Time: c.t},
		Delta: changeDelta{Other: ch.Other, Rel: ch.Rel, Fields: ch.Fields, Conflict: ch.Conflict, ConflictCode: ch.ConflictCode}}
}

// coalesceChange keeps at most one inventory.changed record per entity,
// per field, per hour (design 5.3). The fields left out are counted, and
// the count rides on the entity's next written record for that field.
func (s *Store) coalesceChange(c *pending, ch graph.Change) (graph.Change, bool) {
	var keep []string
	for _, field := range ch.Fields {
		k := coalesceKey{ch.Entity, field}
		if v := s.coalesce[k]; v != nil && c.t.Unix()-v.last.Unix() < coalesceWindow {
			c.coDropped = append(c.coDropped, k)
			continue
		}
		keep = append(keep, field)
		c.coKept = append(c.coKept, k)
	}
	if len(keep) == 0 {
		return ch, false
	}
	ch.Fields = keep
	return ch, true
}

// coalescedCount returns the count left out of a kept record's fields.
func (s *Store) coalescedCount(ch graph.Change) int64 {
	n := int64(0)
	for _, field := range ch.Fields {
		if v := s.coalesce[coalesceKey{ch.Entity, field}]; v != nil {
			n += v.pending
		}
	}
	return n
}

// pruneCoalesce drops the coalescing windows that are over at t and hold no
// left-out count (A1Q-4): such an entry changes nothing, since the entity's
// next change record is written either way and carries no count. Run by
// every tick with the last committed T (no later commit's T is lower), it
// keeps the map from growing with every entity that ever changed. An entry
// with a count waits for the record that carries it.
func (s *Store) pruneCoalesce(t contract.Time) {
	for k, v := range s.coalesce {
		if v.pending == 0 && t.Unix()-v.last.Unix() >= coalesceWindow {
			delete(s.coalesce, k)
		}
	}
}

// applyCoalesce updates the windows once a commit is durable.
func (s *Store) applyCoalesce(c *pending) {
	for _, k := range c.coKept {
		s.coalesce[k] = &coalesceVal{last: c.t}
	}
	for _, k := range c.coDropped {
		if v := s.coalesce[k]; v != nil {
			v.pending++
		}
	}
}

// collapse turns more than collapseOver display records with one code into
// one record with counts.items and no entity (design 5.3).
func collapse(evs []changeRec) []changeRec {
	byCode := map[string]int{}
	for _, e := range evs {
		byCode[e.Event.Code]++
	}
	var out []changeRec
	done := map[string]bool{}
	for _, e := range evs {
		n := byCode[e.Event.Code]
		if n <= collapseOver {
			out = append(out, e)
			continue
		}
		if done[e.Event.Code] {
			continue
		}
		done[e.Event.Code] = true
		e.Event.Entity, e.Delta = "", changeDelta{}
		e.Event.Counts = map[string]int64{"items": int64(n)}
		out = append(out, e)
	}
	return out
}

// eventShape maps a code to its event type, state and severity.
func eventShape(code string) (contract.EventType, contract.EventState, contract.Status) {
	switch code {
	case graph.CodeConflictOpened:
		return contract.EventProblem, contract.EventOpen, contract.StatusWarn
	case graph.CodeConflictClosed:
		return contract.EventProblem, contract.EventResolved, contract.StatusInfo
	case graph.CodeSourceStale, graph.CodeSourceIncomplete, graph.CodeSourceSuspect, graph.CodeSourceOverLimit,
		graph.CodeSourceClockBack:
		return contract.EventSource, contract.EventOpen, contract.StatusWarn
	case graph.CodeSourceFresh:
		return contract.EventSource, contract.EventResolved, contract.StatusInfo
	case graph.CodeSourceRevoked, graph.CodeSourceRemoved:
		return contract.EventSource, contract.EventOnce, contract.StatusInfo
	case CodeJournalDamaged, CodeIDsRebuilt, CodeRecovered:
		return contract.EventProblem, contract.EventOnce, contract.StatusWarn
	}
	return contract.EventChange, contract.EventOnce, contract.StatusInfo
}

// decisionDoc is a one-decision decisions document, the payload of a
// decision record.
func decisionDoc(d graph.Decision, commit uint64, t contract.Time) (string, error) {
	ds, err := graph.NewDecisions([]graph.Decision{d})
	if err != nil {
		return "", err
	}
	b, err := graph.MarshalDecisions(ds, commit, t)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// decisionOfDoc reads a decision record's payload back.
func decisionOfDoc(doc string) (graph.Decision, error) {
	ds, _, _, err := graph.UnmarshalDecisions([]byte(doc))
	if err != nil || ds.Len() != 1 {
		return graph.Decision{}, ErrDamaged
	}
	return ds.List()[0], nil
}

// Record is one journaled change record: an event (design 1.7) with its
// commit and cause.
type Record struct {
	Commit uint64
	Event  contract.Event
	// Cause is scan, decision, tick, recovery or start.
	Cause string
}

// Query selects journaled change records.
type Query struct {
	// After skips commits up to and including this one.
	After uint64
	// Limit caps the result (default 500).
	Limit int
}

// Changes returns the journaled change records of the commits after
// q.After, oldest first, at most q.Limit of them (default 500): the events
// the journal projects (Atlas's events have nothing beyond them). It holds
// the store mutex only to take a view of the journal: the segments that may
// hold such a commit (a segment whose newest commit is at most q.After is
// skipped) and their sizes then, which only grow while the store is open.
// It reads them outside the mutex, so a commit never waits for the scan
// (A1S-7), keeps only the records it returns (lead ruling: never every
// change record of the journal), and stops at the end of the commit that
// fills q.Limit. It returns only commits up to the one published when it
// took the view, and refuses a broken store (ErrBroken): its journal may
// hold a commit the next Open cuts (A1K-STO-2).
func (s *Store) Changes(q Query) ([]Record, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	if s.held != "" {
		s.mu.Unlock()
		return nil, ErrHeld
	}
	if s.broken {
		// The journal may hold a commit that was never published, which the
		// next Open cuts and whose number it reuses (A1K-STO-2).
		s.mu.Unlock()
		return nil, ErrBroken
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	// Only published commits: the view's commit bounds what is returned.
	published := s.commit
	segs := s.jr.segs
	start := 0
	for start < len(segs) && segs[start].maxCommit <= q.After {
		start++
	}
	views := make([]segView, 0, len(segs)-start)
	for _, sg := range segs[start:] {
		views = append(views, segView{name: sg.name, size: sg.size})
	}
	s.mu.Unlock()
	res, err := scanSegments(s.f, filepath.Join(s.dir, dirJournal), views, s.seal, s.store,
		scanOpts{keep: true, after: q.After, limit: q.Limit, noDelta: true})
	if err != nil {
		return nil, scrub(err)
	}
	var out []Record
	for _, ci := range res.commits {
		if ci.begin.Commit <= q.After {
			continue
		}
		if ci.begin.Commit > published {
			continue
		}
		for _, ch := range ci.changes {
			if len(out) >= q.Limit {
				return out, nil
			}
			out = append(out, Record{Commit: ci.begin.Commit, Event: ch.Event, Cause: ch.Cause})
		}
	}
	return out, nil
}

// sourceScope returns the scope a sources/ file name holds and whether it
// is the .prev copy.
func sourceScope(name string) (scope string, prev, ok bool) {
	base, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return "", false, false
	}
	if b, p := strings.CutSuffix(base, ".prev"); p {
		base, prev = b, true
	}
	return base, prev, validScopeName(base)
}

// damagedName is the name a damaged file is moved to:
// <name>.damaged-<UTC time>.
func damagedName(path string, t contract.Time) string {
	return fmt.Sprintf("%s.damaged-%s", path, t.Time().Format("20060102T150405Z"))
}
