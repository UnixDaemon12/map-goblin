package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Crash recovery and held states (design 5.5, 5.6 with SECU-10, CONS-13
// and CONS-14). Every Open runs it with the LOCK held:
//
//  1. Remove stray temporary files.
//  2. A REKEY marker (a rekey stopped part way): held. Open id-key.json
//     (fresh folder: create it; missing beside other files, damaged or
//     under another key: held). Once it opens, any other file under
//     another key is damage for its role, never a hold (A1S-6).
//  3. Checkpoint: state.json and state.prev.json (key check compared); the
//     copy with the larger commit is the replay base (A1K-STO-1). The other
//     is kept as a fallback for when the journal does not continue it, which
//     cannot happen while the base is the larger copy: a journal that
//     continues the older copy continues the newer one too. Both
//     copies that open bound the other files: the commit of each kept
//     scope's source file and of decisions.json, the kept scopes and the
//     removed ones (V-STORE-7, A1S-2).
//  4. Scan the journal; a torn or partial tail of the last run is to be
//     cut. (At the journal's start, the tail of a commit whose first
//     segments retention removed is skipped, never damage.)
//  5. The last complete commit M: when its input file was never written
//     (crash between journal and file), M is to be cut.
//  6. decisions.json must be at least as new as the newest decision record
//     and the decisions commit any begin record or checkpoint names;
//     otherwise (crash, rollback, damage, or missing with a valid .prev) it
//     is rebuilt from a base copy plus the journal's decision records,
//     replayed from the first commit whose begin record names that copy,
//     or the store is held. Only past this point, when nothing can hold
//     the store, is the journal cut on disk (a held store is never
//     written).
//  7. Source files older than their scope's newest journaled commit, or
//     than the commit any retained begin record or checkpoint names for the
//     scope, are rollbacks; so is a file, no newer than the last commit, of
//     a scope the store does not keep (as of the last commit, or of a
//     checkpoint newer than the journal). Damaged ones are moved aside.
//     Each falls back to .prev (processed as a failed fetch: stale; as a
//     removal or revocation when the newest record names the scope
//     removed) or is lost until its next fetch; a scope the store no longer
//     keeps never falls back.
//  8. Replay assignment deltas from the checkpoint to M−1, Build with M's
//     T and compare with M's end hash and delta: equal publishes; anything
//     else (new rules, a hand edit, a fallback, damage, lost IDs) is
//     journaled as a recovery commit. Each commit is applied exactly once.
//     A journal that continues no checkpoint copy raises ids-rebuilt.
//  9. Write the checkpoint and publish.

// srcFile is one source file as loaded.
type srcFile struct {
	sec    *graph.Section
	commit uint64
	t      contract.Time
	exists bool
	err    error
}

func (f srcFile) ok() bool { return f.err == nil && f.sec != nil }

// recovery holds one recovery's findings.
type recovery struct {
	res *scanResult
	// ck is the checkpoint copy with the larger commit, the replay base;
	// ckAlt the other copy that opened, the base when the journal does not
	// continue ck but continues it (A1K-STO-1).
	ck, ckAlt checkpointData
	// ckFiles holds the commits of the copies in state.json and
	// state.prev.json that opened (0: missing or unusable), and ckThere
	// whether anything is at state.json (a checkpoint write moves it to
	// state.prev.json): retention keeps the older copy replayable.
	ckFiles    [2]uint64
	ckThere    bool
	bound      ckBound
	cur, prev  map[string]srcFile
	sections   map[string]*graph.Section
	secCommit  map[string]uint64
	rewrite    []string // scopes whose fallback state must be written
	decisions  *graph.Decisions
	decCommit  uint64
	decT       contract.Time
	decWrite   bool // decisions must be written (rolled forward or rebuilt)
	mustCommit bool // a recovery commit is needed
	// tickFix lists scopes whose file a tick commit M did not write yet:
	// the purge is re-run at M's T and written as part of M.
	tickFix  []string
	complete []string // scopes written to complete M after verification
	// cut is where the journal is to be truncated, made on disk only once
	// the store is known not to be held.
	cut   *pos
	codes []storeEvent
	maxT  contract.Time
}

type checkpointData struct {
	assign *graph.Assignment
	commit uint64
	t      contract.Time
	ok     bool
	// idsV1 says its assignment holds `atlas entity-id v1` IDs (written
	// before set 2), which are never kept.
	idsV1 bool
}

// ckBound is what the checkpoints that open say about the other files
// (V-STORE-7, A1S-2): per scope, the oldest source file they allow, the
// oldest decisions.json, and, from the newest of them, the kept and the
// removed scopes. state.json and state.prev.json are both read, so putting
// one in place of the other lowers no bound.
type ckBound struct {
	ok        bool
	commit    uint64
	sources   map[string]uint64
	decisions uint64
	kept      map[string]bool
	removed   []string
}

// merge adds one checkpoint's records: bounds rise to the larger; the kept
// and removed sets come from the newer checkpoint.
func (b *ckBound) merge(commit uint64, cp graph.Checkpoint) {
	if b.sources == nil {
		b.sources = map[string]uint64{}
	}
	for sc, c := range cp.Sources {
		b.sources[sc] = max(b.sources[sc], c)
	}
	b.decisions = max(b.decisions, cp.Decisions)
	if !b.ok || commit > b.commit {
		b.commit, b.removed, b.kept = commit, cp.Removed, map[string]bool{}
		for sc := range cp.Sources {
			b.kept[sc] = true
		}
	}
	b.ok = true
}

// newer reports whether the checkpoint is newer than commit m (the
// journal's last), or there is no journaled commit: its tail, or all of it,
// was lost.
func (b *ckBound) newer(m *commitInfo) bool {
	return b.ok && (m == nil || b.commit > m.begin.Commit)
}

// validCheckpoint checks the store's part of a checkpoint: scope names.
func validCheckpoint(cp graph.Checkpoint) bool {
	for sc := range cp.Sources {
		if !validScopeName(sc) {
			return false
		}
	}
	for _, sc := range cp.Removed {
		if !validScopeName(sc) {
			return false
		}
	}
	return true
}

// keptScopes returns the scopes the store keeps as of its newest record:
// the journal's last commit (liveScopes), or the checkpoint when it is
// newer than the journal (V-STORE-7: a scope it names whose files are gone
// is lost, never silently forgotten).
func keptScopes(rc *recovery) map[string]bool {
	m := rc.res.last()
	if rc.bound.newer(m) {
		return maps.Clone(rc.bound.kept)
	}
	return liveScopes(m)
}

// removedNow returns the scopes removed or revoked as of the same newest
// record (A1S-2): the last begin record's set, or the checkpoint's.
func removedNow(rc *recovery) map[string]bool {
	m := rc.res.last()
	var list []string
	switch {
	case rc.bound.newer(m):
		list = rc.bound.removed
	case m != nil:
		list = m.begin.Removed
	}
	out := map[string]bool{}
	for _, sc := range list {
		out[sc] = true
	}
	return out
}

// hold puts the store in a held state.
func (s *Store) hold(code string) error {
	s.held = code
	s.g.Store(nil)
	s.logf("store: held: %s", code)
	return nil
}

func (s *Store) need(code string) { s.needs[code] = true }

// path returns a name inside the graph folder.
func (s *Store) path(names ...string) string {
	return filepath.Join(append([]string{s.dir}, names...)...)
}

// loadSealed reads and opens one sealed file. A missing file is
// fs.ErrNotExist; a file that is not a regular file, is over its cap or
// does not open is ErrDamaged; another key is ErrOtherKey. A readable file
// with group or other bits is noted, and tidy tightens it to 0600 with a
// warning, unless it is then a link or has another name.
func (s *Store) loadSealed(path, role string, plainCap int) ([]byte, error) {
	raw, info, err := s.f.readFile(path, envelopeCap(plainCap))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fs.ErrNotExist
	case errors.Is(err, errNotRegular), errors.Is(err, errTooLarge):
		return nil, ErrDamaged
	case err != nil:
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		s.loose = append(s.loose, looseFile{path, info}) // tightened by tidy, never while a hold is possible
	}
	var store []byte // the ID key's additional data has no store ID
	if role != roleIDKey {
		store = s.store[:]
	}
	return openFile(s.seal, role, store, raw, plainCap)
}

// othersExist reports whether the graph folder holds any file but the
// LOCK, the ID key and temporary files: decisions, state, sources, journal
// or a moved-aside damaged file.
func (s *Store) othersExist() (bool, error) {
	for _, d := range []string{s.dir, s.path(dirSources), s.path(dirJournal)} {
		es, err := s.f.readDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, e := range es {
			n := e.Name()
			if d == s.dir && (n == fileLock || n == fileIDKey || n == dirSources || n == dirJournal) {
				continue
			}
			if strings.HasPrefix(n, tmpPrefix) {
				continue
			}
			return true, nil
		}
	}
	return false, nil
}

// idKeyDoc encodes the ID key file's plaintext (a header document of type
// id-key).
func idKeyDoc(key [32]byte, store [16]byte) ([]byte, error) {
	w := &cw{}
	w.open('{')
	w.s("contract", contract.Name)
	w.s("key", hex.EncodeToString(key[:]))
	w.u("rev", contract.Rev)
	w.s("store", hex.EncodeToString(store[:]))
	w.s("tool", "atlas")
	w.s("type", roleIDKey)
	w.close('}')
	return w.done()
}

// parseIDKeyDoc reads the ID key file's plaintext strictly.
func parseIDKeyDoc(b []byte) ([32]byte, [16]byte, error) {
	var key [32]byte
	var store [16]byte
	var name, typ, tool, kh, sh string
	var rev int64
	r, err := contract.NewReader(b, maxIDKeyBytes, 2)
	if err != nil {
		return key, store, ErrDamaged
	}
	f := fieldReader{r: r}
	err = r.Object(func(n string) error {
		switch n {
		case "contract":
			return f.str(&name)
		case "rev":
			return f.int(&rev)
		case "type":
			return f.str(&typ)
		case "tool":
			return f.str(&tool)
		case "key":
			return f.str(&kh)
		case "store":
			return f.str(&sh)
		}
		return ErrDamaged
	})
	if err != nil || r.End() != nil || name != contract.Name || typ != roleIDKey || tool != "atlas" || rev < 1 {
		return key, store, ErrDamaged
	}
	kb, err1 := hex.DecodeString(kh)
	sb, err2 := hex.DecodeString(sh)
	if err1 != nil || err2 != nil || len(kb) != 32 || len(sb) != 16 || hex.EncodeToString(kb) != kh || hex.EncodeToString(sb) != sh {
		return key, store, ErrDamaged
	}
	return [32]byte(kb), [16]byte(sb), nil
}

// recover runs at every Open.
func (s *Store) recover() error {
	// 1. Folders and stray temporary files: tidied by tidy once nothing
	// can hold the store (a held store writes nothing, A1Q-10). A sources/
	// or journal/ that is a link or not a folder is refused before anything
	// is read through it (A1K-STO-5).
	if err := plainSubdirs(s.f, s.dir); err != nil {
		return err
	}
	// 2. The ID key.
	others, err := s.othersExist()
	if err != nil {
		return err
	}
	// A rekey that stopped part way leaves some files under each key and
	// its marker: hold before reading any of them, so none is taken for
	// damage and set aside (A1S-6).
	if _, err := s.f.lstat(s.path(fileRekey)); err == nil {
		return s.hold(HeldRekey)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	plain, err := s.loadSealed(s.path(fileIDKey), roleIDKey, maxIDKeyBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !others:
		if err := s.tidy(); err != nil {
			return err
		}
		return s.create()
	case errors.Is(err, fs.ErrNotExist):
		return s.hold(HeldIDKeyMissing)
	case errors.Is(err, ErrOtherKey):
		return s.hold(HeldOtherKey)
	case errors.Is(err, ErrDamaged):
		return s.hold(HeldIDKeyDamaged)
	case err != nil:
		return err
	}
	k, sid, err := parseIDKeyDoc(plain)
	clear(plain)
	if err != nil {
		return s.hold(HeldIDKeyDamaged)
	}
	if s.key, err = graph.NewIDKey(k, sid); err != nil {
		return s.hold(HeldIDKeyDamaged)
	}
	clear(k[:])
	s.store = sid
	if !others {
		// A crash right after the ID key was created: finish creating.
		if err := s.tidy(); err != nil {
			return err
		}
		return s.createRest()
	}
	rc := &recovery{cur: map[string]srcFile{}, prev: map[string]srcFile{}, sections: map[string]*graph.Section{},
		secCommit: map[string]uint64{}}
	// 3. Checkpoint.
	if held, err := s.loadCheckpoint(rc); err != nil || held {
		return err
	}
	// 4. Journal.
	if held, err := s.loadJournal(rc); err != nil || held {
		return err
	}
	// Source files as they are.
	if held, err := s.loadSources(rc); err != nil || held {
		return err
	}
	// 5. The last commit's input file.
	if err := s.checkLast(rc); err != nil {
		return err
	}
	// 6. Decisions.
	if held, err := s.recoverDecisions(rc); err != nil || held {
		return err
	}
	// Nothing holds the store from here on. Preserve folders occupying
	// replaceable file names before any subsequent checkpoint/source write.
	if err := s.moveStoreFolders(rc); err != nil {
		return err
	}
	// Tidy the folders, then make the journal cut.
	if err := s.tidy(); err != nil {
		return err
	}
	if err := s.applyCut(rc); err != nil {
		return err
	}
	// 7. Sources: rollbacks, damage, fallbacks.
	if err := s.recoverSources(rc); err != nil {
		return err
	}
	// 8 and 9.
	return s.verify(rc)
}

// tidy runs once nothing can hold the store any more (A1Q-10): it tightens
// the graph folder, the sources and journal folders and every file found
// with group or other bits while loading that is still a regular file with
// one link, and removes stray temporary files. Before this point recovery
// only reads.
func (s *Store) tidy() error {
	dirs := []string{s.dir, s.path(dirSources), s.path(dirJournal)}
	for _, d := range dirs {
		if _, err := s.f.lstat(d); err == nil {
			if tightened, err := ensureDir(s.f, d); err != nil {
				return err
			} else if tightened {
				s.logf("store: folder mode tightened")
			}
		}
	}
	// A file is tightened only through a descriptor matching the identity
	// read earlier, without a last-component link and with no other name: a hard link
	// may lie outside the graph folder, and a symbolic link may have been
	// swapped in since the read. Such a file keeps its mode, with a
	// warning (R13C-A-2).
	for _, p := range s.loose {
		// errNotRegular also covers a different file now at the name
		// (files.go tighten), so the line names both; a file that is gone
		// was not tightened, and is not reported (M968-C-2).
		switch err := s.f.tighten(p.path, p.info); {
		case errors.Is(err, errLinked) || errors.Is(err, errNotRegular):
			s.logf("store: file mode left loose: not the file found while loading, or not a regular file with one link")
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		default:
			s.logf("store: file mode tightened")
		}
	}
	s.loose = nil
	removed := 0
	for _, d := range dirs {
		n, err := removeTemps(s.f, d)
		if err != nil {
			return err
		}
		removed += n
	}
	if removed > 0 {
		s.logf("store: removed %d temporary files", removed)
	}
	return nil
}

// create starts a fresh graph folder: the ID key (written once), empty
// decisions, the folders.
func (s *Store) create() error {
	var k [32]byte
	var sid [16]byte
	for k == ([32]byte{}) || sid == ([16]byte{}) {
		_, _ = rand.Read(k[:])
		_, _ = rand.Read(sid[:])
	}
	doc, err := idKeyDoc(k, sid)
	if err != nil {
		return err
	}
	raw, err := sealFile(s.seal, roleIDKey, nil, doc, maxIDKeyBytes)
	clear(doc)
	if err != nil {
		return err
	}
	if err := createOnce(s.f, s.path(fileIDKey), raw); err != nil {
		return err
	}
	if s.key, err = graph.NewIDKey(k, sid); err != nil {
		return err
	}
	clear(k[:])
	s.store = sid
	s.logf("store: created")
	return s.createRest()
}

// createRest writes the empty decisions file and the folders of a fresh
// store, and publishes the empty graph.
func (s *Store) createRest() error {
	for _, d := range []string{dirSources, dirJournal} {
		if _, err := ensureDir(s.f, s.path(d)); err != nil {
			return err
		}
	}
	s.decisions = &graph.Decisions{}
	if err := s.writeDecisions(s.decisions, 0, contract.Time{}); err != nil {
		return err
	}
	s.jr = &journal{f: s.f, dir: s.path(dirJournal), seal: s.seal, store: s.store, nextSeq: 1, fresh: true, segMax: s.opt.segMax}
	g, _, _, err := graph.Build(graph.Inputs{Decisions: s.decisions, Key: s.key, T: contract.UnixTime(0)})
	if err != nil {
		return err
	}
	s.g.Store(g)
	return nil
}

// loadCheckpoint reads state.json and state.prev.json, both for the bounds
// they set (V-STORE-7); the copy with the larger commit is the base of the
// assignment, so a newer state.prev.json (a swap, or a damaged state.json
// that a crash left older) is never passed over, and the other copy is the
// fallback base (A1K-STO-1). A copy under another master key is damage like
// any other once the ID key has proved this one (A1S-6): the checkpoint is
// rebuildable. A damaged copy is logged by its base name, never its path,
// so the log says which copy it was (R1112-N-4).
func (s *Store) loadCheckpoint(rc *recovery) (bool, error) {
	for i, name := range []string{fileState, fileStatePrev} {
		plain, err := s.loadSealed(s.path(name), roleState, graph.MaxAssignmentBytes)
		if i == 0 && !errors.Is(err, fs.ErrNotExist) {
			rc.ckThere = true
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, ErrDamaged), errors.Is(err, ErrOtherKey):
			s.logf("store: checkpoint damaged: %s", name)
			continue
		case err != nil:
			return false, err
		}
		a, check, commit, t, cp, err := graph.UnmarshalAssignment(plain)
		if err != nil || !validCheckpoint(cp) {
			s.logf("store: checkpoint damaged: %s", name)
			continue
		}
		if check != s.key.Check() {
			if rc.ck.ok {
				continue // an older copy beside a good checkpoint sets no bound
			}
			return true, s.hold(HeldKeyCheck)
		}
		cd := checkpointData{assign: a, commit: commit, t: t, ok: true, idsV1: cp.IDsV1}
		switch {
		case !rc.ck.ok:
			rc.ck = cd
		case commit > rc.ck.commit:
			rc.ck, rc.ckAlt = cd, rc.ck
		default:
			rc.ckAlt = cd
		}
		rc.ckFiles[i] = commit
		rc.maxT = maxTime(rc.maxT, t)
		rc.bound.merge(commit, cp)
	}
	return false, nil
}

func (s *Store) loadJournal(rc *recovery) (bool, error) {
	res, err := scanJournal(s.f, s.path(dirJournal), s.seal, s.store, false)
	if errors.Is(err, ErrOtherKey) {
		return true, s.hold(HeldOtherKey)
	}
	if err != nil {
		return false, err
	}
	rc.res = res
	for _, sg := range res.segs {
		if sg.loose {
			s.loose = append(s.loose, looseFile{s.path(dirJournal, sg.name), sg.identity})
		}
	}
	// Needs-you codes journaled by earlier recoveries are raised again
	// while their records are in the journal (A1Q-12): a restart never
	// hides damage from the admin. (A3 adds the acknowledge record.)
	for _, ci := range res.commits {
		for _, ch := range ci.changes {
			for _, need := range needsOf(ch.Event.Code, ch.Event.Counts) {
				s.need(need)
			}
		}
	}
	s.jr = &journal{f: s.f, dir: s.path(dirJournal), seal: s.seal, store: s.store, segs: res.segs, segMax: s.opt.segMax,
		nextSeq: res.nextSeq, fresh: res.damaged || len(res.segs) == 0}
	if res.damaged {
		s.jr.nextSeq = max(res.highestSeq+1, nextFreeSeq(res.segs))
	}
	if res.cut {
		s.cutJournal(rc, pos{res.cutSeg, res.cutOff})
	}
	// Each damaged stretch is journaled once: its start seq rides on the
	// store.journal-damaged record as counts.seq.
	reported := map[int64]bool{}
	for _, ci := range res.commits {
		for _, ch := range ci.changes {
			if ch.Event.Code == CodeJournalDamaged {
				reported[ch.Event.Counts["seq"]] = true
			}
		}
	}
	if res.headSeq > 0 {
		// The journal's oldest segments were deleted without a prune
		// record (A1Q-1): damage, journaled once per missing head.
		s.need(NeedJournalDamaged)
		if !headReported(res, res.headSeq) {
			rc.mustCommit = true
			rc.codes = append(rc.codes, storeEvent{CodeJournalDamaged, map[string]int64{countHeadSeq: int64(res.headSeq)}})
			s.logf("store: journal head missing before line %d", res.segs[0].firstSeq)
		}
	}
	for _, seq := range res.damageSeqs {
		if !reported[int64(seq)] {
			s.need(NeedJournalDamaged)
			rc.mustCommit = true
			rc.codes = append(rc.codes, storeEvent{CodeJournalDamaged, map[string]int64{"seq": int64(seq)}})
			s.logf("store: journal damaged at line %d", seq)
		}
	}
	if res.damaged {
		rc.mustCommit = true
	}
	for _, ci := range res.commits {
		rc.maxT = maxTime(rc.maxT, ci.begin.Time)
	}
	return false, nil
}

// headReported reports whether a retained store.journal-damaged record
// already names the missing journal head that starts at seq.
func headReported(res *scanResult, seq uint64) bool {
	for _, ci := range res.commits {
		for _, ch := range ci.changes {
			if ch.Event.Code == CodeJournalDamaged && ch.Event.Counts[countHeadSeq] == int64(seq) {
				return true
			}
		}
	}
	return false
}

// cutJournal drops the commits from p on and records the cut; applyCut
// makes it on disk once nothing can hold the store any more (a held store is
// never written, design 5.6).
func (s *Store) cutJournal(rc *recovery, p pos) {
	if rc.cut == nil || p.seg < rc.cut.seg || (p.seg == rc.cut.seg && p.off < rc.cut.off) {
		rc.cut = &p
	}
	kept := rc.res.commits[:0]
	for _, ci := range rc.res.commits {
		if ci.seg < p.seg || (ci.seg == p.seg && ci.off < p.off) {
			kept = append(kept, ci)
		}
	}
	rc.res.commits = kept
	rc.res.setHighest(rc.res.damaged)
}

// applyCut truncates the journal at the recorded cut: a torn or partial
// tail, or a last commit whose input was never written.
func (s *Store) applyCut(rc *recovery) error {
	if rc.cut == nil {
		return nil
	}
	segs, err := cutAt(s.f, s.path(dirJournal), s.jr.segs, *rc.cut)
	s.jr.segs = segs
	if err != nil {
		return err
	}
	rc.cut = nil
	s.logf("store: journal tail cut")
	return nil
}

// loadSection reads one source file.
func (s *Store) loadSection(scope string, prev bool) srcFile {
	plain, err := s.loadSealed(s.sourcePath(scope, prev), rolePrefixSource+scope, graph.MaxSectionBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return srcFile{err: err}
	}
	if errors.Is(err, ErrOtherKey) {
		// The ID key has proved this master key: a source file that names
		// another key and does not open is damage, set aside with a
		// fallback, never a hold of the whole store (A1S-6).
		err = ErrDamaged
	}
	if err != nil {
		return srcFile{exists: true, err: err}
	}
	sec, commit, t, err := graph.UnmarshalSection(plain)
	if err != nil || sec.Scope.String() != scope {
		return srcFile{exists: true, err: ErrDamaged}
	}
	return srcFile{sec: sec, commit: commit, t: t, exists: true}
}

// loadSources reads the files of every scope with a file on disk and of
// every scope the store keeps as of its newest record (the last commit, or
// a newer checkpoint): a kept scope whose files are gone is lost, never
// silently forgotten (A1Q-1, V-STORE-7). The sources-over-cap hold counts
// that same set, as a commit counts the scopes it keeps: a scope lost
// earlier, still named by older begin records, is no longer kept and never
// counts (A1S-5).
func (s *Store) loadSources(rc *recovery) (bool, error) {
	scopes := map[string]bool{}
	es, err := s.f.readDir(s.path(dirSources))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, e := range es {
		if sc, _, ok := sourceScope(e.Name()); ok {
			scopes[sc] = true
		}
	}
	for sc := range keptScopes(rc) {
		scopes[sc] = true
	}
	// A scope whose newest journal mention is a release stays released:
	// its files (a crash before their deletion, or a copy put back) are
	// never loaded. (recoverSources asks again once a cut is decided.)
	for sc := range releasedScopes(rc.res) {
		delete(scopes, sc)
	}
	if len(scopes) > MaxScopes {
		return true, s.hold(HeldSourcesOverCap)
	}
	for sc := range scopes {
		rc.cur[sc], rc.prev[sc] = s.loadSection(sc, false), s.loadSection(sc, true)
	}
	return false, nil
}

// liveScopes returns the scopes the store keeps after commit m: those its
// begin record names (the files it was computed on) and those it writes,
// less those it releases.
func liveScopes(m *commitInfo) map[string]bool {
	out := map[string]bool{}
	if m == nil {
		return out
	}
	for _, x := range m.begin.Sources {
		out[x.Scope] = true
	}
	for _, role := range m.begin.Files {
		if sc, ok := strings.CutPrefix(role, rolePrefixSource); ok {
			out[sc] = true
		}
		if sc, ok := strings.CutPrefix(role, rolePrefixRelease); ok {
			delete(out, sc)
		}
	}
	return out
}

// sourceCommit returns the commit of scope sc's file that commit m's begin
// record names (the file m was computed on).
func sourceCommit(m *commitInfo, sc string) (uint64, bool) {
	for _, x := range m.begin.Sources {
		if x.Scope == sc {
			return x.Commit, true
		}
	}
	return 0, false
}

// releasedScopes returns the scopes whose newest mention in the journal's
// begin records is a release (A1Q-5).
func releasedScopes(res *scanResult) map[string]bool {
	out := map[string]bool{}
	for _, ci := range res.commits {
		for _, role := range ci.begin.Files {
			if sc, ok := strings.CutPrefix(role, rolePrefixSource); ok {
				delete(out, sc)
			}
			if sc, ok := strings.CutPrefix(role, rolePrefixRelease); ok {
				out[sc] = true
			}
		}
	}
	return out
}

// scopeCommits returns, per scope, the journaled commits that wrote its
// file, oldest first.
func scopeCommits(res *scanResult) map[string][]*commitInfo {
	out := map[string][]*commitInfo{}
	for _, ci := range res.commits {
		for _, role := range ci.begin.Files {
			if sc, ok := strings.CutPrefix(role, rolePrefixSource); ok {
				out[sc] = append(out[sc], ci)
			}
		}
	}
	return out
}

// checkLast settles the last commit M when its input files were not all
// written (design 5.5 step 5, CONS-13). A fetch whose scope's file is older
// than M (with no other commit of that scope between) is cut; so is a
// recovery commit with any file behind (recovery runs again). A tick is
// rolled forward instead: its purge is pure, so the files it did not write
// are purged again at M's T, each only when it is the very file M's begin
// record names (V-STORE-1); an older one is a rollback for step 7. A
// decision commit is never cut: its decisions roll forward from the journal
// (step 6).
func (s *Store) checkLast(rc *recovery) error {
	m := rc.res.last()
	if m == nil || m.run != rc.res.runs-1 || rc.res.damaged {
		return nil
	}
	if rc.ck.ok && max(rc.ck.commit, rc.bound.commit) >= m.begin.Commit {
		// The checkpoint follows publishing: M's files were written, so a
		// file behind M is a rollback (step 7), not a crash. Either copy
		// that opened proves it, whichever is the replay base (A1K-STO-1).
		return nil
	}
	behind := false
	byScope := scopeCommits(rc.res)
	// released is, per scope, the newest commit before M that released it:
	// its file was deleted then, so a missing file is as of that commit.
	released := map[string]uint64{}
	for _, ci := range rc.res.commits {
		for _, role := range ci.begin.Files {
			if sc, ok := strings.CutPrefix(role, rolePrefixRelease); ok && ci.begin.Commit < m.begin.Commit {
				released[sc] = ci.begin.Commit
			}
		}
	}
	for i, role := range m.begin.Files {
		sc, ok := strings.CutPrefix(role, rolePrefixSource)
		if !ok {
			continue
		}
		f := rc.cur[sc]
		var fc uint64
		if f.ok() {
			fc = f.commit
		} else if f.exists {
			continue // damaged: step 7's business
		}
		if fc >= m.begin.Commit {
			continue
		}
		if m.begin.Input == inputFetch && i == 0 {
			between := false
			since := max(fc, released[sc])
			for _, ci := range byScope[sc] {
				if ci.begin.Commit > since && ci.begin.Commit < m.begin.Commit {
					between = true
				}
			}
			if !between {
				behind = true
			}
		} else if m.begin.Input == inputTick && f.ok() {
			// The tick was computed on the file its begin record names for
			// the scope: only that file is purged again at M's T. An older
			// one is a rollback (A1Q-1), left to step 7, which refuses it
			// against the bound (moved aside, .prev, source-damaged).
			if c, named := sourceCommit(m, sc); named && fc == c {
				rc.tickFix = append(rc.tickFix, sc)
			}
		} else if m.begin.Input == inputRecovery {
			behind = true
		}
	}
	if !behind {
		return nil
	}
	s.logf("store: commit %d cut: its input was never written", m.begin.Commit)
	s.cutJournal(rc, pos{m.seg, m.off})
	s.jr.nextSeq = m.firstSeq
	return nil
}

// decisionOps applies the decision records of commits after base to list.
func decisionOps(list []graph.Decision, commits []*commitInfo) ([]graph.Decision, error) {
	m := map[contract.ID]graph.Decision{}
	for _, d := range list {
		m[d.ID] = d
	}
	for _, ci := range commits {
		for _, ch := range ci.changes {
			if !isDecisionCode(ch.Event.Code) {
				continue
			}
			d, err := decisionOfDoc(ch.Delta.Decision)
			if err != nil {
				return nil, err
			}
			if ch.Event.Code == CodeDecisionAdded {
				m[d.ID] = d
			} else {
				delete(m, d.ID)
			}
		}
	}
	return slices.Collect(maps.Values(m)), nil
}

// recoverDecisions settles decisions.json (design 5.6, SECU-10, CONS-13).
func (s *Store) recoverDecisions(rc *recovery) (bool, error) {
	// newest bounds decisions.json from below (SECU-10): the newest commit
	// holding a decision record, and the decisions commit every journaled
	// begin record names (A1Q-1). The active segment is never pruned, so
	// the last begin record always names the current decisions commit,
	// even when retention, or a deleted head of the journal, removed the
	// decision commit itself: an older copy put in place is a rollback.
	newest := newestDecisionCommit(rc.res.commits)
	for _, ci := range rc.res.commits {
		newest = max(newest, ci.begin.Decisions)
	}
	// And the decisions commit the checkpoints record (V-STORE-7), so an
	// older copy is refused even with the whole journal gone.
	newest = max(newest, rc.bound.decisions)
	type cand struct {
		ds     *graph.Decisions
		commit uint64
		t      contract.Time
		err    error
	}
	// A damaged copy (not a regular file, over its cap, under another key
	// or not decisions) is logged by its base name, never its path, as a
	// damaged checkpoint copy is (R1112-N-4).
	load := func(name string) cand {
		plain, err := s.loadSealed(s.path(name), roleDecisions, graph.MaxDecisionsBytes)
		if errors.Is(err, ErrOtherKey) {
			err = ErrDamaged // damage once the ID key proved this key (A1S-6)
		}
		if err == nil {
			ds, commit, t, uerr := graph.UnmarshalDecisions(plain)
			if uerr == nil {
				return cand{ds: ds, commit: commit, t: t}
			}
			err = ErrDamaged
		}
		if errors.Is(err, ErrDamaged) {
			s.logf("store: decisions copy damaged: %s", name)
		}
		return cand{err: err}
	}
	cur, prev := load(fileDecisions), load(fileDecisionsPrev)
	// A rebuild needs a journal that is intact and complete: no damage, and
	// no input file or checkpoint newer than its last commit (a lost tail
	// could hide the newest decision records).
	lastJ := uint64(0)
	if m := rc.res.last(); m != nil {
		lastJ = m.begin.Commit
	}
	complete := !rc.res.damaged && rc.ck.commit <= lastJ
	for _, f := range rc.cur {
		if f.ok() && f.commit > lastJ {
			complete = false
		}
	}
	// rollForward rebuilds from a base copy when the journal proves it was
	// current at some commit and holds every commit since.
	rollForward := func(base cand) (*graph.Decisions, bool) {
		commits, ok := decisionChain(rc.res, base.commit)
		if !ok || !complete {
			return nil, false
		}
		list, err := decisionOps(base.ds.List(), commits)
		if err != nil {
			return nil, false
		}
		ds, err := graph.NewDecisions(list)
		if err != nil {
			return nil, false
		}
		return ds, true
	}
	if cur.err == nil && cur.commit >= newest {
		rc.decisions, rc.decCommit, rc.decT = cur.ds, cur.commit, cur.t
		rc.maxT = maxTime(rc.maxT, cur.t)
		return false, nil
	}
	// The current file is behind the journal (a crash or a rollback),
	// damaged, or missing: rebuild from it, from .prev, or from nothing
	// when the journal holds every commit from the first.
	bases := []cand{}
	if cur.err == nil {
		bases = append(bases, cur)
	}
	if prev.err == nil {
		bases = append(bases, prev)
	}
	// The empty decisions of a fresh store (commit 0).
	bases = append(bases, cand{ds: &graph.Decisions{}})
	for _, b := range bases {
		ds, ok := rollForward(b)
		if !ok {
			continue
		}
		if cur.err != nil && !errors.Is(cur.err, fs.ErrNotExist) {
			s.moveAside(s.path(fileDecisions), rc)
		}
		rc.decisions, rc.decCommit, rc.decWrite = ds, max(newest, b.commit), true
		if cur.err != nil || !isCrashGap(rc.res, cur.commit, newest) {
			// More than the last commit's unwritten file: say so, and
			// journal it so the next Open says so too (A1Q-12).
			s.need(NeedDecisionsRebuilt)
			rc.codes = append(rc.codes, storeEvent{CodeRecovered, map[string]int64{"decisions": 1}})
			rc.mustCommit = true
		}
		s.logf("store: decisions rebuilt from the journal")
		return false, nil
	}
	if errors.Is(cur.err, fs.ErrNotExist) && errors.Is(prev.err, fs.ErrNotExist) {
		return true, s.hold(HeldDecisionsMissing)
	}
	return true, s.hold(HeldDecisionsDamaged)
}

// decisionChain returns the commits a rebuild of decisions.json from a copy
// written at commit base replays: from the first journaled commit computed
// on that copy (its begin record names base) through the last commit,
// contiguous in the last run. Commits between base and that one changed no
// decision, so retention may have removed them. ok is false when no such
// commit is in the journal: the copy is then not proved current at any
// commit the journal holds (a rollback past retention).
func decisionChain(res *scanResult, base uint64) ([]*commitInfo, bool) {
	m := res.last()
	if m == nil {
		return nil, false
	}
	for i, ci := range res.commits {
		if ci.run != m.run || ci.begin.Decisions != base || ci.begin.Commit <= base {
			continue
		}
		chain := res.commits[i:]
		for k, x := range chain {
			if x.run != m.run || x.begin.Commit != chain[0].begin.Commit+uint64(k) {
				return nil, false
			}
		}
		return chain, true
	}
	return nil, false
}

// hasDecisionRecord reports whether a commit journaled a decision.added or
// decision.removed record.
func hasDecisionRecord(ci *commitInfo) bool {
	for _, ch := range ci.changes {
		if isDecisionCode(ch.Event.Code) {
			return true
		}
	}
	return false
}

// newestDecisionCommit returns the newest commit holding a decision record,
// or 0.
func newestDecisionCommit(commits []*commitInfo) uint64 {
	newest := uint64(0)
	for _, ci := range commits {
		if hasDecisionRecord(ci) {
			newest = ci.begin.Commit
		}
	}
	return newest
}

// isCrashGap reports whether the decisions file lags only by the last
// commit (the crash window of design 5.4 steps 2 to 3).
func isCrashGap(res *scanResult, have, newest uint64) bool {
	m := res.last()
	if m == nil || m.begin.Commit != newest || have >= newest {
		return false
	}
	for _, ci := range res.commits {
		if ci.begin.Commit > have && ci.begin.Commit < newest && hasDecisionRecord(ci) {
			return false
		}
	}
	return true
}

// moveStoreFolders preserves unexpected directories at the exact file
// names this store replaces. Symlinks are not followed, and arbitrary
// source-directory children are not treated as store files. A failed move
// aborts recovery rather than leaving a store that fails on its next write.
func (s *Store) moveStoreFolders(rc *recovery) error {
	paths := []string{s.path(fileState), s.path(fileStatePrev), s.path(fileDecisions), s.path(fileDecisionsPrev)}
	entries, err := s.f.readDir(s.path(dirSources))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if _, _, ok := sourceScope(entry.Name()); ok {
			paths = append(paths, filepath.Join(s.path(dirSources), entry.Name()))
		}
	}
	for _, path := range paths {
		info, err := s.f.lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		s.moveAside(path, rc)
		if _, err := s.f.lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return ErrDamaged
		}
		if err := s.f.syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	return nil
}

// moveAside renames a damaged file to <name>.damaged-<UTC time> (with a
// counter when that name is taken), so the admin can inspect it and the
// store never reads it again.
func (s *Store) moveAside(path string, rc *recovery) {
	t := rc.maxT
	if t.IsZero() {
		t = contract.UnixTime(0)
	}
	to := damagedName(path, t)
	for i := 1; i <= 100; i++ {
		if _, err := s.f.lstat(to); errors.Is(err, fs.ErrNotExist) {
			if err := s.f.rename(path, to); err == nil {
				name := filepath.Base(path)
				// Source basenames contain their scope, which logs must never expose.
				if _, prev, ok := sourceScope(name); ok {
					name = "source-current"
					if prev {
						name = "source-previous"
					}
				}
				s.logf("store: damaged file moved aside: %s", name)
			}
			return
		}
		to = fmt.Sprintf("%s-%d", damagedName(path, t), i)
	}
}

// recoverSources settles each scope's file (design 5.5, 5.6, SECU-10).
func (s *Store) recoverSources(rc *recovery) error {
	// Released scopes, read after any cut (a cut commit may have re-created
	// a released scope): never loaded, their leftover files deleted.
	released := releasedScopes(rc.res)
	if err := s.deleteReleased(slices.Sorted(maps.Keys(released))); err != nil {
		return err
	}
	byScope := scopeCommits(rc.res)
	m := rc.res.last()
	live, removed, lastJ := keptScopes(rc), removedNow(rc), uint64(0)
	if m != nil {
		lastJ = m.begin.Commit
	}
	for _, sc := range slices.Sorted(maps.Keys(rc.cur)) {
		if released[sc] {
			continue
		}
		cur, prev := rc.cur[sc], rc.prev[sc]
		var newest *commitInfo
		if cs := byScope[sc]; len(cs) > 0 {
			newest = cs[len(cs)-1]
		}
		// bound is the oldest file the journal allows (A1Q-1): the newest
		// commit that wrote the scope's file, and the commit any retained
		// begin record names for it (the last begin record names every kept
		// scope, so retention never lowers the bound).
		bound := max(rc.res.srcBound[sc], rc.bound.sources[sc])
		if newest != nil {
			bound = max(bound, newest.begin.Commit)
		}
		// kept: the last commit keeps the scope, or a file of it is newer
		// than the journal (its tail was lost; Open says so). A file of a
		// scope the last commit does not keep (dropped as lost, or released
		// by a commit retention has removed) is a copy put back.
		kept := m == nil || live[sc] || (cur.ok() && cur.commit > lastJ) || (prev.ok() && prev.commit > lastJ)
		if !cur.exists && !prev.exists && !live[sc] {
			// No file, and the last commit does not keep the scope (with no
			// journal left, nothing keeps it): a commit that was cut named
			// it, or its loss is already journaled (the retained
			// store.recovered record raises source-lost again at each Open).
			// Nothing to set aside and nothing to record again, so no
			// recovery commit (V-STORE-4).
			continue
		}
		if m := rc.res.last(); cur.ok() && m != nil && slices.Contains(rc.tickFix, sc) {
			// Complete the tick commit M on this file.
			sec, _ := graph.Tick(cur.sec, m.begin.Time)
			rc.sections[sc], rc.secCommit[sc] = sec, m.begin.Commit
			rc.complete = append(rc.complete, sc)
			continue
		}
		if cur.ok() && kept && cur.commit >= bound {
			rc.sections[sc], rc.secCommit[sc] = cur.sec, cur.commit
			rc.maxT = maxTime(rc.maxT, cur.t)
			continue
		}
		// Damaged, missing while journaled, rolled back, or put back.
		rc.mustCommit = true
		if cur.exists {
			s.moveAside(s.sourcePath(sc, false), rc)
		}
		if !kept {
			// Never loaded, never a fallback: the store does not keep the
			// scope. Both copies are set aside for the admin.
			if prev.exists {
				s.moveAside(s.sourcePath(sc, true), rc)
			}
			s.need(NeedSourceDamaged)
			rc.codes = append(rc.codes, storeEvent{CodeRecovered, map[string]int64{"stray": 1}})
			s.logf("store: an old copy of a source the store no longer keeps was set aside")
			continue
		}
		if !prev.ok() {
			if prev.exists {
				s.moveAside(s.sourcePath(sc, true), rc)
			}
			s.need(NeedSourceLost)
			rc.codes = append(rc.codes, storeEvent{CodeRecovered, map[string]int64{"lost": 1}})
			s.logf("store: a source scope was lost; it returns at its next fetch")
			continue
		}
		// Fall back to .prev, processed as a failed fetch (stale), or as
		// the revocation or removal the journal last recorded: the newest
		// commit that wrote the file, or the removed set of the newest
		// record (A1S-2), whatever commit last wrote the file.
		out := graph.Outcome{Kind: graph.OutcomeFailed}
		t := maxTime(rc.maxT, prev.t)
		if newest != nil {
			if k, ok := graph.ParseOutcomeKind(newest.begin.Outcome); ok && (k == graph.OutcomeRevoked || k == graph.OutcomeRemoved) {
				out.Kind = k
			}
		}
		if removed[sc] {
			out.Kind = graph.OutcomeRemoved
			if prev.sec.Scope.Class() == graph.ClassPeer {
				out.Kind = graph.OutcomeRevoked
			}
		}
		res, err := graph.Ingest(graph.IngestInput{Prev: prev.sec, Outcome: out, T: t})
		if err != nil {
			s.need(NeedSourceLost)
			continue
		}
		rc.sections[sc], rc.secCommit[sc] = res.Section, prev.commit
		rc.rewrite = append(rc.rewrite, sc)
		s.need(NeedSourceDamaged)
		rc.codes = append(rc.codes, storeEvent{CodeRecovered, map[string]int64{"fallback": 1}})
		s.logf("store: a source scope fell back to its previous copy")
	}
	return nil
}

func maxTime(a, b contract.Time) contract.Time {
	if b.After(a) || a.IsZero() {
		return b
	}
	return a
}

// deltaEqual compares two assignment deltas by their journal encoding.
func deltaEqual(a, b graph.Delta) bool {
	x, err1 := encodeAssign(1, a)
	y, err2 := encodeAssign(1, b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// verify replays the assignment, rebuilds the last commit and compares it
// with the journal, then publishes, writing a recovery commit when needed.
func (s *Store) verify(rc *recovery) error {
	res := rc.res
	highest := max(res.highestCommit, rc.ck.commit, rc.decCommit)
	for _, c := range rc.secCommit {
		highest = max(highest, c)
	}
	for _, f := range rc.cur {
		if f.ok() {
			highest = max(highest, f.commit)
		}
	}
	m := res.last()
	var lastNum uint64
	if m != nil {
		lastNum = m.begin.Commit
		rc.maxT = maxTime(rc.maxT, m.begin.Time)
	}
	if highest > lastNum {
		// Files or the checkpoint are ahead of the journal: its tail was
		// lost (or a cut recovery commit left a file ahead).
		rc.mustCommit = true
		if !res.damaged {
			s.need(NeedJournalDamaged)
			rc.codes = append(rc.codes, storeEvent{CodeJournalDamaged, nil})
			s.logf("store: journal behind its files")
		}
	}
	s.sections, s.secCommit = rc.sections, rc.secCommit
	s.decisions, s.decCommit = rc.decisions, rc.decCommit
	s.maxT = rc.maxT
	s.ckCommit, s.ckT = rc.ck.commit, rc.ck.t
	s.ckFiles, s.ckThere = rc.ckFiles, rc.ckThere
	s.commit = lastNum
	// Assignment before and after M.
	base, baseCommit := rc.ck.assign, rc.ck.commit
	if !rc.ck.ok {
		base, baseCommit = &graph.Assignment{}, 0
	}
	commits, contiguous := res.after(baseCommit)
	if !contiguous && rc.ckAlt.ok {
		// Defence in depth (A1K-STO-1): a journal that continues the older
		// copy continues the newer one, so with the base the larger copy
		// this never replays; it stays for a base chosen otherwise.
		if c, ok := res.after(rc.ckAlt.commit); ok {
			base, baseCommit, commits, contiguous = rc.ckAlt.assign, rc.ckAlt.commit, c, true
		}
	}
	// ID v2 replaced v1 whole (set 2, C-015): an assignment written under
	// `atlas entity-id v1`, in the replay base or in any assign record the
	// replay would apply, is never kept. Every entity moves to its v2 ID in
	// a recovery commit that journals ids-rebuilt. A crash before its checkpoint
	// makes the next Open journal it again, with identical IDs. No v1 ID stays
	// as a live ID, an alias or a tombstone.
	idsV1 := rc.ck.ok && base == rc.ck.assign && rc.ck.idsV1 || rc.ckAlt.ok && base == rc.ckAlt.assign && rc.ckAlt.idsV1
	if contiguous {
		for _, ci := range commits {
			idsV1 = idsV1 || ci.hasAssign && ci.idsV1
		}
	}
	if idsV1 {
		base, contiguous = &graph.Assignment{}, false
		s.logf("store: graph IDs written under entity-id v1; deriving every ID under v2")
	}
	if !contiguous {
		// No checkpoint the journal continues: none, and no journal from
		// commit 1 (the IDs are derived again from the founders, design
		// 5.6, D13), or a gap after every copy (the IDs the newest copy's
		// assignment does not settle are derived again). Either way some
		// IDs may change: said, and journaled (A1K-STO-1).
		s.need(NeedIDsRebuilt)
		rc.codes = append(rc.codes, storeEvent{CodeIDsRebuilt, nil})
		rc.mustCommit = true
		s.logf("store: graph IDs rebuilt")
	}
	inputs := graph.Inputs{Sections: sortedSections(s.sections), Decisions: s.decisions, Key: s.key}
	var atM, beforeM *graph.Assignment
	if contiguous {
		a := base
		for i, ci := range commits {
			if i == len(commits)-1 {
				beforeM = a
			}
			a = a.Apply(ci.delta)
		}
		atM = a
	} else {
		atM = base
	}
	if !rc.mustCommit && m != nil && contiguous && len(rc.rewrite) == 0 {
		in := inputs
		in.T = m.begin.Time
		var g *graph.Graph
		if beforeM != nil {
			in.Assignment = beforeM
			if g1, d1, _, err := graph.Build(in); err == nil && g1.Hash() == m.end.Graph && deltaEqual(d1, m.delta) {
				g = g1
			}
		} else if m.begin.Commit == baseCommit {
			in.Assignment = atM
			if g2, d2, _, err := graph.Build(in); err == nil && g2.Hash() == m.end.Graph && d2.Empty() {
				g = g2
			}
		}
		if g != nil {
			s.g.Store(g)
			for _, sc := range rc.complete {
				if err := s.writeSection(s.sections[sc], m.begin.Commit, m.begin.Time); err != nil {
					return err
				}
			}
			if rc.decWrite {
				if err := s.writeDecisions(s.decisions, s.decCommit, s.maxT); err != nil {
					return err
				}
			}
			if rc.ck.commit != s.commit || res.cut || rc.decWrite || len(rc.complete) > 0 {
				s.dirty = true
				if err := s.checkpoint(); err != nil {
					return err
				}
			}
			s.logf("store: opened at commit %d", s.commit)
			return nil
		}
		s.need(NeedRecovered)
		rc.codes = append(rc.codes, storeEvent{CodeRecovered, map[string]int64{"rebuilt": 1}})
		s.logf("store: commit %d did not rebuild the same; journaling the difference", lastNum)
	}
	if m == nil && !rc.mustCommit && len(s.sections) == 0 && !rc.decWrite {
		// Nothing journaled and nothing to keep: an empty graph.
		g, _, _, err := graph.Build(graph.Inputs{Decisions: s.decisions, Key: s.key, T: maxTime(contract.UnixTime(0), s.maxT)})
		if err != nil {
			return err
		}
		s.g.Store(g)
		return nil
	}
	return s.recoveryCommit(rc, atM, highest)
}

// recoveryCommit journals what recovery changed as a new commit (cause
// recovery) at the maximum committed T, writes the files it settled, then
// the checkpoint, and publishes.
func (s *Store) recoveryCommit(rc *recovery, prev *graph.Assignment, highest uint64) error {
	t := s.maxT
	if t.IsZero() {
		t = contract.UnixTime(0)
	}
	c := &pending{commit: highest + 1, t: t, sections: maps.Clone(s.sections), decisions: s.decisions,
		cause: "recovery", prevAssign: prev, noDiff: true}
	c.changed = append(slices.Clone(rc.rewrite), rc.complete...)
	slices.Sort(c.changed)
	c.changed = slices.Compact(c.changed)
	var files []string
	for _, sc := range c.changed {
		files = append(files, rolePrefixSource+sc)
	}
	if rc.decWrite {
		c.decWrite = true
		files = append(files, roleDecisions)
	}
	c.begin = beginRec{Input: inputRecovery, Files: files}
	if len(rc.codes) == 0 {
		rc.codes = append(rc.codes, storeEvent{CodeRecovered, nil})
	}
	c.storeCodes = mergeCodes(rc.codes)
	s.commit = highest
	if _, err := s.finish(c); err != nil {
		return err
	}
	if s.ckCommit != s.commit {
		if err := s.checkpoint(); err != nil {
			return err
		}
	}
	s.logf("store: recovered at commit %d", s.commit)
	return nil
}

// mergeCodes folds store.recovered events into one, adding counts; other
// codes stay one record each (a journal-damaged record names its seq).
func mergeCodes(in []storeEvent) []storeEvent {
	var out []storeEvent
	idx := map[string]int{}
	for _, e := range in {
		i, ok := idx[e.code]
		if !ok || e.code != CodeRecovered {
			idx[e.code] = len(out)
			out = append(out, storeEvent{code: e.code, counts: maps.Clone(e.counts)})
			continue
		}
		if out[i].counts == nil && len(e.counts) > 0 {
			out[i].counts = map[string]int64{}
		}
		for k, v := range e.counts {
			out[i].counts[k] += v
		}
	}
	return out
}

// nextFreeSeq returns a seq above every segment file's possible lines, so a
// new segment's name never meets a kept damaged one.
func nextFreeSeq(segs []segInfo) uint64 {
	n := uint64(1)
	for _, s := range segs {
		n = max(n, s.firstSeq+uint64(s.size)+1)
	}
	return n
}
