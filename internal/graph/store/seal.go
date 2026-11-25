package store

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/graph"
)

// Sealing (design 5.1). Every graph file is sealed under a key derived from
// the master key; A1 takes that key only through the Sealer interface, so
// internal/vault is untouched until the kit's vault Sealer lands (A2).

// Sealer seals and opens the store's records under the master key's graph
// subkey (HKDF info "atlas graph seal v1", held by the kit). It is shaped
// for the vault's agreed `func (k Key) Sealer(p Purpose) (*Sealer, error)`:
// the vault binds its purpose and key ID into the additional data itself,
// and the store passes, as ad, the record name it builds (role, scope,
// store ID and key ID, framed). Implementations print [hidden] for every
// formatting verb and in JSON, as vault.Key does.
type Sealer interface {
	// KeyID names the master key: 16 lowercase hex digits, as vault key
	// IDs are. It is written into every envelope and segment header.
	KeyID() string
	// Seal encrypts plain with a fresh random 96-bit nonce, binding ad,
	// and returns the nonce and the ciphertext (tag included).
	Seal(ad, plain []byte) (nonce, ciphertext []byte, err error)
	// Open reverses Seal; any change to ad, nonce or ciphertext fails.
	Open(ad, nonce, ciphertext []byte) ([]byte, error)
}

// Sealing errors; they carry no path or content.
var (
	// ErrDamaged: a file or journal line that is not exactly what the store
	// wrote under this key, role, scope and store.
	ErrDamaged = errors.New("store: damaged")
	// ErrOtherKey: a file sealed under another master key.
	ErrOtherKey = errors.New("store: sealed with another master key")
)

const (
	nonceSize       = 12
	tagSize         = 16
	keyIDLen        = 16 // hex digits in a master key ID
	envelopeVersion = 1
	labelFile       = "atlas graph file v1"
	labelLine       = "atlas graph journal v1"
)

// The fixed parts of an envelope, in order around the key ID, the nonce and
// the data; encodeEnvelope writes them and envelopeCap counts them.
const (
	envHead  = `{"version":1,"key":"`
	envNonce = `","nonce":"`
	envData  = `","data":"`
	envTail  = "\"}\n"
)

// frame writes each field as its length, a 4-byte big-endian integer, then
// its bytes (pairing spec 3.1): a copy of graph's frame, swapped for the
// kit's at S1 with it. TestFrameVectors pins both to the same vectors.
func frame(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	out := make([]byte, 0, n)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// num is a frame number field: ASCII decimal (pairing spec 3.1).
func num(v uint64) []byte { return strconv.AppendUint(nil, v, 10) }

// fileAD is a sealed file's additional data: frame("atlas graph file v1",
// role, store ID, master key ID). Role is id-key (store ID empty),
// decisions, state or source:<scope>, so a file moved onto another role,
// scope or graph folder fails to open.
func fileAD(role string, store []byte, keyID string) []byte {
	return frame([]byte(labelFile), []byte(role), store, []byte(keyID))
}

// lineAD is a journal line's additional data: frame("atlas graph journal
// v1", store ID, segment, seq), so reordered, spliced or moved lines fail.
func lineAD(store []byte, segment, seq uint64) []byte {
	return frame([]byte(labelLine), store, num(segment), num(seq))
}

// isKeyID reports whether s is a master key ID: 16 lowercase hex digits.
func isKeyID(s string) bool {
	if len(s) != keyIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// b64 is standard base64 as the vault writes it.
var b64 = base64.StdEncoding

// unb64 decodes standard base64 that re-encodes to exactly s.
func unb64(s string) ([]byte, bool) {
	b, err := b64.Strict().DecodeString(s)
	if err != nil || b64.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// b64Len is the encoded length of n bytes.
func b64Len(n int) int { return (n + 2) / 3 * 4 }

// envelopeFixed is an envelope's length without its nonce and data: the
// fixed parts, newline included, and a key ID.
const envelopeFixed = len(envHead) + keyIDLen + len(envNonce) + len(envData) + len(envTail)

// envelopeCap is the largest envelope of a plaintext of at most plainCap
// bytes: the file read cap that matches a plaintext cap.
func envelopeCap(plainCap int) int64 {
	return int64(envelopeFixed+b64Len(nonceSize)) + int64(b64Len(plainCap+tagSize))
}

// encodeEnvelope writes the canonical envelope the vault's unseal requires:
// {"version":1,"key":"<key ID>","nonce":"<b64>","data":"<b64>"} and a
// newline.
func encodeEnvelope(keyID string, nonce, data []byte) []byte {
	out := make([]byte, 0, envelopeFixed-keyIDLen+len(keyID)+b64Len(len(nonce))+b64Len(len(data)))
	out = append(out, envHead...)
	out = append(out, keyID...)
	out = append(out, envNonce...)
	out = b64.AppendEncode(out, nonce)
	out = append(out, envData...)
	out = b64.AppendEncode(out, data)
	return append(out, envTail...)
}

// sealFile seals plain as the file of role in the graph folder of store.
// A plaintext over plainCap is refused, so the store never writes a file it
// could not read back.
func sealFile(s Sealer, role string, store []byte, plain []byte, plainCap int) ([]byte, error) {
	if len(plain) > plainCap {
		return nil, errTooLarge
	}
	keyID := s.KeyID()
	if !isKeyID(keyID) {
		return nil, ErrOtherKey
	}
	nonce, ct, err := s.Seal(fileAD(role, store, keyID), plain)
	if err != nil {
		return nil, err
	}
	if len(nonce) != nonceSize || len(ct) < tagSize {
		return nil, ErrDamaged
	}
	return encodeEnvelope(keyID, nonce, ct), nil
}

// openFile checks and opens a sealed file. Only the exact bytes sealFile
// wrote for this role, store and key open: anything else is ErrDamaged, and
// a file that names another key ID and does not open under this one is
// ErrOtherKey.
func openFile(s Sealer, role string, store []byte, raw []byte, plainCap int) ([]byte, error) {
	if int64(len(raw)) > envelopeCap(plainCap) {
		return nil, ErrDamaged
	}
	var version int64
	var key, nonceS, dataS string
	r, err := contract.NewReader(raw, len(raw), 2)
	if err != nil {
		return nil, ErrDamaged
	}
	err = r.Object(func(name string) error {
		var err error
		switch name {
		case "version":
			version, err = r.Int()
		case "key":
			key, err = r.Str()
		case "nonce":
			nonceS, err = r.Str()
		case "data":
			dataS, err = r.Str()
		default:
			err = ErrDamaged
		}
		return err
	})
	if err != nil || r.End() != nil || version != envelopeVersion || !isKeyID(key) {
		return nil, ErrDamaged
	}
	nonce, ok1 := unb64(nonceS)
	data, ok2 := unb64(dataS)
	if !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < tagSize {
		return nil, ErrDamaged
	}
	if string(encodeEnvelope(key, nonce, data)) != string(raw) {
		return nil, ErrDamaged
	}
	// Always try this key with its own ID: a file sealed with this key whose
	// key field was changed is damaged, not sealed with another key.
	keyID := s.KeyID()
	plain, err := s.Open(fileAD(role, store, keyID), nonce, data)
	if err != nil {
		if key != keyID {
			return nil, ErrOtherKey
		}
		return nil, ErrDamaged
	}
	if key != keyID || len(plain) > plainCap {
		return nil, ErrDamaged
	}
	return plain, nil
}

// encodeLine writes a journal line: {"seq":N,"n":"<b64>","d":"<b64>"} and
// a newline.
func encodeLine(seq uint64, nonce, data []byte) []byte {
	out := make([]byte, 0, lineLen(seq, len(data)-tagSize))
	out = append(out, `{"seq":`...)
	out = strconv.AppendUint(out, seq, 10)
	out = append(out, `,"n":"`...)
	out = b64.AppendEncode(out, nonce)
	out = append(out, `","d":"`...)
	out = b64.AppendEncode(out, data)
	return append(out, "\"}\n"...)
}

// lineLen is the encoded length, newline included, of a line holding a
// plaintext of plainLen bytes.
func lineLen(seq uint64, plainLen int) int {
	return len(`{"seq":,"n":"","d":""}`) + 1 + len(strconv.FormatUint(seq, 10)) + b64Len(nonceSize) + b64Len(plainLen+tagSize)
}

// sealLine seals one journal line of a segment.
func sealLine(s Sealer, store []byte, segment, seq uint64, plain []byte) ([]byte, error) {
	nonce, ct, err := s.Seal(lineAD(store, segment, seq), plain)
	if err != nil {
		return nil, err
	}
	if len(nonce) != nonceSize || len(ct) < tagSize {
		return nil, ErrDamaged
	}
	return encodeLine(seq, nonce, ct), nil
}

// openLine checks and opens one journal line (without its newline) of a
// segment. The line must be exactly what encodeLine wrote, its seq must be
// want, and its ciphertext must open under this store, segment and seq.
func openLine(s Sealer, store []byte, segment, want uint64, line []byte) ([]byte, error) {
	if len(line) > maxLine {
		return nil, ErrDamaged
	}
	var seq int64
	var nonceS, dataS string
	haveSeq := false
	r, err := contract.NewReader(line, len(line), 2)
	if err != nil {
		return nil, ErrDamaged
	}
	err = r.Object(func(name string) error {
		var err error
		switch name {
		case "seq":
			seq, err = r.Int()
			haveSeq = true
		case "n":
			nonceS, err = r.Str()
		case "d":
			dataS, err = r.Str()
		default:
			err = ErrDamaged
		}
		return err
	})
	if err != nil || r.End() != nil || !haveSeq || uint64(seq) != want {
		return nil, ErrDamaged
	}
	nonce, ok1 := unb64(nonceS)
	data, ok2 := unb64(dataS)
	if !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < tagSize {
		return nil, ErrDamaged
	}
	enc := encodeLine(want, nonce, data)
	if string(enc[:len(enc)-1]) != string(line) {
		return nil, ErrDamaged
	}
	plain, err := s.Open(lineAD(store, segment, want), nonce, data)
	if err != nil {
		return nil, ErrDamaged
	}
	return plain, nil
}

// Rekey re-seals every graph file in dir from the old master key's sealer
// to the new one's, keeping the ID key, the store ID and therefore every
// ID (design 5.6: the response to a replaced master key). It changes
// nothing in the vault. Each file is replaced atomically, so a crash part
// way leaves some files under each key: Rekey writes a REKEY marker before
// it re-seals anything and removes it after the ID key, last of all, so
// Open holds the store (HeldRekey, or HeldOtherKey once the marker is
// gone and only the ID key is under another key) and running Rekey again
// finishes the job. Once the ID key opens, any other file under another key
// is damage (A1S-6). A file that opens under neither key stops it with
// ErrDamaged before the marker or any re-sealed file is written. So does
// a file over its size cap, a previous copy included, with the file
// layer's over-cap error, though Open reads such a copy as damage and
// opens past it; and a FIFO, socket or link under the name of
// decisions.json, state.json or a source file, a source's previous copy
// included, with
// the file layer's not-a-regular-file error (R13R-sgcd-3, R13R-sgcd-4).
// Neither error names the file, and Open says nothing of a source's
// previous copy while its current one opens: a source file's name holds
// its scope, which the store never logs. Before its key check it only
// removes leftover temporary files and creates LOCK when missing. A
// sources/ or journal/ that is a link or not a folder stops it first
// (ErrUnsafe, A1K-STO-5); a FIFO, socket or link under a segment
// name, or a segment holding only a header that names another key, holds
// nothing to re-seal and is passed over, as Open keeps reporting it
// (A1K-STO-4, R11R-2). So is a FIFO or symbolic link at state.prev.json
// or decisions.prev.json (by Lstat), in both passes: Open logs it as
// damage, naming the file, and opens past it, and the next checkpoint or
// decisions write renames a real file over it (R1112-N-4). Any other kind
// there (a folder, socket or device) stops the rekey before the marker
// with the not-a-regular-file error naming the copy's base name
// (R13C-N-1): the pass-over covers only the two kinds R1112-N-4 met. That
// is not because the rename fails: a rename replaces a socket or device as
// it does a FIFO, and Open opens past either. A folder is the one kind over
// which the next checkpoint or decisions write fails (R14R-code-4).
// Moved-aside damaged files are left as they are.
//
// Keeping the ID key keeps IDs of things created later reversible by
// whoever stole the old key and the data; moving the graph folder away is
// the way to get fresh IDs (SECU-14, for SECURITY.md).
func Rekey(dir string, old, new Sealer, logf Logf) error {
	return scrub(rekey(osFS{}, dir, old, new, logf))
}

func rekey(f fsys, dir string, old, new Sealer, logf Logf) error {
	if old == nil || new == nil || !isKeyID(old.KeyID()) || !isKeyID(new.KeyID()) {
		return ErrNoSealer
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if st, err := f.lstat(dir); err != nil {
		return err
	} else if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
		return ErrUnsafe
	}
	lk, err := f.lock(filepath.Join(dir, fileLock))
	if err != nil {
		return err
	}
	defer lk.Close()
	// Open refuses a sources/ or journal/ that is a link or not a folder;
	// so does Rekey, before it lists, removes or writes anything there
	// (A1K-STO-5).
	if err := plainSubdirs(f, dir); err != nil {
		return err
	}
	for _, d := range []string{dir, filepath.Join(dir, dirSources), filepath.Join(dir, dirJournal)} {
		if _, err := removeTemps(f, d); err != nil {
			return err
		}
	}
	// The ID key first, to learn the store ID (it is re-sealed last).
	idPath := filepath.Join(dir, fileIDKey)
	idRaw, _, err := f.readFile(idPath, envelopeCap(maxIDKeyBytes))
	if err != nil {
		return err
	}
	idPlain, idNew, err := openEither(old, new, roleIDKey, nil, idRaw, maxIDKeyBytes)
	if err != nil {
		return err
	}
	_, store, err := parseIDKeyDoc(idPlain)
	if err != nil {
		clear(idPlain)
		return ErrDamaged
	}
	jobs := []rekeyJob{
		{filepath.Join(dir, fileDecisions), roleDecisions, graph.MaxDecisionsBytes, false},
		{filepath.Join(dir, fileDecisionsPrev), roleDecisions, graph.MaxDecisionsBytes, true},
		{filepath.Join(dir, fileState), roleState, graph.MaxAssignmentBytes, false},
		{filepath.Join(dir, fileStatePrev), roleState, graph.MaxAssignmentBytes, true},
	}
	es, err := f.readDir(filepath.Join(dir, dirSources))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range es {
		if sc, _, ok := sourceScope(e.Name()); ok {
			jobs = append(jobs, rekeyJob{filepath.Join(dir, dirSources, e.Name()), rolePrefixSource + sc, graph.MaxSectionBytes, false})
		}
	}
	// First pass: every file must open under one of the keys, and every
	// segment header must name one of them, before anything is written.
	for _, j := range jobs {
		raw, ok, err := j.read(f)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		plain, _, err := openEither(old, new, j.role, store[:], raw, j.cap)
		if err != nil {
			return err
		}
		clear(plain)
	}
	if err := checkJournalKeys(f, filepath.Join(dir, dirJournal), old, new, store); err != nil {
		return err
	}
	// The marker goes first: from here on files may be under either key.
	marker := filepath.Join(dir, fileRekey)
	if err := writeAtomic(f, marker, "", []byte("rekey\n")); err != nil {
		return err
	}
	// Second pass: re-seal what is still under the old key.
	n := 0
	for _, j := range jobs {
		raw, ok, err := j.read(f) // as the first pass did
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		plain, isNew, err := openEither(old, new, j.role, store[:], raw, j.cap)
		if err != nil {
			return err
		}
		if isNew {
			continue
		}
		out, err := sealFile(new, j.role, store[:], plain, j.cap)
		clear(plain)
		if err != nil {
			return err
		}
		if err := writeAtomic(f, j.path, "", out); err != nil {
			return err
		}
		n++
	}
	segs, err := rekeyJournal(f, filepath.Join(dir, dirJournal), old, new, store)
	if err != nil {
		return err
	}
	if !idNew {
		out, err := sealFile(new, roleIDKey, nil, idPlain, maxIDKeyBytes)
		clear(idPlain)
		if err != nil {
			return err
		}
		if err := writeAtomic(f, idPath, "", out); err != nil {
			return err
		}
		n++
	}
	if err := f.remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := f.syncDir(dir); err != nil {
		return err
	}
	logf("store: rekeyed %d files and %d journal segments", n, segs)
	return nil
}

// rekeyJob is one sealed file a rekey re-seals. prev marks a previous copy
// (state.prev.json, decisions.prev.json).
type rekeyJob struct {
	path, role string
	cap        int
	prev       bool
}

// read returns the job's file, or false when it holds nothing to re-seal: a
// missing file, or a FIFO or symbolic link at a previous copy's name, which
// Open only logs and opens past and over which the next checkpoint or
// decisions write renames a real file (R1112-N-4). Any other kind at a
// previous copy's name (a folder, socket or device) stops the rekey with
// the not-a-regular-file error and the copy's base name, which holds no
// scope (R13C-N-1): the pass-over covers only the FIFO and link that
// R1112-N-4 met, though the rename replaces a socket or device too; only a
// folder makes it fail (R14R-code-4). Nothing else is passed over:
// not an over-cap copy, and not a source's previous copy, which is not
// marked (R13R-sgcd-3, R13R-sgcd-4).
func (j rekeyJob) read(f fsys) ([]byte, bool, error) {
	if j.prev {
		st, err := f.lstat(j.path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		switch st.Mode().Type() {
		case fs.ModeNamedPipe, fs.ModeSymlink:
			return nil, false, nil
		case 0: // a regular file: read below
		default:
			return nil, false, fmt.Errorf("%w: %s", errNotRegular, filepath.Base(j.path))
		}
	}
	raw, _, err := f.readFile(j.path, envelopeCap(j.cap))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case j.prev && errors.Is(err, errNotRegular):
		// Replaced since the Lstat: stop, never pass over.
		return nil, false, fmt.Errorf("%w: %s", errNotRegular, filepath.Base(j.path))
	case err != nil:
		return nil, false, err
	}
	return raw, true, nil
}

// openEither opens a sealed file under the new key, else the old one, and
// says which.
func openEither(old, new Sealer, role string, store, raw []byte, plainCap int) ([]byte, bool, error) {
	if p, err := openFile(new, role, store, raw, plainCap); err == nil {
		return p, true, nil
	}
	p, err := openFile(old, role, store, raw, plainCap)
	if err != nil {
		return nil, false, ErrDamaged
	}
	return p, false, nil
}

// checkJournalKeys refuses a segment of this store whose header names a key
// that is neither the old nor the new one.
func checkJournalKeys(f fsys, dir string, old, new Sealer, store [16]byte) error {
	es, err := f.readDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range es {
		first, ok := parseSegName(e.Name())
		if !ok {
			continue
		}
		raw, _, err := f.readFile(filepath.Join(dir, e.Name()), SegmentMax)
		if errors.Is(err, errNotRegular) {
			continue // damage the scan reports; nothing to re-seal
		}
		if err != nil {
			return err
		}
		nl := bytes.IndexByte(raw, '\n')
		if nl < 0 || nl+1 == len(raw) {
			continue // no sealed line to re-seal: a header alone names no key (A1Q-13)
		}
		h, err := decodeSegHeader(raw[:nl])
		if err != nil || h.Store != store || h.FirstSeq != first {
			continue
		}
		if h.Key != old.KeyID() && h.Key != new.KeyID() {
			return ErrOtherKey
		}
	}
	return nil
}

// rekeyJournal re-seals every segment still under the old key, line by
// line (the additional data stays store, segment, seq). A line that does
// not open under the old key was damaged already and is copied unchanged,
// so the damage stays visible.
func rekeyJournal(f fsys, dir string, old, new Sealer, store [16]byte) (int, error) {
	es, err := f.readDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range es {
		first, ok := parseSegName(e.Name())
		if !ok {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, _, err := f.readFile(path, SegmentMax)
		if errors.Is(err, errNotRegular) {
			// A FIFO, socket or link under a segment name holds no sealed
			// line: the first pass skipped it too, and Open keeps reporting
			// it as damage (A1Q-11), so the rekey finishes past it
			// (A1K-STO-4; a socket since R14R-code-1).
			continue
		}
		if err != nil {
			return n, err
		}
		nl := bytes.IndexByte(raw, '\n')
		if nl < 0 {
			continue
		}
		h, err := decodeSegHeader(raw[:nl])
		if err != nil || h.Store != store || h.FirstSeq != first || h.Key == new.KeyID() {
			continue
		}
		if h.Key != old.KeyID() {
			if nl+1 == len(raw) {
				continue // a header alone, as the first pass found (A1Q-13, R11R-2)
			}
			return n, ErrOtherKey
		}
		h.Key = new.KeyID()
		out := h.encode()
		off, seq := nl+1, first
		for off < len(raw) {
			end := bytes.IndexByte(raw[off:], '\n')
			if end < 0 {
				out = append(out, raw[off:]...)
				break
			}
			line := raw[off : off+end]
			off += end + 1
			if plain, err := openLine(old, store[:], h.Segment, seq, line); err == nil {
				sealed, err := sealLine(new, store[:], h.Segment, seq, plain)
				if err != nil {
					return n, err
				}
				out = append(out, sealed...)
			} else {
				out = append(out, line...)
				out = append(out, '\n')
			}
			seq++
		}
		if err := writeAtomic(f, path, "", out); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
