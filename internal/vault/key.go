package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// hidden is what a Key prints as, whatever the format.
const hidden = "[hidden]"

// maxKeyFile is the largest master key file read (4 KiB).
const maxKeyFile = 4 << 10

// Labels keep the key ID and each subkey apart from any other use of the
// master key (A2 design 6.1): the settings key seals settings.json, the
// sources key seals sources.sealed and each source secret in it, and the
// graph key seals the graph store (SECURITY.md, graph sealing).
const (
	idLabel       = "atlas vault key id v1\x00"
	settingsLabel = "atlas vault settings key v1"
	sourcesLabel  = "atlas vault sources key v1"
	graphLabel    = "atlas graph seal v1"
)

// Key is the 32-byte master key. It never prints: String, GoString, Format,
// MarshalJSON and MarshalText give "[hidden]", and the key sits behind a
// pointer, so even a struct holding a Key in an unexported field prints an
// address. Only the key ID and the AES-256-GCM cipher derived from the key
// are kept; the buffers that held the key are cleared, as far as Go allows.
// The zero Key is not a key: Open and Apply refuse it.
type Key struct{ m *material }

// material is what a Key holds: the key ID and one AES-256-GCM cipher per
// subkey. The subkeys are derived once, in newKey, while the raw key is
// still held; the buffers that held them are cleared there.
type material struct {
	id      string
	aead    cipher.AEAD // settings.json
	sources cipher.AEAD // sources.sealed and its secrets
	graph   cipher.AEAD // the graph store
}

// ID returns the first 16 hex characters of SHA-256 over a fixed label plus
// the key. It identifies which key sealed a file without revealing the key.
// The zero Key has the ID "".
func (k Key) ID() string {
	if k.m == nil {
		return ""
	}
	return k.m.id
}

// String gives "[hidden]".
func (Key) String() string { return hidden }

// GoString gives "[hidden]".
func (Key) GoString() string { return hidden }

// Format gives "[hidden]" for every verb and flag.
func (Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// MarshalJSON gives the JSON string "[hidden]".
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden + `"`), nil }

// MarshalText gives "[hidden]".
func (Key) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// newKey derives the key ID and the three subkey ciphers from raw.
func newKey(raw []byte) (Key, error) {
	if len(raw) != 32 {
		return Key{}, errors.New("the master key must be 32 bytes")
	}
	h := sha256.New()
	h.Write([]byte(idLabel))
	h.Write(raw)
	sum := h.Sum(nil)
	settings, err := subkey(raw, settingsLabel)
	if err != nil {
		return Key{}, errors.New("cannot derive the settings key")
	}
	sources, err := subkey(raw, sourcesLabel)
	if err != nil {
		return Key{}, errors.New("cannot derive the sources key")
	}
	graph, err := subkey(raw, graphLabel)
	if err != nil {
		return Key{}, errors.New("cannot derive the graph key")
	}
	return Key{&material{id: hex.EncodeToString(sum)[:16], aead: settings, sources: sources, graph: graph}}, nil
}

// subkey derives the 32-byte subkey for label with HKDF-SHA-256 and returns
// its AES-256-GCM cipher. The subkey buffer is cleared before it returns.
func subkey(raw []byte, label string) (cipher.AEAD, error) {
	sub, err := hkdf.Key(sha256.New, raw, nil, label, 32)
	if err != nil {
		return nil, err
	}
	defer clear(sub)
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// LoadKey reads the master key from path. The file holds 32 bytes as
// standard base64 (44 characters) or hex (64), with optional surrounding
// white space and a UTF-8 BOM; nothing else. It must be a regular file
// (symlinks followed, for Kubernetes secrets and systemd credentials) of at
// most 4 KiB. The file is opened without blocking, so a FIFO or device at
// path is refused rather than waited on.
//
// When create is true and the file does not exist, a new random key is
// written there with O_CREATE|O_EXCL and mode 0400 (base64 plus newline), its
// directory fsynced, and returned with created=true. An existing file is
// never overwritten, not even an invalid one, and no directory is created.
//
// A key file readable or writable by other users (mode & 0o006) is refused:
// for a Kubernetes secret set defaultMode to 0400 (or 0440 with fsGroup). A
// key file its group can read or write is accepted only when that group is
// this process's own group or one of its supplementary groups (the fsGroup
// case); any other group is refused like other users. A key file with more
// than one hard link is refused: another name for it could be inside the
// data folder, whose backups would then hold the key; the error says to
// keep only the name outside the data folder and to make any second copy by
// copying, never with ln, and never into the data folder. An all-zero key is
// refused. Errors name the path but never hold key material.
func LoadKey(path string, create bool) (key Key, created bool, err error) {
	return LoadKeyWith(path, LoadOptions{Create: create})
}

// LoadOptions change how LoadKeyWith loads a key.
type LoadOptions struct {
	// Create makes a new key when the file does not exist (see LoadKey).
	Create bool
	// AnyGroup skips the group check, for a key in systemd's credentials
	// folder: systemd gives the file to root's group, with an ACL for the
	// service, so its group says nothing. Other users are still refused.
	AnyGroup bool
	// MemberOf reports whether this process is in group gid; nil means its
	// own group or one of its supplementary groups. A caller passes the
	// check it uses for its other files, so one stand-in covers both in its
	// tests.
	MemberOf func(gid int) bool
}

// LoadKeyWith is LoadKey with options.
func LoadKeyWith(path string, o LoadOptions) (key Key, created bool, err error) {
	if path == "" {
		return Key{}, false, errors.New("no master key file is set")
	}
	create := o.Create
	key, err = readKey(path, o)
	switch {
	case err == nil:
		return key, false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return Key{}, false, err
	case !create:
		return Key{}, false, fmt.Errorf("the master key file %s does not exist", path)
	}
	key, err = createKey(path)
	if errors.Is(err, fs.ErrExist) {
		// Another process created it first, or path is a broken symlink
		// (O_EXCL never follows one): read whatever is there.
		key, err = readKey(path, o)
		if errors.Is(err, fs.ErrNotExist) {
			return Key{}, false, fmt.Errorf("the master key file %s is a broken link", path)
		}
		return key, false, err
	}
	if err != nil {
		return Key{}, false, err
	}
	return key, true, nil
}

// memberOf reports whether this process is in group gid. A variable, so a
// test can stand in for a group the test runner is not in.
var memberOf = inProcessGroup

// inProcessGroup reports whether gid is this process's group (real or
// effective) or one of its supplementary groups.
func inProcessGroup(gid int) bool {
	if gid == os.Getegid() || gid == os.Getgid() {
		return true
	}
	groups, err := os.Getgroups()
	return err == nil && slices.Contains(groups, gid)
}

// readKey reads and parses an existing key file. A missing file gives an
// error that matches fs.ErrNotExist. o.AnyGroup skips the group check.
func readKey(path string, o LoadOptions) (Key, error) {
	b, info, err := readFile(path, maxKeyFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Key{}, err
	case errors.Is(err, errNotRegular):
		return Key{}, fmt.Errorf("the master key file %s is not a regular file", path)
	case errors.Is(err, errTooLarge):
		return Key{}, fmt.Errorf("the master key file %s is larger than 4 KiB", path)
	case err != nil:
		return Key{}, fmt.Errorf("cannot read the master key file %s", path)
	}
	defer clear(b)
	mode := info.Mode()
	if mode.Perm()&0o006 != 0 {
		return Key{}, fmt.Errorf("the master key file %s is open to other users (mode %04o); run chmod o-rwx on it", path, mode.Perm())
	}
	member := memberOf
	if o.MemberOf != nil {
		member = o.MemberOf
	}
	if gid, ok := fileGroup(info); ok && !o.AnyGroup && mode.Perm()&0o060 != 0 && !member(gid) {
		return Key{}, fmt.Errorf("the master key file %s is open to group %d, which Atlas is not in (mode %04o); run chmod g-rwx on it, or give it to Atlas's own group", path, gid, mode.Perm())
	}
	// A second name for the key could be in the data folder, where the
	// data's backups would hold it; Atlas cannot see where the other names
	// are, so any is refused. The fix names which name stays (R5-CLM-A): a
	// copy cannot be detected, so the message is the only guard against
	// replacing the outside name with a copy and leaving the one inside.
	if n, ok := fileLinks(info); ok && n > 1 {
		return Key{}, fmt.Errorf("the master key file %s has %d hard links, so another name for it could be inside the data folder and go into the data's backups; keep only the name outside the data folder: remove every name for the key inside the data folder (or wherever it was linked from), and make a second copy only by copying, never with ln, and never into the data folder", path, n)
	}
	raw, ok := parseKey(b)
	if !ok {
		return Key{}, fmt.Errorf("the master key file %s must hold 32 bytes as base64 (44 characters) or hex (64 characters)", path)
	}
	defer clear(raw)
	if bytes.Count(raw, []byte{0}) == len(raw) {
		return Key{}, fmt.Errorf("the master key in %s is all zeros", path)
	}
	return newKey(raw)
}

// parseKey accepts exactly a 44-character standard base64 or 64-character
// hex encoding of 32 bytes, after an optional UTF-8 BOM and surrounding
// ASCII white space.
func parseKey(b []byte) ([]byte, bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.Trim(b, " \t\r\n\v\f")
	switch len(b) {
	case 44:
		for i, c := range b {
			isPad := c == '=' && i == 43
			if !isPad && !isBase64(c) {
				return nil, false
			}
		}
		raw := make([]byte, base64.StdEncoding.DecodedLen(len(b)))
		n, err := base64.StdEncoding.Strict().Decode(raw, b)
		if err != nil || n != 32 {
			clear(raw)
			return nil, false
		}
		return raw[:32], true
	case 64:
		raw := make([]byte, 32)
		if _, err := hex.Decode(raw, b); err != nil {
			clear(raw)
			return nil, false
		}
		return raw, true
	}
	return nil, false
}

func isBase64(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/'
}

// createKey writes a new random key to path, which must not exist.
func createKey(path string) (Key, error) {
	raw := make([]byte, 32)
	defer clear(raw)
	_, _ = rand.Read(raw) // never fails: crypto/rand crashes the program instead
	text := make([]byte, base64.StdEncoding.EncodedLen(len(raw))+1)
	defer clear(text)
	base64.StdEncoding.Encode(text, raw)
	text[len(text)-1] = '\n'
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if errors.Is(err, fs.ErrExist) {
		return Key{}, err
	}
	if err != nil {
		return Key{}, fmt.Errorf("cannot create the master key file %s", path)
	}
	fail := func() (Key, error) {
		_ = f.Close()
		_ = os.Remove(path) // created above with O_EXCL, so it is ours
		return Key{}, fmt.Errorf("cannot write the master key file %s", path)
	}
	// Exactly 0400 whatever the umask.
	if err := f.Chmod(0o400); err != nil {
		return fail()
	}
	if _, err := f.Write(text); err != nil {
		return fail()
	}
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return Key{}, fmt.Errorf("cannot write the master key file %s", path)
	}
	syncDir(filepath.Dir(path))
	return newKey(raw)
}

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file too large")
)

// readFile reads a regular file of at most limit bytes. It checks the path
// before opening (so a FIFO or device is never opened) and the open file
// after (in case one was swapped in between).
func readFile(path string, limit int64) ([]byte, fs.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	return readOpen(path, limit)
}

// readOpen opens path without blocking and reads it only if the open file
// is a regular file of at most limit bytes.
func readOpen(path string, limit int64) ([]byte, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	if info.Size() > limit {
		return nil, nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		clear(b)
		return nil, nil, errTooLarge
	}
	return b, info, nil
}

// syncDir flushes a directory entry change. It is best effort: some file
// systems cannot sync a directory, and the change itself has happened.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// SameAsKey reports whether value is the secret held in the master key file
// at path: its text (trimmed as parseKey trims it), or the same 32 bytes in
// either encoding the key file accepts. It reads the file the way readKey
// does (a regular file, at most 4 KiB, without blocking), but judges no
// mode, link count or group: a key file that is refused today still holds
// a secret, so a read token equal to it is refused too. Compared in
// constant time. A file that cannot be read is not compared (false, with
// the error).
func SameAsKey(path, value string) (bool, error) {
	if value == "" {
		return false, nil
	}
	b, _, err := readFile(path, maxKeyFile)
	if err != nil {
		return false, err
	}
	defer clear(b)
	text := bytes.Trim(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), " \t\r\n\v\f")
	v := bytes.Trim([]byte(value), " \t\r\n\v\f")
	same := subtle.ConstantTimeCompare(text, v) == 1
	if raw, ok := parseKey(b); ok {
		defer clear(raw)
		if vr, ok := parseKey(v); ok {
			defer clear(vr)
			same = same || subtle.ConstantTimeCompare(raw, vr) == 1
		}
	}
	return same, nil
}
