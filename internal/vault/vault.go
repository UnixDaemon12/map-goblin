// Package vault keeps the source connection settings entered in Atlas's web
// UI (URLs, API keys, user names, passwords, tokens), sealed with a master
// key that lives outside the data directory. Standard library only.
//
// What is protected:
//   - the whole map of settings is one AES-256-GCM blob, so no name or value
//     in settings.json is readable without the master key;
//   - any change to the file, values or names alike, is detected and the
//     file refused: a changed URL could otherwise make Atlas send a key to
//     another host;
//   - a damaged file, or one sealed with another key, is never overwritten:
//     Apply refuses until it is fixed;
//   - the UI can set source connection settings only (see Allowed), never a
//     *_FILE name or a setting that decides Atlas's own security;
//   - the master key never prints, and errors never hold key material or a
//     setting's value.
//
// What is not protected:
//   - anyone who can read both the master key file and settings.json, or
//     Atlas's memory, can read every setting: keep the key file outside the
//     data directory and its backups;
//   - an older settings.json sealed with the same key is accepted (there is
//     no rollback protection), and a deleted one means no settings;
//   - the file size shows roughly how much is stored (the sealed data is
//     padded to steps of 256 bytes);
//   - two Atlas processes sharing one data directory can lose each other's
//     changes.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// File format.
const (
	formatVersion = 1
	adLabel       = "atlas vault settings\x00"
	nonceSize     = 12
	padStep       = 256
	maxFile       = 1 << 20 // 1 MiB
)

// ErrOtherKey is returned (wrapped) by Open and Apply when settings.json was
// sealed with another master key.
var ErrOtherKey = errors.New("the settings file was sealed with another master key")

// ErrDamaged is returned (wrapped) by Open and Apply when settings.json is
// damaged or was changed outside Atlas. The message names the file.
var ErrDamaged = errors.New("the settings file is damaged or was changed outside Atlas")

// ErrInvalid is returned (wrapped) by Apply for a setting the UI may not set
// or a value it may not hold. The message names the setting, never the value.
var ErrInvalid = errors.New("invalid setting")

// vaultError carries a full message and the sentinel it matches.
type vaultError struct {
	kind error
	msg  string
}

func (e *vaultError) Error() string { return e.msg }
func (e *vaultError) Unwrap() error { return e.kind }

func invalid(msg string) error { return &vaultError{ErrInvalid, msg} }

func damaged(path, why string) error {
	return &vaultError{ErrDamaged, fmt.Sprintf("the settings file %s %s; restore it from a backup or move it away to start again", path, why)}
}

// Store is Atlas's settings file (settings.json in the data directory).
// The whole map of settings is sealed as one AES-256-GCM blob (random
// 12-byte nonce, additional data = a fixed label + format version + key
// ID), so nothing is readable on disk and any change to the file, values or
// names alike, is detected. Plain URLs are protected too: a changed URL
// would make Atlas send a key to another host.
//
// On disk the file is exactly the compact JSON envelope
// {"version":1,"key":"<ID>","nonce":"<b64>","data":"<b64>"} and a newline;
// any other bytes are refused. A Store is safe for concurrent use.
type Store struct {
	path string
	key  Key

	mu     sync.Mutex
	values map[string]string
}

// envelope is the on-disk form, in field order.
type envelope struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	Nonce   string `json:"nonce"`
	Data    string `json:"data"`
}

// Open reads the settings file at path. A missing file is an empty store; a
// file sealed with another key gives ErrOtherKey; a damaged or tampered file
// (or one over 1 MiB, or not a regular file) gives ErrDamaged, and the
// error says where the file is.
//
// Open always returns a Store. When the error is not nil the Store holds no
// values and Apply refuses, so Atlas can still start from the environment
// and never overwrites the file silently; once the file is fixed, restored
// or moved away, Apply works again without a restart.
func Open(path string, key Key) (*Store, error) {
	s := &Store{path: path, key: key, values: map[string]string{}}
	m, err := load(path, key)
	if err != nil {
		return s, err
	}
	s.values = m
	return s, nil
}

// Values returns a copy of every setting, decrypted. They are only ever
// decrypted in memory.
func (s *Store) Values() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.values)
}

// Names returns the names that are set, sorted, without their values.
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.values))
}

// Apply sets and removes settings. Every name must pass Allowed (removed
// names too), and every value must be plain text of at most 4 KiB with no
// control characters; a name ending in _URL needs an http, https, unix or
// tcp URL with no user name or password in it. An empty value removes the
// setting, like an unset variable. A name may not be both set and removed.
//
// Apply first reads and opens the file again, so it never overwrites a file
// that is damaged or sealed with another key, and picks up one fixed or
// restored meanwhile. Then it writes the new sealed file atomically: a
// temporary file with mode 0600 in the same directory, fsync, rename, fsync
// of the directory. On any error nothing changes on disk or in memory.
// Errors name settings but never hold their values.
func (s *Store) Apply(set map[string]string, remove []string) error {
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if err := checkName(name); err != nil {
			return err
		}
	}
	for _, name := range remove {
		if err := checkName(name); err != nil {
			return err
		}
		if _, ok := set[name]; ok {
			return invalid(safeName(name) + " is both set and removed")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if v := set[name]; v != "" {
			if err := checkValue(name, v); err != nil {
				return err
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	base, err := load(s.path, s.key)
	if err != nil {
		return err
	}
	next := maps.Clone(base)
	for name, v := range set {
		if v == "" {
			delete(next, name)
		} else {
			next[name] = v
		}
	}
	for _, name := range remove {
		delete(next, name)
	}
	if maps.Equal(next, base) {
		s.values = base
		return nil
	}
	raw, err := seal(next, s.key)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.path, raw); err != nil {
		return err
	}
	s.values = next
	return nil
}

// load reads and opens the settings file; a missing file is empty.
func load(path string, key Key) (map[string]string, error) {
	if key.m == nil {
		return nil, errors.New("the master key is not loaded")
	}
	if path == "" {
		return nil, errors.New("no settings file is set")
	}
	raw, _, err := readFile(path, maxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return map[string]string{}, nil
	case errors.Is(err, errNotRegular):
		return nil, damaged(path, "is not a regular file")
	case errors.Is(err, errTooLarge):
		return nil, damaged(path, "is larger than 1 MiB")
	case err != nil:
		return nil, fmt.Errorf("cannot read the settings file %s", path)
	}
	return unseal(raw, key, path)
}

// adFor is the additional data every sealed blob is bound to.
func adFor(id string) []byte {
	return fmt.Appendf(nil, "%sv%d\x00%s", adLabel, formatVersion, id)
}

// seal encrypts values into the on-disk form with a fresh random nonce.
func seal(values map[string]string, key Key) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // never fails: crypto/rand crashes the program instead
	return sealWith(values, key, nonce)
}

// sealWith encrypts values with the given nonce; only seal and tests call it.
func sealWith(values map[string]string, key Key, nonce []byte) ([]byte, error) {
	if key.m == nil {
		return nil, errors.New("the master key is not loaded")
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(values); err != nil {
		return nil, errors.New("cannot encode the settings")
	}
	// Pad with spaces, which JSON ignores, so the size shows less.
	if r := plain.Len() % padStep; r != 0 {
		plain.Write(bytes.Repeat([]byte{' '}, padStep-r))
	}
	defer clear(plain.Bytes())
	data := key.m.aead.Seal(nil, nonce, plain.Bytes(), adFor(key.m.id))
	raw, err := json.Marshal(envelope{
		Version: formatVersion,
		Key:     key.m.id,
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Data:    base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		return nil, errors.New("cannot encode the settings")
	}
	raw = append(raw, '\n')
	if len(raw) > maxFile {
		return nil, invalid("the settings would make the settings file larger than 1 MiB")
	}
	return raw, nil
}

// unseal checks and decrypts the bytes of a settings file. It returns values
// only for bytes that seal produced with key: the file must be exactly the
// canonical envelope, so even a change that JSON or base64 would ignore is
// refused.
func unseal(raw []byte, key Key, path string) (map[string]string, error) {
	if key.m == nil {
		return nil, errors.New("the master key is not loaded")
	}
	if len(raw) > maxFile {
		return nil, damaged(path, "is larger than 1 MiB")
	}
	var env envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	canon, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, append(canon, '\n')) {
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	if env.Version != formatVersion {
		return nil, damaged(path, "is damaged or from a newer Atlas")
	}
	nonce, ok1 := decodeB64(env.Nonce)
	data, ok2 := decodeB64(env.Data)
	if !isKeyID(env.Key) || !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < key.m.aead.Overhead() {
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	// Always try this key with its own ID: a file sealed with this key whose
	// key field was changed is damaged, not sealed with another key.
	plain, err := key.m.aead.Open(nil, nonce, data, adFor(key.m.id))
	if err != nil {
		if env.Key != key.m.id {
			return nil, &vaultError{ErrOtherKey, fmt.Sprintf(
				"the settings file %s was sealed with another master key (key ID %s, this key is %s)",
				path, env.Key, key.m.id)}
		}
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	defer clear(plain)
	if env.Key != key.m.id {
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	var m map[string]string
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, damaged(path, "is damaged or was changed outside Atlas")
	}
	if m == nil {
		m = map[string]string{}
	}
	for name, v := range m {
		if checkName(name) != nil || checkValue(name, v) != nil {
			return nil, damaged(path, "holds settings this Atlas does not accept")
		}
	}
	return m, nil
}

// decodeB64 decodes standard base64 that re-encodes to exactly s, so no
// ignored newlines or spare bits slip through.
func decodeB64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// isKeyID reports whether s looks like a key ID: 16 lowercase hex digits.
func isKeyID(s string) bool {
	if len(s) != 16 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

// writeAtomic replaces path with data, readable only by the owner: a
// temporary file in the same directory, fsync, rename, fsync of the
// directory. On error the temporary file is removed and path is untouched.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".settings-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write the settings file in %s", dir)
	}
	tmp := f.Name()
	fail := func() error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the settings file in %s", dir)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail()
	}
	if _, err := f.Write(data); err != nil {
		return fail()
	}
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the settings file in %s", dir)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the settings file in %s", dir)
	}
	syncDir(dir)
	return nil
}
