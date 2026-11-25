// Package auth holds Atlas's sign-in pieces: the admin password hash, the
// one-time setup token, browser sessions with CSRF tokens, and sign-in
// throttling. Standard library only.
//
// Choices (documented defaults):
//   - PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt, 32-byte key
//     (OWASP's figure for PBKDF2-SHA256);
//   - session and CSRF tokens are 32 random bytes; only a SHA-256 of the
//     session token is kept in memory, so a memory dump of the store cannot
//     be replayed as a cookie;
//   - sessions live in memory: a restart signs everyone out.
package auth

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"
)

// Iterations is the PBKDF2 work factor for new hashes.
const Iterations = 600_000

// MinPasswordLen is the shortest accepted admin password (in characters).
const MinPasswordLen = 12

// MaxPasswordLen bounds hashing work for a single attempt (in bytes).
const MaxPasswordLen = 1024

// Hash is a stored password hash.
type Hash struct {
	Alg        string `json:"alg"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Key        string `json:"key"`
}

// ErrWeak is returned for passwords that are too short or too long.
var ErrWeak = fmt.Errorf("the password must be %d to %d characters", MinPasswordLen, MaxPasswordLen)

// CheckStrength enforces only length: long passphrases beat composition rules.
func CheckStrength(pw string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLen || len(pw) > MaxPasswordLen {
		return ErrWeak
	}
	return nil
}

// NewHash hashes pw with a fresh salt.
func NewHash(pw string) (Hash, error) {
	if err := CheckStrength(pw); err != nil {
		return Hash{}, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Hash{}, err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, Iterations, 32)
	if err != nil {
		return Hash{}, err
	}
	return Hash{Alg: "pbkdf2-sha256", Iterations: Iterations,
		Salt: base64.RawStdEncoding.EncodeToString(salt), Key: base64.RawStdEncoding.EncodeToString(key)}, nil
}

// Verify reports whether pw matches, in constant time for the comparison.
func (h Hash) Verify(pw string) bool {
	if h.Alg != "pbkdf2-sha256" || h.Iterations < 100_000 || h.Iterations > 10_000_000 || len(pw) > MaxPasswordLen {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(h.Salt)
	want, err2 := base64.RawStdEncoding.DecodeString(h.Key)
	if err1 != nil || err2 != nil || len(salt) < 16 || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, h.Iterations, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

const hashFile = "admin.json"

// HashPath is the admin hash file in dir.
func HashPath(dir string) string { return filepath.Join(dir, hashFile) }

// LoadHash reads the admin hash from dir. ok is false only when there is no
// file at all; a file that exists but cannot be read (a link to nowhere, a
// file Atlas may not open, or one that is not a regular file, such as a
// FIFO, a device or a folder) is an error, never "no password yet". Links
// are followed. The file is opened without blocking and read only when the
// open file is a regular file, so a FIFO put there never blocks the caller
// (the server reads it under the lock every request needs).
// The file is strict JSON: one object of known fields, nothing after it.
func LoadHash(dir string) (h Hash, ok bool, err error) {
	path := HashPath(dir)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		if _, lerr := os.Lstat(path); !errors.Is(lerr, os.ErrNotExist) {
			return Hash{}, false, errors.New("cannot read the admin password file")
		}
		return Hash{}, false, nil
	}
	if err != nil {
		return Hash{}, false, errors.New("cannot read the admin password file")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return Hash{}, false, errors.New("cannot read the admin password file")
	} else if !fi.Mode().IsRegular() {
		return Hash{}, false, errors.New("the admin password file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return Hash{}, false, errors.New("cannot read the admin password file")
	}
	if len(b) > 4096 {
		return Hash{}, false, errors.New("the admin password file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil || h.Alg == "" {
		return Hash{}, false, errors.New("the admin password file is not valid")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Hash{}, false, errors.New("the admin password file is not valid")
	}
	return h, true, nil
}

// SaveHash writes the hash to dir atomically with mode 0600: a temporary file
// in the same directory, fsync, rename, then fsync of the directory.
func SaveHash(dir string, h Hash) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("cannot create the data directory")
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, hashFile), b)
}

// ErrHashExists is CreateHash finding a password file already in place.
var ErrHashExists = errors.New("an admin password file already exists")

// link is os.Link; tests replace it to take the fallback path.
var link = os.Link

// CreateHash writes the hash to dir only if no password file exists there:
// first-run setup uses it, so a password set meanwhile with `atlas passwd`
// is never replaced. The file is written and flushed under a temporary name
// and then hard-linked into place, which fails instead of replacing a file
// that appeared in between. Where the file system has no hard links, the
// file is created in place with O_EXCL, which also never replaces one.
func CreateHash(dir string, h Hash) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("cannot create the data directory")
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, hashFile)
	tmp, err := writeTemp(dir, b)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	switch err := link(tmp, path); {
	case err == nil:
	case errors.Is(err, fs.ErrExist):
		return ErrHashExists
	default:
		if err := createExclusive(path, b); err != nil {
			return err
		}
	}
	syncDir(dir)
	return nil
}

// createExclusive creates path with data, mode 0600, and fails with
// ErrHashExists when something is already there.
func createExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return ErrHashExists
	}
	if err != nil {
		return errors.New("cannot create the admin password file")
	}
	fail := func() error {
		f.Close()
		_ = os.Remove(path) // created above with O_EXCL, so it is ours
		return errors.New("cannot write the admin password file")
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
		_ = os.Remove(path)
		return errors.New("cannot write the admin password file")
	}
	return nil
}

// WriteFileAtomic replaces path with data, readable only by the owner.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return errors.New("cannot replace the file")
	}
	syncDir(dir)
	return nil
}

// createTemp is os.CreateTemp, which creates the file with mode 0600 in the
// open call itself; a test watches the mode a temporary file is born with.
var createTemp = os.CreateTemp

// writeTemp writes data to a new temporary file in dir, mode 0600 from the
// moment it exists, flushed and closed, and returns its name.
func writeTemp(dir string, data []byte) (string, error) {
	f, err := createTemp(dir, ".tmp-*")
	if err != nil {
		return "", errors.New("cannot create a temporary file in the data directory")
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		cleanup()
		return "", errors.New("cannot restrict the temporary file's permissions")
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return "", errors.New("cannot write the temporary file")
	}
	if err := f.Sync(); err != nil {
		f.Close()
		cleanup()
		return "", errors.New("cannot flush the temporary file")
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", errors.New("cannot close the temporary file")
	}
	return tmp, nil
}

// syncDir flushes a directory entry change, as far as the file system can.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// Token returns n random bytes, URL-safe base64 encoded.
func Token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error()) // no safe way to continue
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// constantTimeCompare is subtle.ConstantTimeCompare; a test watches what
// it is given.
var constantTimeCompare = subtle.ConstantTimeCompare

// Equal compares two secrets in constant time. It compares their SHA-256
// digests, which are always 32 bytes, because ConstantTimeCompare returns at
// once when the lengths differ: the time taken says nothing about either
// value's length.
func Equal(a, b string) bool {
	da, db := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return constantTimeCompare(da[:], db[:]) == 1
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}
