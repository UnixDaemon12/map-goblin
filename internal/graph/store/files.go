package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// The file layer (design 5.2, "File handling"). Every file the store touches
// goes through fsys, so a test can swap in an in-memory layer that fails at
// any single operation (FuzzCrash). osFS is the real one.

// File modes: the graph folder and its subfolders are 0700, every file 0600.
const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600
)

// tmpPrefix starts the name of every temporary file the store writes. Only
// regular files with this prefix are removed at open.
const tmpPrefix = ".atlas-tmp-"

// File layer errors; they carry no path or content.
var (
	errNotRegular = errors.New("store: not a regular file")
	errTooLarge   = errors.New("store: file over its cap")
	// errLinked: a regular file with another name (a hard link), which may
	// lie outside the graph folder.
	errLinked = errors.New("store: file has more than one link")
	// ErrLocked: another Atlas holds this graph folder's LOCK.
	ErrLocked = errors.New("store: graph folder locked by another process")
	// ErrUnsafe: the graph folder, or a folder in it, is a symbolic link or
	// not a folder.
	ErrUnsafe = errors.New("store: graph folder is not a plain folder")
)

// wfile is a file open for writing.
type wfile interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// fsys is the file layer the store works through. Every name is a full
// path. Implementations never follow a symbolic link in the last element.
type fsys interface {
	// readFile reads a regular file of at most limit bytes and returns its
	// opened file identity and mode. A symbolic link, FIFO or other non-regular file is
	// errNotRegular (refused without blocking); a larger file is
	// errTooLarge, checked before reading and again while reading.
	readFile(name string, limit int64) ([]byte, fs.FileInfo, error)
	// createExcl creates a new file, mode 0600 before any byte is written.
	createExcl(name string) (wfile, error)
	// openAppend opens an existing regular file for appending.
	openAppend(name string) (wfile, error)
	rename(oldname, newname string) error
	link(oldname, newname string) error
	remove(name string) error
	truncate(name string, size int64) error
	mkdir(name string) error
	// chmod sets the mode of name itself: a symbolic link there is
	// errNotRegular, never followed.
	chmod(name string, mode fs.FileMode) error
	// tighten sets a regular file's mode to 0600 through a descriptor
	// opened without following a last-component link and matching expected,
	// the identity read during recovery. Nil or a different identity is
	// refused as errNotRegular. It changes nothing when name is a
	// symbolic link or not a regular file (errNotRegular), or when the file
	// has another name (errLinked): a hard link shares the mode with a
	// name that may lie outside the graph folder (R13C-A-2).
	tighten(name string, expected fs.FileInfo) error
	lstat(name string) (fs.FileInfo, error)
	// readDir lists a folder's entries sorted by name.
	readDir(name string) ([]fs.DirEntry, error)
	syncDir(name string) error
	// lock takes an exclusive, non-blocking lock on name (created 0600),
	// held until the returned Closer is closed; held elsewhere: ErrLocked.
	lock(name string) (io.Closer, error)
}

// osFS is the real file layer.
type osFS struct{}

func (osFS) readFile(name string, limit int64) ([]byte, fs.FileInfo, error) {
	f, err := openNoFollow(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fs.ErrNotExist
		}
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	if st.Size() > limit {
		return nil, nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		return nil, nil, errTooLarge
	}
	return b, st, nil
}

func (osFS) createExcl(name string) (wfile, error) {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, fileMode)
	if err != nil {
		return nil, err
	}
	// The umask may have narrowed the mode further; set it exactly before
	// any byte is written.
	if err := f.Chmod(fileMode); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return f, nil
}

func (osFS) openAppend(name string) (wfile, error) {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errNotRegular
	}
	return f, nil
}

func (osFS) rename(oldname, newname string) error { return os.Rename(oldname, newname) }
func (osFS) link(oldname, newname string) error   { return os.Link(oldname, newname) }
func (osFS) remove(name string) error             { return os.Remove(name) }
func (osFS) truncate(name string, size int64) error {
	// Open without following a link, then truncate the open file.
	f, err := os.OpenFile(name, os.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return errNotRegular
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
func (osFS) mkdir(name string) error                { return os.Mkdir(name, dirMode) }
func (osFS) lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }

// openNoFollow opens name for reading without following a symbolic link in
// the last element (errNotRegular) and without blocking on a FIFO. A
// socket, which open(2) refuses (EOPNOTSUPP on macOS, ENXIO on Linux), and
// a device with no driver behind it (ENXIO) are errNotRegular too, as the
// fsys contract says, so Open reads one at a previous copy's name as
// damage and opens past it, as it does a FIFO (R14R-code-1). Before, a
// socket at state.prev.json stopped Open with a bare errno.
func openNoFollow(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil && notRegularOpen(err) {
		return nil, errNotRegular
	}
	return f, err
}

// notRegularOpen reports whether openNoFollow's open(2) refused a name for
// what is there: a symbolic link (ELOOP; EMLINK on FreeBSD), a socket
// (EOPNOTSUPP on macOS, ENXIO on Linux) or a device with no driver
// (ENXIO).
func notRegularOpen(err error) bool {
	for _, e := range []syscall.Errno{syscall.ELOOP, syscall.EMLINK, syscall.EOPNOTSUPP, syscall.ENXIO} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// chmod works through a descriptor (fchmod), never os.Chmod, which follows
// a symbolic link (R13C-A-2).
func (osFS) chmod(name string, mode fs.FileMode) error {
	f, err := openNoFollow(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Chmod(mode)
}

func (osFS) tighten(name string, expected fs.FileInfo) error {
	f, err := openNoFollow(name)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errNotRegular
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || uint64(sys.Nlink) != 1 {
		return errLinked
	}
	// The identity comes from the descriptor used during recovery, not a
	// second path lookup. A replaced parent may resolve outside the store;
	// refuse that different inode before changing any mode.
	if expected == nil || !os.SameFile(expected, st) {
		return errNotRegular
	}
	return f.Chmod(fileMode)
}

func (osFS) readDir(name string) ([]fs.DirEntry, error) {
	es, err := os.ReadDir(name)
	if err != nil {
		return nil, err
	}
	sort.Slice(es, func(i, j int) bool { return es[i].Name() < es[j].Name() })
	return es, nil
}

func (osFS) syncDir(name string) error {
	d, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	// Some file systems cannot sync a folder; the rename is still atomic.
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}

func (osFS) lock(name string) (io.Closer, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, fileMode)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errNotRegular
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f, nil
}

// tmpName returns a fresh temporary file name in dir.
func tmpName(dir string) string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
	return filepath.Join(dir, tmpPrefix+hex.EncodeToString(b[:]))
}

// writeTemp writes data to a new temporary file in dir (0600 before any
// byte, written, synced, closed) and returns its name. On error nothing is
// left behind.
func writeTemp(f fsys, dir string, data []byte) (string, error) {
	tmp := tmpName(dir)
	w, err := f.createExcl(tmp)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		_ = f.remove(tmp)
		return "", err
	}
	if err := w.Sync(); err != nil {
		_ = w.Close()
		_ = f.remove(tmp)
		return "", err
	}
	if err := w.Close(); err != nil {
		_ = f.remove(tmp)
		return "", err
	}
	return tmp, nil
}

// writeAtomic replaces name with data so that name exists, whole, at every
// step (SECU-10, CONS-13): a temporary file in the same folder is written
// and synced; when prev is set and name exists, a hard link of the current
// file is made under a second temporary name and renamed onto prev (so prev
// is always whole too); then one rename puts the new file over name, and the
// folder is synced. This is the store's own copy of the vault's steps plus
// the .prev link; the kit stays untouched.
func writeAtomic(f fsys, name, prev string, data []byte) error {
	dir := filepath.Dir(name)
	tmp, err := writeTemp(f, dir, data)
	if err != nil {
		return err
	}
	if prev != "" {
		tmp2 := tmpName(dir)
		switch err := f.link(name, tmp2); {
		case err == nil:
			if err := f.rename(tmp2, prev); err != nil {
				_ = f.remove(tmp2)
				_ = f.remove(tmp)
				return err
			}
			// When prev already was a link of the current file (a crash
			// after this step last time), POSIX rename does nothing and
			// leaves tmp2; remove it.
			if err := f.remove(tmp2); err != nil && !errors.Is(err, fs.ErrNotExist) {
				_ = f.remove(tmp)
				return err
			}
		case errors.Is(err, fs.ErrNotExist):
			// First write: no current file to keep.
		default:
			_ = f.remove(tmp)
			return err
		}
	}
	if err := f.rename(tmp, name); err != nil {
		_ = f.remove(tmp)
		return err
	}
	return f.syncDir(dir)
}

// createOnce writes data under name only if name does not exist yet: the
// whole file is written to a temporary name first, then hard-linked into
// place (a link fails when the target exists, which is O_EXCL's guarantee
// without a window for a half-written file).
func createOnce(f fsys, name string, data []byte) error {
	dir := filepath.Dir(name)
	tmp, err := writeTemp(f, dir, data)
	if err != nil {
		return err
	}
	if err := f.link(tmp, name); err != nil {
		_ = f.remove(tmp)
		return err
	}
	if err := f.remove(tmp); err != nil {
		return err
	}
	return f.syncDir(dir)
}

// removeTemps removes leftover temporary files (regular files named with
// tmpPrefix) from dir and returns how many it removed.
func removeTemps(f fsys, dir string) (int, error) {
	es, err := f.readDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), tmpPrefix) || !e.Type().IsRegular() {
			continue
		}
		if err := f.remove(filepath.Join(dir, e.Name())); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// plainDir refuses a symbolic link or a non-folder at name (ErrUnsafe); it
// changes nothing.
func plainDir(f fsys, name string) error {
	st, err := f.lstat(name)
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
		return ErrUnsafe
	}
	return nil
}

// plainSubdirs refuses a sources/ or journal/ folder in the graph folder dir
// that is a symbolic link or not a folder (ErrUnsafe), before anything is
// listed, read, removed or written through it; a missing one is fine. Open
// and Rekey call it first (A1K-STO-5). It changes nothing.
func plainSubdirs(f fsys, dir string) error {
	for _, d := range []string{dirSources, dirJournal} {
		if err := plainDir(f, filepath.Join(dir, d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ensureDir makes sure name is a plain folder with mode 0700: it creates a
// missing one, refuses a symbolic link or a non-folder (ErrUnsafe), and
// tightens group or other bits. It reports whether it tightened the mode.
func ensureDir(f fsys, name string) (bool, error) {
	st, err := f.lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		if err := f.mkdir(name); err != nil {
			return false, err
		}
		return false, f.chmod(name, dirMode)
	}
	if err != nil {
		return false, err
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
		return false, ErrUnsafe
	}
	if st.Mode().Perm()&0o077 != 0 {
		return true, f.chmod(name, dirMode)
	}
	return false, nil
}

// ioError is a file-layer error with its path and text removed: Error()
// names only the failing call's errno (design 8: errors carry codes, never
// input values or paths). Unwrap keeps errors.Is working.
type ioError struct{ err error }

func (e *ioError) Error() string {
	switch {
	case errors.Is(e.err, fs.ErrNotExist):
		return "store: file error: not found"
	case errors.Is(e.err, fs.ErrExist):
		return "store: file error: exists"
	case errors.Is(e.err, fs.ErrPermission):
		return "store: file error: permission"
	}
	var errno syscall.Errno
	if errors.As(e.err, &errno) {
		return "store: file error: errno " + strconv.Itoa(int(errno))
	}
	return "store: file error"
}

func (e *ioError) Unwrap() error { return e.err }

// scrub returns err unchanged when it is one of the store's or the core's
// code-only errors, and wraps anything else (file-layer errors that name a
// path) in an ioError.
func scrub(err error) error {
	if err == nil {
		return nil
	}
	var ie *ioError
	if errors.As(err, &ie) {
		return err
	}
	var pe *fs.PathError
	var le *os.LinkError
	var se *os.SyscallError
	if errors.As(err, &pe) || errors.As(err, &le) || errors.As(err, &se) {
		return &ioError{err}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return &ioError{err}
	}
	return err
}
