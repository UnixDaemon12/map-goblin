// Command atlas finds what runs where in a homelab and maps what depends on
// what. It is one binary with subcommands:
//
//	atlas serve
//	atlas passwd
//	atlas setup-code
//	atlas healthcheck
//	atlas pve-preview
//	atlas docker-preview
//	atlas docker-ssh-key
//	atlas version
//	atlas help
//
// Configuration comes from the environment, never from flags, so secrets do
// not appear in process listings: ATLAS_LISTEN, ATLAS_DATA_DIR,
// ATLAS_MASTER_KEY_FILE, ATLAS_READ_TOKEN (or ATLAS_READ_TOKEN_FILE) and the
// other ATLAS_* settings in docs/configuration.md.
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unicode"

	"github.com/UnixDaemon12/atlas/internal/redact"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

const usage = `usage: atlas <command>

commands:
  serve         web UI, /metrics and /healthz
                (ATLAS_LISTEN, default 127.0.0.1:8485)
  passwd        set the web UI admin password
  setup-code    print the one-time setup code for the first sign-in, kept
                in setup-code in ATLAS_DATA_DIR (never in the log; a new
                one replaces it 60 minutes after it was written, and it
                works only while Atlas runs); run it as Atlas's user or
                root
  healthcheck   ask the running server's /healthz (for container health
                checks)
  pve-preview   read one Proxmox node's QEMU guests with a dedicated
                read-only API token and print the Map preview (local
                and private; nothing is saved or sent anywhere else)
  docker-preview list one Docker host's containers, read-only, with
                --source ssh (a locked-down key), proxy (a read-only
                socket proxy, which must pass a write-refusal check
                first) or exporter (the Map Goblin Docker exporter), and
                print the preview (local and private, like pve-preview)
  docker-ssh-key write a new key for --source ssh to --out FILE (never
                replacing a file) and print its authorized_keys line,
                which lets the key run only the container listing
  version       print Atlas's version
  help          show this message

Settings come from ATLAS_* environment variables, never from flags (see
docs/configuration.md). ATLAS_LOG_LEVEL is off, error, warning (or warn),
info, debug or trace. ATLAS_MASTER_KEY_FILE is refused when other users, or
a group Atlas is not in, can read or write it, and when it is inside the
data folder; one only its owner and Atlas's group can reach (for example
0400, 0440 or 0640) is accepted.
`

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], getenv, stdout, stderr)
	case "passwd":
		return runPasswd(args[1:], getenv, os.Stdin, stdout, stderr)
	case "setup-code":
		return runSetupCode(args[1:], getenv, stdout, stderr)
	case "pve-preview":
		return runPVEPreview(args[1:], stdout, stderr)
	case "docker-preview":
		return runDockerPreview(args[1:], stdout, stderr)
	case "docker-ssh-key":
		return runDockerSSHKey(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "healthcheck":
		return runHealthcheck(getenv, stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "atlas: unknown command %q\n%s", clean(redact.Text(args[0])), usage)
	return 2
}

// clean replaces control and invisible format characters (bidi overrides,
// zero-width characters, line and paragraph separators) with "?", so text
// from argv cannot move the terminal's cursor or hide what it says. The
// joiners U+200C and U+200D stay.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return '?'
		case r == 0x2028 || r == 0x2029:
			return '?'
		case r == 0x200c || r == 0x200d:
			return r
		case unicode.Is(unicode.Cf, r):
			return '?'
		}
		return r
	}, s)
}

// maxSecretFile is the most a token or password file may hold. Tokens are
// short; a mistake such as /dev/zero must not fill memory.
const maxSecretFile = 8 << 10

var warnedFiles sync.Map // secret files already warned about

// credentialPath resolves NAME_FILE's value: an absolute path as it is, or
// a name without a folder (read_token) in systemd's credentials folder
// ($CREDENTIALS_DIRECTORY), where the Linux service's encrypted credentials
// are decrypted for it alone. A relative path is refused. It also returns
// how messages may name the file: the path when something is there
// (os.Lstat finds it: a file, a folder, a link, even a broken one), or
// else, and for a credential, words that name the setting: "which does not
// exist" when os.Lstat finds nothing, "which cannot be reached" when it
// cannot look (a loop of links; a folder Atlas may not search is refused
// before that, below). No message
// ever holds a value that could be the secret pasted in by mistake in
// place of a path: a key or token can start with "/" too (base64 does, 1
// time in 64), and only a path that exists is surely a path.
//
// A full path under /proc/ or /dev/fd/, as written or once its "//", "."
// and ".." parts are read, is refused (R6CHK-1): Atlas never needs one, and
// such a path (/proc/self/root/..., /proc/self/cwd/..., /dev/fd/3) leads to
// a file by a way install.sh's path checks cannot follow, the other
// secret's file among them. So is one that gets there once its links are
// followed as the kernel follows them (R8CHK-5, resolvesUnderProcOrFd):
// /dev/stdin (a link to /proc/self/fd/0 on Linux, to fd/0 on macOS), a
// link to /proc or /dev/fd, or <folder>/l/../dev/fd/0 with l a link to
// /usr, which the kernel reads as /dev/fd/0. checkSecretRoles would still
// see that file by os.SameFile; this refuses the spelling itself. Only
// links are followed, and each step is judged by its text, so a way there
// that is no link (a mount, other letters where case is ignored) is not
// seen (resolvesUnderProcOrFd).
//
// A full path whose way cannot be checked is refused too (new/R9CHK-2):
// when a part of it cannot be looked at for a reason other than that it
// is not there or that the part before it is no folder. One in a folder
// Atlas may not search "cannot be reached" (Atlas could not open it
// either); any other, such as a path that, once its links are followed,
// is longer than the system lets one path be, "cannot be checked": the
// kernel can still open such a path by its short spelling, and the way it
// takes is not known.
func credentialPath(getenv func(string) string, name, value string) (path, shown string, err error) {
	if strings.HasPrefix(value, "/") {
		under, werr := resolvesUnderProcOrFd(value)
		if underProcOrFd(value) || under {
			return "", "", fmt.Errorf("%s_FILE names a path under /proc/ or /dev/fd/ (as written, or once its links and \"..\" parts are followed), which Atlas never reads a secret through: such a path can lead to any file, the other secret's among them; name the file by its own path (its value is not shown, since it could be the secret)", name)
		}
		switch {
		case errors.Is(werr, fs.ErrPermission):
			return "", "", fmt.Errorf("the file %s_FILE names cannot be reached: Atlas may not look at a folder on its way, so it cannot check where the path leads (its value is not shown, since it could be the secret)", name)
		case werr != nil:
			return "", "", fmt.Errorf("the path %s_FILE names cannot be checked: a part of it cannot be looked at (for example, once its links are followed it is longer than the system lets one path be), so Atlas cannot tell where it leads (its value is not shown, since it could be the secret)", name)
		}
		switch _, err := os.Lstat(value); {
		case err == nil:
			return value, value, nil
		case errors.Is(err, fs.ErrNotExist):
			return value, "the file " + name + "_FILE names, which does not exist", nil
		default:
			return value, "the file " + name + "_FILE names, which cannot be reached", nil
		}
	}
	if strings.ContainsRune(value, '/') {
		return "", "", fmt.Errorf("%s_FILE must be an absolute path (one that starts with /) or the name of a systemd credential; its value is not shown, since it could be the secret itself", name)
	}
	dir := getenv("CREDENTIALS_DIRECTORY")
	if dir == "" || value == "." || value == ".." {
		return "", "", fmt.Errorf("%s_FILE names no folder, and there is no systemd credentials folder: it must be an absolute path to the file that holds the value, not the value itself (its value is not shown, since it could be the secret)", name)
	}
	return filepath.Join(dir, value), "the systemd credential " + name + "_FILE names", nil
}

// underProcOrFd reports whether a full path starts with /proc/ or /dev/fd/,
// as written or cleaned ("//proc/...", "/./proc/...", "/dev//fd/3").
func underProcOrFd(value string) bool {
	for _, p := range []string{value, filepath.ToSlash(filepath.Clean(value))} {
		if strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/dev/fd/") {
			return true
		}
	}
	return false
}

// resolvesUnderProcOrFd reports whether a full path, followed as the
// kernel follows it, reaches something under /proc/ or /dev/fd/ on the
// way (R8CHK-5). It reads the path a part at a time from "/": a link is
// read and its target followed in its place (from "/" when the target is
// a full path, else from the link's folder), and ".." goes up from the
// folder reached so far, after the links before it, never from the text.
// Each step is checked, not only the end: /proc/self/root/etc leads back
// to /etc, and a link through /proc/self/fd/0 to a terminal ends in
// /dev/pts, so the result of filepath.EvalSymlinks alone would not show
// the way taken. A part that is not there ends the walk, and the rest is
// read as written (a key file Atlas makes does not exist yet), and so
// does a part after one that is no folder (opening it fails). Past 255
// links the walk stops too; opening such a path fails anyway.
//
// Any other error from lstat or readlink ends the walk with that error,
// and credentialPath refuses the path (new/R9CHK-2): the walk keeps the
// folder reached as one full path, so once links make that longer than
// the system takes (PATH_MAX: 1024 bytes on macOS, 4096 on Linux) lstat
// fails, while the kernel, which follows the path a part at a time,
// still opens it, to /dev/stdin or into /proc as well as anywhere else.
// Before, such an error ended the walk as a part that is not there does,
// and the rest was read as written. A folder Atlas may not search ends
// it the same way (Atlas could not open the file either).
//
// Each step is checked by its text, as underProcOrFd does: a way to /proc
// or /dev/fd that is no link is not seen. That is a second mount of procfs
// or of the folder, and on a file system that ignores case (macOS's by
// default; not a Linux root) other letters, such as /Dev/fd/0 (R9R-3).
// At start checkSecretRoles still refuses such a path when it leads to
// the other secret, by os.SameFile.
func resolvesUnderProcOrFd(value string) (bool, error) {
	return walksUnderProcOrFd(value, os.Lstat, os.Readlink)
}

// walksUnderProcOrFd is resolvesUnderProcOrFd with the file system's
// lstat and readlink given, so a test can walk a made-up tree (R9R-8:
// /proc/self/root, which leads back out of /proc, exists on Linux only).
// It reports whether a step is under /proc/ or /dev/fd/, or else the
// error that kept it from checking the path to its end.
func walksUnderProcOrFd(value string, lstat func(string) (fs.FileInfo, error), readlink func(string) (string, error)) (bool, error) {
	at, todo := "/", strings.Split(value, "/")
	for links := 0; len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		next := filepath.Join(at, part)
		if underProcOrFd(next) {
			return true, nil
		}
		fi, err := lstat(next)
		if err == nil && fi.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		var target string
		if err == nil {
			target, err = readlink(next)
			links++
		}
		switch {
		case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
			return false, err
		case err != nil || links > 255:
			return underProcOrFd(filepath.Join(append([]string{next}, todo...)...)), nil
		}
		if strings.HasPrefix(target, "/") {
			at = "/"
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return false, nil
}

// secret reads NAME, or the file named by NAME_FILE (Docker and Kubernetes
// secrets). The file must be a regular file, or a symlink to one, of at most
// 8 KiB; a byte order mark and the space around the value are dropped. A
// value with a line break inside is refused, and so is a file that holds
// nothing: a set NAME_FILE never quietly means "unset". A file other users
// can read is still used, with one warning through warn (the server's log,
// so ATLAS_LOG_LEVEL applies to it).
func secret(getenv func(string) string, name string, warn func(format string, args ...any)) (string, error) {
	return secretWithOpen(getenv, name, warn, os.OpenFile)
}

// secretWithOpen keeps the open boundary injectable for file-swap regression tests.
func secretWithOpen(getenv func(string) string, name string, warn func(string, ...any), open func(string, int, fs.FileMode) (*os.File, error)) (string, error) {
	path := getenv(name + "_FILE")
	if path == "" {
		v := getenv(name)
		if strings.ContainsAny(v, "\r\n") {
			return "", fmt.Errorf("%s holds a line break; it must be one line", name)
		}
		return v, nil
	}
	path, _, err := credentialPath(getenv, name, path)
	if err != nil {
		return "", err
	}
	// Symlinks remain supported for Kubernetes/systemd. Inspect the opened
	// descriptor, never a pre-open stat that a concurrent replacement invalidates.
	f, err := open(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s_FILE is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFile+1))
	if err != nil {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	if len(b) > maxSecretFile {
		return "", fmt.Errorf("%s_FILE is larger than 8 KiB; it should hold one value", name)
	}
	// Readable by everyone, or by a group that is not Atlas's own (a Linux
	// install gives the files to root and Atlas's group).
	perm := st.Mode().Perm()
	groupRead := perm&0o040 != 0
	if gid, ok := fileGroup(st); ok && gid == os.Getgid() {
		groupRead = false
	}
	// systemd decrypts credentials into a folder only this service can
	// open (0440 root with an ACL for the service), so its modes say nothing.
	if dir := getenv("CREDENTIALS_DIRECTORY"); dir != "" && strings.HasPrefix(path, filepath.Clean(dir)+string(filepath.Separator)) {
		perm, groupRead = 0, false
	}
	if perm&0o004 != 0 || groupRead {
		if _, seen := warnedFiles.LoadOrStore(name+"\x00"+path, true); !seen {
			warn("other users can read %s_FILE (mode %04o); make it readable by Atlas only, for example with chmod 0400", name, perm)
		}
	}
	v := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("%s_FILE holds more than one line; it must hold one value", name)
	}
	if v == "" {
		return "", fmt.Errorf("%s_FILE is empty; put the value in it, or unset %s_FILE", name, name)
	}
	return v, nil
}
