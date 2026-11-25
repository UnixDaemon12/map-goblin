package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"syscall"

	"github.com/UnixDaemon12/atlas/internal/server"
)

// geteuid is os.Geteuid; a test stands in for another user.
var geteuid = os.Geteuid

// maxSetupCodeFile is the most the setup code file is read: one code and a
// line break.
const maxSetupCodeFile = 256

// setupCodeRE is what a setup code looks like: auth.Token's URL-safe
// base64, without padding.
var setupCodeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// runSetupCode prints the one-time setup code that a running Atlas keeps in
// setup-code in its data folder (ATLAS_DATA_DIR, with serve's default), for
// the first sign-in. It must run as root or as the file's owner (Atlas's
// user), refuses a file its group or other users could reach, and writes
// the code to standard output only: never to a log. A note on standard
// error says the code works only while Atlas runs (a file left by an Atlas
// killed without its clean stop holds a dead code).
func runSetupCode(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: atlas setup-code   (prints the one-time setup code from setup-code in ATLAS_DATA_DIR; run it as Atlas's user or root)")
		return 2
	}
	dir, err := dataDir(getenv)
	if err != nil {
		printErr(stderr, nil, err)
		return 1
	}
	code, err := readSetupCode(server.SetupCodePath(dir))
	if err != nil {
		printErr(stderr, nil, err)
		return 1
	}
	fmt.Fprintln(stdout, code)
	fmt.Fprintln(stderr, "atlas: this setup code works only while Atlas runs; a stopped Atlas no longer accepts it, and the next start writes a new one")
	return 0
}

// readSetupCode reads and checks the setup code file. Its errors never
// hold the file's text.
func readSetupCode(path string) (string, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("there is no setup code at %s: setup is closed (an admin password is set), or Atlas is not running. Check that ATLAS_DATA_DIR names Atlas's data folder", path)
	case errors.Is(err, fs.ErrPermission):
		return "", fmt.Errorf("cannot read %s; run this as Atlas's user or as root", path)
	case err != nil:
		return "", fmt.Errorf("cannot read %s", path)
	case !fi.Mode().IsRegular():
		return "", fmt.Errorf("%s is not a regular file; Atlas writes a plain file there", path)
	}
	uid, ok := fileOwner(fi)
	if !ok {
		return "", errors.New("cannot tell who owns the setup code file on this system")
	}
	if euid := geteuid(); euid != 0 && euid != uid {
		return "", fmt.Errorf("%s belongs to another user; run this as that user (Atlas's) or as root", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%s is open to other users (mode %04o), so its code may be known; Atlas writes it 0600. Remove it and restart Atlas for a new code", path, perm)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("cannot read %s", path)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(fi, st) {
		return "", fmt.Errorf("%s changed while it was read; try again", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSetupCodeFile+1))
	if err != nil {
		return "", fmt.Errorf("cannot read %s", path)
	}
	code, rest, _ := strings.Cut(string(b), "\n")
	if len(b) > maxSetupCodeFile || rest != "" || !setupCodeRE.MatchString(code) {
		return "", fmt.Errorf("%s does not hold a setup code; remove it and restart Atlas for a new one", path)
	}
	return code, nil
}
