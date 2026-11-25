package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/UnixDaemon12/atlas/internal/auth"
	"github.com/UnixDaemon12/atlas/internal/server"
)

// runPasswd sets the admin password. On a terminal it asks twice with echo
// off; otherwise it reads one line from standard input, so it can be piped
// from a secrets file, and install.sh --terminal, which reads the password
// itself as root, hands it over that way (so passwd, run as the atlas user,
// never holds the admin's terminal). It never prints or logs what it read.
// The password never appears in argv or the environment, and every error
// goes through the redactor with the password registered, so none can show
// it. Once the password is saved, setup has closed for good: a setup code
// file a stopped Atlas left in the data folder is removed (a running Atlas
// notices the password and removes its own).
func runPasswd(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runPasswdWithHash(args, getenv, stdin, stdout, stderr, auth.NewHash)
}

// newHash lets tests use the lowest accepted work factor without changing the production path.
func runPasswdWithHash(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer, newHash func(string) (auth.Hash, error)) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: atlas passwd   (reads the new password from the terminal or standard input)")
		return 2
	}
	sc := &scrubber{}
	fail := func(err error) int {
		printErr(stderr, sc, err)
		return 1
	}
	dir, err := dataDir(getenv)
	if err != nil {
		return fail(err)
	}
	var pw string
	if f, ok := stdin.(*os.File); ok && isTerminal(f) {
		pw, err = askTwice(f, stderr)
	} else {
		pw, err = readLine(stdin)
	}
	if err != nil {
		return fail(err)
	}
	sc.add(pw)
	h, err := newHash(pw)
	if err != nil {
		return fail(err)
	}
	if err := auth.SaveHash(dir, h); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "Admin password saved. Browsers that were signed in must sign in again.")
	if path := server.SetupCodePath(dir); removeSetupCode(path) != nil {
		printErr(stderr, sc, fmt.Errorf("the old setup code file %s could not be removed; it no longer works, but remove it by hand", path))
	}
	return 0
}

// removeSetupCode removes a setup code file; a missing one is fine.
func removeSetupCode(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func readLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, auth.MaxPasswordLen+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("cannot read the password")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// askTwice turns terminal echo off, asks for the password twice, and always
// turns echo back on.
func askTwice(tty *os.File, out io.Writer) (string, error) {
	restore, err := echoOff(tty)
	if err != nil {
		return "", errors.New("cannot turn off terminal echo; pipe the password in instead, for example: printf '%s\\n' \"$PW\" | atlas passwd")
	}
	// Ctrl-C (or a SIGTERM) would end the process before the deferred
	// call runs and leave the terminal without echo: catch it, turn echo
	// back on, then exit.
	stop := restoreOnSignal(func() { _ = restore(); fmt.Fprintln(out) }, os.Exit)
	defer func() {
		stop()
		_ = restore()
	}()
	r := bufio.NewReader(tty)
	ask := func(prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		line, err := r.ReadString('\n')
		fmt.Fprintln(out)
		if err != nil {
			return "", errors.New("cannot read the password")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	a, err := ask("New admin password (at least 12 characters): ")
	if err != nil {
		return "", err
	}
	b, err := ask("Same password again: ")
	if err != nil {
		return "", err
	}
	if a != b {
		return "", errors.New("the two passwords do not match")
	}
	return a, nil
}

// restoreOnSignal runs restore and then exit(130 for an interrupt, 143 for
// SIGTERM) if one of those signals arrives before stop is called.
func restoreOnSignal(restore func(), exit func(int)) (stop func()) {
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case sig := <-sigc:
			restore()
			code := 130
			if sig == syscall.SIGTERM {
				code = 143
			}
			exit(code)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sigc)
		close(done)
		<-finished
	}
}
