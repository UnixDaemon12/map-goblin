//go:build darwin || linux

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// The terminal settings calls hand the kernel a pointer to a Termios value
// that Go owns for the whole call, as golang.org/x/term does; the standard
// library has no other way to switch echo off. Reviewed for Semgrep's
// use-of-unsafe-block.

func termios(fd uintptr) (syscall.Termios, error) {
	var t syscall.Termios
	// nosemgrep: go.lang.security.audit.unsafe.use-of-unsafe-block
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGetTermios, uintptr(unsafe.Pointer(&t))); e != 0 {
		return t, e
	}
	return t, nil
}

func setTermios(fd uintptr, t *syscall.Termios) error {
	// nosemgrep: go.lang.security.audit.unsafe.use-of-unsafe-block
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSetTermios, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

// isTerminal reports whether f is a terminal. /dev/null is a character
// device too, but only a terminal answers the terminal settings call.
func isTerminal(f *os.File) bool {
	_, err := termios(f.Fd())
	return err == nil
}

// echoOff turns off echo on the terminal f, directly (the container image
// has no stty), and returns the call that turns it back on.
func echoOff(f *os.File) (restore func() error, err error) {
	fd := f.Fd()
	old, err := termios(fd)
	if err != nil {
		return nil, err
	}
	t := old
	t.Lflag &^= syscall.ECHO
	t.Lflag |= syscall.ICANON | syscall.ISIG
	t.Iflag |= syscall.ICRNL
	if err := setTermios(fd, &t); err != nil {
		return nil, err
	}
	return func() error { return setTermios(fd, &old) }, nil
}
