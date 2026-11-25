//go:build !linux

package server

// openFDs is not reported where the OS has no /proc/self/fd.
func openFDs() (int, bool) { return 0, false }
