//go:build linux

package server

import "os"

// openFDs counts the entries of /proc/self/fd (the directory's own
// descriptor included, so the count is one high, consistently).
func openFDs() (int, bool) {
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	return len(es), true
}
