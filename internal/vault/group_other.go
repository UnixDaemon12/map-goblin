//go:build !unix

package vault

import "io/fs"

// fileGroup is unknown off Unix, so the group check does not apply there.
func fileGroup(fs.FileInfo) (int, bool) { return 0, false }

// fileLinks is unknown off Unix, so the hard-link check does not apply
// there.
func fileLinks(fs.FileInfo) (uint64, bool) { return 0, false }
