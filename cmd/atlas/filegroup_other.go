//go:build !unix

package main

import "io/fs"

// fileGroup is unknown off Unix.
func fileGroup(fs.FileInfo) (int, bool) { return 0, false }

// fileOwner is unknown off Unix, so atlas setup-code refuses there.
func fileOwner(fs.FileInfo) (int, bool) { return 0, false }

// noFollow is not available off Unix; the Lstat check stands alone there.
const noFollow = 0
