//go:build !unix

package server

// noFollow is not available off Unix; there the open file's own check
// (a regular file) stands alone.
const noFollow = 0
