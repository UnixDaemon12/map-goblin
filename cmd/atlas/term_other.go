//go:build !darwin && !linux

package main

import (
	"errors"
	"os"
)

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func echoOff(*os.File) (func() error, error) {
	return nil, errors.New("not supported on this system")
}
