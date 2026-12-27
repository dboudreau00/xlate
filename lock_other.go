//go:build !(darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || windows)

package main

import (
	"errors"
	"os"
)

// lockFile has no lock to take on this system.
func lockFile(*os.File) error { return errors.ErrUnsupported }
