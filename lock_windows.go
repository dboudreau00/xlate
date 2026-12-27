package main

import (
	"os"
	"syscall"
	"unsafe"
)

// The syscall package has no LockFileEx.
var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

// lockFile takes an exclusive lock on f without waiting for it. It is a lock on
// one byte far past the end, so a backup program can still copy the file: a
// range that is locked cannot be read through another handle.
func lockFile(f *os.File) error {
	const (
		failImmediately = 0x1
		exclusive       = 0x2
		lockViolation   = syscall.Errno(33)
	)
	at := syscall.Overlapped{OffsetHigh: 1 << 30}
	ok, _, err := lockFileEx.Call(f.Fd(), failImmediately|exclusive, 0, 1, 0, uintptr(unsafe.Pointer(&at)))
	switch {
	case ok != 0:
		return nil
	case err == lockViolation:
		return errLockHeld
	}
	return err
}
