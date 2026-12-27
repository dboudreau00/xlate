package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// errLockHeld says that another process has the lock.
var errLockHeld = errors.New("in use by another xlate")

// heldLocks keeps the locked files open for the life of the process. The
// garbage collector closes a file nothing refers to, and the lock goes with it.
var heldLocks []*os.File

// claimFiles makes this process the only xlate on its state file and on its
// trail. Two of them undo each other's account changes and write over each
// other's records, and the port keeps them apart only when it is the same one.
//
// It comes before either file is read: what was read without the lock may be
// out of date by the time the lock is there.
func claimFiles(statePath, auditPath string) error {
	// The first save would make this directory. The lock needs it now.
	_ = os.MkdirAll(filepath.Dir(followLinks(statePath)), 0o700)
	if err := claim(statePath); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if auditPath == "" {
		return nil
	}
	if err := claim(auditPath); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// claim locks path+".lock". The lock is not on the file itself, because every
// save puts a new state file in place of the old one, which would keep the
// lock, and because on some network file systems a locked trail could not be
// read by anyone else. The system drops the lock when the process ends, however
// it ends. The empty file stays: if it were removed, two processes could each
// lock a file of that name.
//
// Only a lock somebody holds stops xlate. Where there can be none, in a
// directory it may not write to or on a file system without locks, it says so
// and goes on.
func claim(path string) error {
	path = followLinks(path) // one file, one lock, whatever name it goes by
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		err = lockFile(f)
		// Windows lets go of the lock of a killed process only after a moment,
		// and whoever kills one often starts the next at once.
		for tries := 0; errors.Is(err, errLockHeld) && tries < 10; tries++ {
			time.Sleep(100 * time.Millisecond)
			err = lockFile(f)
		}
		if err == nil {
			heldLocks = append(heldLocks, f)
			return nil
		}
		_ = f.Close()
	}
	if errors.Is(err, errLockHeld) {
		return fmt.Errorf("%s is %w", path, err)
	}
	log.Printf("WARNING: %s could not be locked, so a second xlate on it would go unnoticed and damage it: %v", path, err)
	return nil
}
