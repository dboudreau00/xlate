package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// releaseLocks drops the locks a test took, as the end of a process does.
func releaseLocks() {
	for _, f := range heldLocks {
		_ = f.Close()
	}
	heldLocks = nil
}

func TestTwoInstancesCannotShareAFile(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(releaseLocks) // before the directory goes, or Windows keeps it
	at := func(name string) string { return filepath.Join(dir, name) }
	state, trail := at("state.json"), at("trail.jsonl")
	if err := claimFiles(state, trail); err != nil {
		t.Fatalf("the first instance: %v", err)
	}

	// What a running instance does must not let go of the locks: a save puts a
	// new file in place of the old one, and the collector closes a file that is
	// no longer referred to.
	store, err := OpenStore(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(asInput(Account{ID: "kept"})); err != nil {
		t.Fatal(err)
	}
	audit, err := OpenAudit(trail)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	if err := audit.Emit("system", "server.start", nil); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.GC()

	for name, c := range map[string]struct{ state, trail, want string }{
		"both files":     {state, trail, "state: "},
		"only the state": {state, at("other.jsonl"), "state: "},
		"only the trail": {at("other.json"), trail, "audit: "},
		"no trail":       {state, "", "state: "},
	} {
		err := claimFiles(c.state, c.trail)
		if !errors.Is(err, errLockHeld) || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("a second instance with %s in common: want %q refused as in use, got %v", name, c.want, err)
		}
	}
	if err := claimFiles(at("third.json"), at("third.jsonl")); err != nil {
		t.Errorf("an instance with files of its own was refused: %v", err)
	}

	// Verifying and backing up go on beside a running instance.
	if err := VerifyAudit(trail, io.Discard); err != nil {
		t.Errorf("the trail of a running instance cannot be verified: %v", err)
	}
	for _, p := range []string{state, trail, state + ".lock", trail + ".lock"} {
		if _, err := os.ReadFile(p); err != nil {
			t.Errorf("a file of a running instance cannot be copied: %v", err)
		}
	}

	releaseLocks()
	if err := claimFiles(state, trail); err != nil {
		t.Errorf("the next start: %v", err)
	}
}

// The process that TestLocksEndWithTheirProcess kills.
func TestLockHolderProcess(t *testing.T) {
	dir := os.Getenv("XLATE_TEST_LOCK_DIR")
	if dir == "" {
		t.Skip("runs only as the child of TestLocksEndWithTheirProcess")
	}
	if err := claimFiles(filepath.Join(dir, "state.json"), filepath.Join(dir, "trail.jsonl")); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("holding\n")
	time.Sleep(time.Minute)
}

// Nothing is left to clean up after a crash, a kill or a power cut.
func TestLocksEndWithTheirProcess(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(releaseLocks) // before the directory goes, or Windows keeps it
	state, trail := filepath.Join(dir, "state.json"), filepath.Join(dir, "trail.jsonl")
	child := exec.Command(os.Args[0], "-test.run=^TestLockHolderProcess$")
	child.Env = append(os.Environ(), "XLATE_TEST_LOCK_DIR="+dir)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "holding\n" {
		t.Fatalf("the child did not take the locks: %q %v", line, err)
	}
	if err := claimFiles(state, trail); !errors.Is(err, errLockHeld) {
		t.Fatalf("another process has the files: want them refused as in use, got %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	// Windows does not promise that the lock is gone the moment the process is.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		err := claimFiles(state, trail)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still locked after the process was killed: %v", err)
		}
	}
}

// A place without locks is no reason to be down: xlate ran there before.
func TestNoLockIsAWarningNotARefusal(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(releaseLocks) // before the directory goes, or Windows keeps it
	state, trail := filepath.Join(dir, "state.json"), filepath.Join(dir, "trail.jsonl")
	// A directory by that name cannot be opened as a file on any system.
	if err := os.Mkdir(state+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	if err := claimFiles(state, trail); err != nil {
		t.Errorf("refused to start without a lock: %v", err)
	}
	if out := logs.String(); strings.Count(out, "WARNING") != 1 || !strings.Contains(out, state) {
		t.Errorf("want one warning that names the state file, got %q", out)
	}
}

// One file under two names is still one file.
func TestALinkedFileHasTheLockOfItsTarget(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(releaseLocks) // before the directory goes, or Windows keeps it
	real, link := filepath.Join(dir, "state.json"), filepath.Join(dir, "link.json")
	symlink(t, "state.json", link)
	if err := claimFiles(real, ""); err != nil {
		t.Fatal(err)
	}
	if err := claimFiles(link, ""); !errors.Is(err, errLockHeld) {
		t.Errorf("a second instance came in through a link: %v", err)
	}
}
