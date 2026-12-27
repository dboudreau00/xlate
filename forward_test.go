package main

import (
	"testing"
	"time"
)

// The forward and what comes back: how often a destination gets a message, what
// a broken or a hostile answer may cause, and how much work is done at once.

// waitFor polls, because what it waits for happens in another goroutine.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited 20s for %s", what)
		}
	}
}

// ---------------------------------------------------------------------------
// One message, one delivery
