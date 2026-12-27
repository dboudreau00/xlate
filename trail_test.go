package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What a start does with a trail that is not as xlate left it. A crash can cut
// the last record short, and that is repaired. Anything else is evidence.

// trailWith writes a trail of two good records with tail after them, and returns
// its path and those two lines.
func trailWith(t *testing.T, tail string) (path, good string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "trail.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Emit("system", "server.start", nil)
	_ = a.Emit("system", "ingest.ok", nil)
	_ = a.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, tail...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, string(b)
}

func TestAStartKeepsEveryCompleteLine(t *testing.T) {
	zeros := strings.Repeat("\x00", maxAuditLine+100)
	for name, tc := range map[string]struct {
		tail string // after two good records
		kept string // of the tail
		line string // the first line the verifier has to point at, "" for none
	}{
		"nothing":                     {"", "", ""},
		"blank lines":                 {"\n  \n", "\n  \n", ""},
		"a torn record":               {`{"seq":3,"time":"cut-off-he`, "", ""},
		"zeros without an end":        {zeros, "", ""},
		"a changed line":              {"{\"seq\":3,\"edited\n", "{\"seq\":3,\"edited\n", "line 3"},
		"a line over 4 KB":            {`{"evidence":"` + strings.Repeat("e", 5000) + "\n", `{"evidence":"` + strings.Repeat("e", 5000) + "\n", "line 3"},
		"garbage, then a torn record": {"garbage\n{\"seq\":3,\"ti", "garbage\n", "line 3"},
		"two bad lines":               {"one\ntwo\n", "one\ntwo\n", "line 3"},
		// What is left when something truncates the file under a running xlate.
		"a gap of zeros over 1 MB": {zeros + `{"seq":9,"hash":"x"}` + "\n", zeros + `{"seq":9,"hash":"x"}` + "\n", "line 3"},
	} {
		t.Run(name, func(t *testing.T) {
			p, good := trailWith(t, tc.tail)
			logs := captureLog(t)
			a, err := OpenAudit(p)
			if err != nil {
				t.Fatalf("does not start: %v", err)
			}
			if err := a.Emit("system", "server.start", nil); err != nil {
				t.Fatal(err)
			}
			_ = a.Close()
			b, _ := os.ReadFile(p)
			rest, ok := strings.CutPrefix(string(b), good+tc.kept)
			if !ok {
				t.Fatalf("lines are gone: %d bytes became %d", len(good)+len(tc.tail), len(b))
			}
			// The new record is a line of its own and goes on where the last good
			// one ended.
			if !strings.HasPrefix(rest, `{"seq":3,`) || strings.Count(rest, "\n") != 1 {
				t.Errorf("after them comes %.80q", rest)
			}
			err = VerifyAudit(p, io.Discard)
			if (err == nil) != (tc.line == "") || err != nil && !strings.HasPrefix(err.Error(), tc.line+": unparseable record") {
				t.Errorf("the verifier says %v, want it to point at %q", err, tc.line)
			}
			warned := strings.Count(logs.String(), "does not verify")
			if want := strings.Count(tc.line, "line"); warned != want {
				t.Errorf("%d warnings at the start, want %d:\n%s", warned, want, logs.String())
			}
			if torn := len(tc.tail) - len(tc.kept); torn > 0 && !strings.Contains(logs.String(), "removed a torn last line of "+itoa(torn)+" bytes") {
				t.Errorf("no word about the %d bytes that were removed:\n%s", torn, logs.String())
			}
		})
	}
}

// The verifier has to survive the same files, and to tell a crash from tampering.
func TestTheVerifierOnDamagedTrails(t *testing.T) {
	for tail, want := range map[string]string{
		`{"seq":3,"ti`:                                  "line 3: final record is torn",
		strings.Repeat("\x00", maxAuditLine+100):        "line 3: final record is torn",
		strings.Repeat("\x00", maxAuditLine+100) + "\n": "line 3: unparseable record",
		"{}\n": "line 3 (seq 0): chain break",
		"\n\n": "",
		strings.Repeat(" ", maxAuditLine-1) + "\nnot it\n":    "line 4: unparseable record",
		strings.Repeat("\x00", 3*maxAuditLine) + "\n{\"a\":1": "line 3: unparseable record",
	} {
		p, _ := trailWith(t, tail)
		err := VerifyAudit(p, io.Discard)
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), want)) {
			t.Errorf("%.20q (%d bytes): got %v, want %q", tail, len(tail), err, want)
		}
	}
	// A last record that lost only its newline is whole.
	p, good := trailWith(t, "")
	if err := os.WriteFile(p, bytes.TrimRight([]byte(good), "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAudit(p, io.Discard); err != nil {
		t.Errorf("without its last newline: %v", err)
	}
}

func TestATrailHasToBeAFile(t *testing.T) {
	dir := t.TempDir()
	for path, ok := range map[string]bool{"": true, filepath.Join(dir, "new.jsonl"): true, dir: false, os.DevNull: false} {
		if err := checkAuditPath(path); (err == nil) != ok {
			t.Errorf("-audit %q: %v", path, err)
		} else if err != nil && !strings.Contains(err.Error(), `-audit ""`) {
			t.Errorf("-audit %q: does not say how to go without: %v", path, err)
		}
	}
}
