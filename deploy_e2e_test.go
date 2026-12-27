//go:build e2e

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runOnce starts the binary expecting it to refuse, and returns what it said.
func runOnce(t *testing.T, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary(t), args...)
	cmd.Env = append(cmd.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("xlate kept running with %v %v", env, args)
	}
	if err == nil {
		t.Fatalf("xlate exited cleanly with %v %v", env, args)
	}
	return string(out)
}

func TestMisconfiguredFirstStartIsRefused(t *testing.T) {
	env := exampleEnv(t)
	dir := t.TempDir()
	files := []string{"-listen", "127.0.0.1:0", "-state", filepath.Join(dir, "s.json"), "-audit", filepath.Join(dir, "t.jsonl")}

	out := runOnce(t, []string{"XLATE_ADMIN_TOKEN=" + env["XLATE_ADMIN_TOKEN"]}, files...)
	if !strings.Contains(out, "placeholder") {
		t.Errorf("example admin token: %s", out)
	}
	own := append([]string{"-admin-token", adminTok}, files...)
	out = runOnce(t, nil, append(own, "-alert-webhook", "ops.example/hooks/secret-path")...)
	if !strings.Contains(out, "-alert-webhook") || strings.Contains(out, "secret-path") {
		t.Errorf("webhook without a scheme: %s", out)
	}
	out = runOnce(t, []string{"XLATE_ALERT_SECRET=" + env["XLATE_ALERT_SECRET"]},
		append(own, "-alert-webhook", "https://ops.example/hook")...)
	if !strings.Contains(out, "placeholder") {
		t.Errorf("example alert secret: %s", out)
	}
	for _, size := range []string{"1023", "1073741825", "9223372036854775807"} {
		if out = runOnce(t, nil, append(own, "-max-body", size)...); !strings.Contains(out, "-max-body") {
			t.Errorf("-max-body %s: %s", size, out)
		}
	}
	for _, notAFile := range []string{dir, os.DevNull} {
		if out = runOnce(t, nil, append(own, "-audit", notAFile)...); !strings.Contains(out, "is not a regular file") {
			t.Errorf("-audit %s: %s", notAFile, out)
		}
	}
	missing := filepath.Join(dir, "missing.pem")
	out = runOnce(t, nil, append(own, "-tls-cert", missing, "-tls-key", missing)...)
	if !strings.Contains(out, "tls:") {
		t.Errorf("missing certificate: %s", out)
	}
	// A supervisor retries for ever, so a refused start must not leave a
	// record each time.
	if _, err := os.Stat(filepath.Join(dir, "t.jsonl")); !os.IsNotExist(err) {
		t.Errorf("a refused start touched the audit trail (stat: %v)", err)
	}
}

// Starting a second copy by hand is an easy mistake. It must fail without
// touching the running instance's trail.
func TestSecondInstanceLeavesTheTrailAlone(t *testing.T) {
	in := start(t)
	mkAccount(t, in, map[string]any{"id": "x"})
	out := runOnce(t, nil, "-listen", strings.TrimPrefix(in.base, "http://"),
		"-state", in.statePath, "-audit", in.auditPath, "-admin-token", adminTok)
	if !strings.Contains(out, "listen") {
		t.Errorf("want a listen error, got %s", out)
	}
	// A record shorter than the server.start the second copy used to write:
	// whatever of that is left after it no longer parses.
	if st, _, b := do(t, "POST", in.base+"/api/admin/accounts/x/tripwire/reset", adminTok, nil, nil); st != 200 {
		t.Fatalf("reset: %d %s", st, b)
	}
	b, err := exec.Command(binary(t), "-verify-audit", in.auditPath).CombinedOutput()
	if err != nil {
		t.Errorf("the trail no longer verifies: %s", b)
	}
}

// The same mistake on another port. The second copy used to start, save its own
// idea of the accounts over the first one's and write into its trail.
func TestSecondInstanceOnAnotherPortIsRefused(t *testing.T) {
	in := start(t)
	mkAccount(t, in, map[string]any{"id": "x"})
	other := func(name string) string { return filepath.Join(in.dir, name) }
	for name, files := range map[string][2]string{
		"both files":     {in.statePath, in.auditPath},
		"only the state": {in.statePath, other("other.jsonl")},
		"only the trail": {other("other.json"), in.auditPath},
	} {
		out := runOnce(t, nil, "-listen", "127.0.0.1:0", "-state", files[0], "-audit", files[1], "-admin-token", adminTok)
		if !strings.Contains(out, "is in use by another xlate") {
			t.Errorf("%s in common: %s", name, out)
		}
	}
	mkAccount(t, in, map[string]any{"id": "y"})
	if b, err := exec.Command(binary(t), "-verify-audit", in.auditPath).CombinedOutput(); err != nil {
		t.Errorf("the trail no longer verifies: %s", b)
	}

	// Killed, not stopped: the next start needs no cleaning up first.
	in.stop()
	again := start(t, "-state", in.statePath, "-audit", in.auditPath)
	if st, _, b := do(t, "GET", again.base+"/healthz", "", nil, nil); st != 200 || decode(t, b)["accounts"].(json.Number).String() != "2" {
		t.Errorf("after a kill and a start: %d %s", st, b)
	}
}

// net/http writes what a destination sent out of turn to the process log, which
// is the journal or docker logs. Whether that is stopped can only be seen on the
// binary, because main is where it is done.
func TestNoPayloadInTheRealProcessLog(t *testing.T) {
	in := start(t)
	for id, answer := range map[string]string{
		"empty": brokenAnswers["a 204 with a body"],
		"short": brokenAnswers["a length that is short"],
	} {
		acct := mkAccount(t, in, map[string]any{"id": id, "b": map[string]any{"target_url": rawDest(t, answer)}})
		do(t, "POST", in.base+"/t/"+id+"/a2b", inboundToken(acct, "a"), `{"x":1}`, nil)
	}
	waitFor(t, "net/http to report the bytes that were left over", func() bool {
		return strings.Count(in.log.String(), "idle HTTP channel") == 2
	})
	if out := in.log.String(); strings.Contains(out, "REVIEW") {
		t.Errorf("payload in the process log:\n%s", out)
	}
}
