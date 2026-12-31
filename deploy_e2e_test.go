//go:build e2e

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

// A word that is no flag ended the flags. What came after it was dropped, and
// xlate ran without the state file, the trail and the token it had been given.
func TestWhatIsNotReadIsRefused(t *testing.T) {
	binary(t) // built from this directory
	dir := t.TempDir()
	t.Chdir(dir) // where the default files would go
	state := filepath.Join(dir, "s.json")
	for _, c := range []struct {
		want string
		args []string
	}{
		{"argument 4 is not a flag", []string{"-listen", "127.0.0.1:0", "-trust-proxy", "true", "-state", state}},
		{"argument 5 is not a flag", []string{"-state", state, "-alert-secret", "half-of", "a-secret", "-listen", "127.0.0.1:0"}},
		{"argument 3 is not a flag", []string{"-verify-audit", filepath.Join(dir, "a.jsonl"), "a-secret"}},
		// What `-verify-audit "$FILE"` is with no FILE.
		{"-verify-audit needs the path", []string{"-listen", "127.0.0.1:0", "-state", state, "-verify-audit", ""}},
	} {
		out := runOnce(t, []string{"XLATE_ADMIN_TOKEN=" + adminTok}, c.args...)
		if !strings.Contains(out, c.want) || strings.Contains(out, "a-secret") {
			t.Errorf("%v: %s", c.args, out)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("a start that was refused left files: %v", left)
	}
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

// Alerts nobody can check are better than none, so it starts, and says so.
func TestAnUnsignedWebhookIsWarnedAbout(t *testing.T) {
	t.Setenv("XLATE_ALERT_SECRET", "")
	hook := []string{"-alert-webhook", "https://ops.example/hook"}
	if in := start(t, hook...); !strings.Contains(in.log.String(), "WARNING: alert webhook is unsigned") {
		t.Errorf("no warning:\n%s", in.log.String())
	}
	if in := start(t, append(hook, "-alert-secret", "test-alert-secret-0001")...); strings.Contains(in.log.String(), "unsigned") {
		t.Errorf("a warning with a secret set:\n%s", in.log.String())
	}
}

// Where egress needs a proxy, a gateway that ignores it delivers nothing.
func TestForwardsGoThroughTheConfiguredProxy(t *testing.T) {
	proxy := newUpstream()
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	in := start(t)
	// The name resolves nowhere, so an answer can only have come from the proxy.
	acct := mkAccount(t, in, map[string]any{"id": "x", "b": map[string]any{"target_url": "http://dest.invalid/hook"},
		"map": []map[string]any{{"a": "id", "b": "ref"}}})
	st, _, b := do(t, "POST", in.base+"/t/x/a2b", inboundToken(acct, "a"), map[string]any{"id": "1"}, nil)
	got, hdr, _ := proxy.got()
	if st != 200 || got["ref"] != "1" || !strings.HasPrefix(hdr.Get("User-Agent"), "xlate/") {
		t.Errorf("got %d %s, the proxy saw %v %v", st, b, got, hdr)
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

func TestTrustProxyReachesTheServer(t *testing.T) {
	for _, flag := range []bool{true, false} {
		var extra []string
		want := "127.0.0.1"
		if flag {
			extra, want = []string{"-trust-proxy"}, "198.51.100.7"
		}
		in := start(t, extra...)
		mkAccount(t, in, map[string]any{"id": "x"})
		do(t, "POST", in.base+"/t/x/a2b", "wrong", `{}`, map[string]string{"X-Forwarded-For": "198.51.100.7"})
		b, _ := os.ReadFile(in.auditPath)
		_, denied, _ := strings.Cut(string(b), `"event":"ingest.denied"`)
		if !strings.Contains(denied, `"ip":"`+want+`"`) {
			t.Errorf("-trust-proxy %v: want %s on the trail:\n%s", flag, want, denied)
		}
	}
}

// A stop lets requests finish, then alerts, then writes down what was held back.
// Its own record is the last one. Each is tried with nothing else to wait for,
// or the wait for one would hide that nobody waits for the other.
func TestAStopFinishesWhatIsUnderWay(t *testing.T) {
	if isWindows() {
		t.Skip("there is no SIGTERM to send")
	}
	stopped := func(t *testing.T, in *instance, want ...string) {
		t.Helper()
		if err := in.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		in.stopped = true
		if err := in.cmd.Wait(); err != nil {
			t.Errorf("exit: %v\n%s", err, in.log.String())
		}
		b, err := os.ReadFile(in.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		stop := strings.Index(string(b), `"event":"server.stop"`)
		for _, what := range want {
			if i := strings.Index(string(b), what); i < 0 || i > stop {
				t.Errorf("%s is not on the trail before server.stop:\n%s", what, b)
			}
		}
		if out, err := exec.Command(binary(t), "-verify-audit", in.auditPath).CombinedOutput(); err != nil {
			t.Errorf("verify: %s", out)
		}
	}
	arrived := make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		time.Sleep(2 * time.Second)
		answerJSON(w, `{"late":true}`)
	}))
	defer slow.Close()

	t.Run("a request", func(t *testing.T) {
		in := start(t)
		acct := mkAccount(t, in, map[string]any{"id": "slow", "timeout_sec": 240, "b": map[string]any{"target_url": slow.URL}})
		answer := make(chan string, 1)
		go func() {
			defer close(answer) // do gives up when the connection breaks
			st, _, b := do(t, "POST", in.base+"/t/slow/a2b", inboundToken(acct, "a"), `{}`, nil)
			answer <- itoa(st) + " " + string(b)
		}()
		<-arrived
		stopped(t, in, `"event":"ingest.ok"`)
		if got := <-answer; got != `200 {"late":true}` {
			t.Errorf("the request under way got %s", got)
		}
		if !strings.Contains(in.log.String(), "draining up to 4m5s") {
			t.Errorf("the slowest account may take 240 seconds:\n%s", in.log.String())
		}
	})
	t.Run("a request that takes too long", func(t *testing.T) {
		stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			arrived <- struct{}{}
			<-r.Context().Done()
		}))
		defer stuck.Close()
		in := start(t)
		acct := mkAccount(t, in, map[string]any{"id": "x", "timeout_sec": 60, "b": map[string]any{"target_url": stuck.URL}})
		answer := make(chan string, 1)
		go func() {
			defer close(answer)
			st, _, b := do(t, "POST", in.base+"/t/x/a2b", inboundToken(acct, "a"), `{}`, nil)
			answer <- itoa(st) + " " + string(b)
		}()
		<-arrived
		// It has 60 seconds. The stop knows only of the 15 every account has now.
		if st, _, b := do(t, "DELETE", in.base+"/api/admin/accounts/x", adminTok, nil, nil); st != 204 {
			t.Fatalf("delete: %d %s", st, b)
		}
		go func() { // whoever is impatient sends the signal again
			time.Sleep(2 * time.Second)
			_ = in.cmd.Process.Signal(syscall.SIGTERM)
		}()
		begin := time.Now()
		stopped(t, in, `"kind":"stopped"`)
		if took := time.Since(begin); took < 20*time.Second || took > 25*time.Second {
			t.Errorf("the stop took %s, want the window of 20s and a moment", took)
		}
		if got := <-answer; !strings.HasPrefix(got, "502 ") {
			t.Errorf("the request that was cut got %s", got)
		}
	})
	t.Run("an alert, and denials that were held back", func(t *testing.T) {
		in := start(t, "-trip-threshold", "0", "-alert-webhook", slow.URL)
		mkAccount(t, in, map[string]any{"id": "attacked"})
		for range 3 {
			do(t, "GET", in.base+"/api/admin/accounts", "wrong", nil, nil)
		}
		do(t, "POST", in.base+"/t/attacked/a2b", "wrong", `{}`, nil)
		<-arrived
		stopped(t, in, `"event":"alert.sent"`, `"suppressed":2`)
	})
}
