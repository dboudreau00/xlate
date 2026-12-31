package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Defects found by following the documented first deploy to the letter and
// then running the gateway the way an operator would.

// exampleEnv reads the values deploy/xlate.env.example ships with, so the
// tests below fail if the example is reworded into something xlate accepts.
func exampleEnv(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("deploy", "xlate.env.example"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			out[k] = v
		}
	}
	return out
}

func TestExampleCredentialsAreRefused(t *testing.T) {
	env := exampleEnv(t)
	tok, secret := env["XLATE_ADMIN_TOKEN"], env["XLATE_ALERT_SECRET"]
	if tok == "" || secret == "" {
		t.Fatalf("the example no longer sets both values: %v", env)
	}
	if err := checkAdminToken(tok); err == nil {
		t.Error("the published admin token was accepted")
	} else if strings.Contains(err.Error(), tok) {
		t.Error("the error echoes the token")
	}
	if err := checkWebhook("https://ops.example/hook", secret); err == nil {
		t.Error("the published alert secret was accepted")
	}
}

func TestCheckWebhook(t *testing.T) {
	for _, ok := range []string{"https://ops.example/hook", "http://127.0.0.1:9000/x?key=1"} {
		if err := checkWebhook(ok, "a-secret-of-my-own"); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"ops.example/hook", "ops.example:443/hook", "ftp://ops.example/", "https:///hook", "://x"} {
		err := checkWebhook(bad, "")
		if err == nil {
			t.Errorf("%q was accepted", bad)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("the error echoes the URL: %v", err)
		}
	}
}

// A save that fails is the server's fault and has to be findable. It used to
// be a 400 quoting a path on the host, with nothing in the log.
func TestStateWriteFailureIsAServerError(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, map[string]any{"id": "kept"})
	blockWrites(t, srv.store)
	logs := captureLog(t)

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/admin/accounts", map[string]any{"id": "ghost"}},
		{"PUT", "/api/admin/accounts/kept", map[string]any{"name": "changed"}},
		{"DELETE", "/api/admin/accounts/kept", nil},
		{"POST", "/api/admin/accounts/kept/rotate", map[string]any{"side": "a", "kind": "inbound"}},
		{"POST", "/api/admin/accounts/kept/discover", map[string]any{"minutes": 5}},
	} {
		r := admin(t, ts, c.method, c.path, c.body)
		if r.status != 500 || r.json(t)["code"] != "internal" {
			t.Errorf("%s %s: want 500 internal, got %d %s", c.method, c.path, r.status, r.body)
		}
		if strings.Contains(string(r.body), "state.json") {
			t.Errorf("%s %s: the response names a path on the host: %s", c.method, c.path, r.body)
		}
	}
	if n := strings.Count(logs.String(), "STATE WRITE FAILED"); n != 5 {
		t.Errorf("want 5 log lines, got %d:\n%s", n, logs.String())
	}
	if a, ok := srv.store.Get("kept"); !ok || a.Name != "kept" || a.DiscoverUntil != nil {
		t.Errorf("a failed save changed the account: %+v", a)
	}
}

// Opening discovery used to write back the whole account as loaded a moment
// before, so a token rotated in between was live again.
func TestDiscoverKeepsAConcurrentRotation(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, map[string]any{"id": "x"})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					admin(t, ts, "POST", "/api/admin/accounts/x/discover", map[string]any{"minutes": 5})
				}
			}
		}()
	}
	undone := 0
	for i := 0; i < 40; i++ {
		tok, err := srv.store.Rotate("x", "a", "inbound")
		if err != nil {
			t.Error(err)
			break
		}
		time.Sleep(3 * time.Millisecond)
		if a, _ := srv.store.Get("x"); a.A.InboundToken != tok {
			undone++
		}
	}
	close(stop)
	wg.Wait()
	if undone > 0 {
		t.Errorf("%d of 40 rotations were undone", undone)
	}
}

// The window has its own route, which audits it. Saving an account document
// loaded earlier must neither close it nor open it again.
func TestSavingAnAccountLeavesTheDiscoveryWindowAlone(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	future := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
	active := func() bool {
		a, _ := srv.store.Get("x")
		return a.discovering()
	}

	mustCreate(t, ts, map[string]any{"id": "x", "discover_until": future})
	if active() {
		t.Error("creating an account opened a window that no record mentions")
	}
	discoverOn(t, ts, "x", 60)
	if r := admin(t, ts, "PUT", "/api/admin/accounts/x", map[string]any{"name": "loaded before Start"}); r.status != 200 {
		t.Fatalf("PUT: %d %s", r.status, r.body)
	}
	if !active() {
		t.Error("saving closed the window")
	}
	admin(t, ts, "POST", "/api/admin/accounts/x/discover", map[string]any{"minutes": 0})
	admin(t, ts, "PUT", "/api/admin/accounts/x", map[string]any{"name": "loaded before Stop", "discover_until": future})
	if active() {
		t.Error("saving opened the window again")
	}
}

func TestDiscoveryOffersOnlyPathsAMapCanReach(t *testing.T) {
	long := strings.Repeat("k", maxDiscoverKeyLen+1)
	payload := map[string]any{
		"plain": "v", "a.b": "v", " padded": "v", long: "v",
		"dotted.parent": map[string]any{"child": "v"},
		"nested":        map[string]any{"child": "v"},
	}
	s := NewSchemaStore()
	s.Observe("x", AtoB, payload)
	got := map[string]bool{}
	for _, f := range s.Report("x", AtoB).Fields {
		if f.Mappable {
			got[f.Path] = true
			if _, ok := getPath(payload, f.Path); !ok || validateDotPath(f.Path) != nil {
				t.Errorf("%q is offered but no row can reach it", f.Path)
			}
		}
	}
	if len(got) != 2 || !got["plain"] || !got["nested.child"] {
		t.Errorf("want plain and nested.child, got %v", got)
	}
}

// A last line that is whole but lost its newline used to be joined by the next
// record, and the chain never verified again.
func TestAuditFinishesALineWithoutItsNewline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trail.jsonl")
	write := func(events ...string) {
		t.Helper()
		a, err := OpenAudit(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if err := a.Emit("system", e, nil); err != nil {
				t.Fatal(err)
			}
		}
		_ = a.Close()
	}
	write("server.start", "ingest.ok")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.TrimRight(b, "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write("server.start", "server.stop")

	var out strings.Builder
	if err := VerifyAudit(p, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "4 records") {
		t.Errorf("want 4 records, got %s", out.String())
	}
}

func TestVerifyRefusesWhatTheHashDoesNotCover(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trail.jsonl")
	a, err := OpenAudit(p)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Emit("admin", "account.delete", map[string]any{"account": "x"})
	_ = a.Emit("system", "server.stop", nil)
	_ = a.Close()
	b, _ := os.ReadFile(p)
	if err := VerifyAudit(p, io.Discard); err != nil {
		t.Fatalf("untouched trail: %v", err)
	}
	for name, edit := range map[string][2]string{
		"text after a record":   {"\"}\n{\"seq\":2", "\"} approved\n{\"seq\":2"},
		"a second value":        {"\"}\n{\"seq\":2", "\"}{}\n{\"seq\":2"},
		"a field xlate has not": {`"actor":"admin"`, `"actor":"admin","note":"approved"`},
	} {
		e := strings.Replace(string(b), edit[0], edit[1], 1)
		if e == string(b) {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if err := os.WriteFile(p, []byte(e), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyAudit(p, io.Discard); err == nil {
			t.Errorf("%s: still verifies", name)
		}
	}
}

func TestForwardedForMustBeAnAddress(t *testing.T) {
	s := &Server{trustProxy: true}
	for xff, want := range map[string]string{
		"198.51.100.7":             "198.51.100.7",
		" 198.51.100.7 , 10.0.0.1": "198.51.100.7",
		"198.51.100.7:51234":       "198.51.100.7",
		"2001:DB8::1":              "2001:db8::1",
		"[2001:db8::1]:443":        "2001:db8::1",
		"fe80::1%free-text":        "fe80::1",
		"unknown":                  "203.0.113.9",
		", 10.0.0.1":               "203.0.113.9",
		"<script>":                 "203.0.113.9",
	} {
		r := httptest.NewRequest("POST", "/t/x/a2b", nil)
		r.RemoteAddr = "203.0.113.9:4242"
		r.Header.Set("X-Forwarded-For", xff)
		if got := s.clientIP(r); got != want {
			t.Errorf("%q: want %s, got %q", xff, want, got)
		}
	}
}

// Hostile input: this runs before authentication, and a record too long to
// read back kept xlate from ever starting again on that trail.
func TestAdvHugeForwardedForCannotBrickTheTrail(t *testing.T) {
	var trail string
	ts := newAPI(t, func(s *Server) { s.trustProxy, trail = true, s.audit.f.Name() })
	mustCreate(t, ts, map[string]any{"id": "x"})
	r := call(t, ts, "POST", "/t/x/a2b", "wrong-token-entirely", `{}`,
		map[string]string{"X-Forwarded-For": strings.Repeat("<", 400_000)})
	if r.status != 401 {
		t.Fatalf("want 401, got %d", r.status)
	}
	a, err := OpenAudit(trail)
	if err != nil {
		t.Fatalf("the trail can no longer be opened: %v", err)
	}
	_ = a.Close()
}

// Once the destination has the request, an answer that cannot be relayed must
// still leave a record: the destination may well have acted on it.
func TestUnusableAnswersAreOnTheTrail(t *testing.T) {
	raw := func(answer string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Read(make([]byte, 4096))
				_, _ = io.WriteString(c, answer)
				time.Sleep(50 * time.Millisecond)
				c.Close()
			}
		}()
		return "http://" + ln.Addr().String()
	}
	const head = "Content-Type: application/json\r\nContent-Length: "
	for name, c := range map[string]struct {
		answer, code, kind string
		status             int
	}{
		"cut":        {"HTTP/1.1 200 OK\r\n" + head + "1000\r\n\r\n{\"partial\":", "upstream_read", "read", 502},
		"oversize":   {"HTTP/1.1 200 OK\r\n" + head + "3000\r\n\r\n" + strings.Repeat("x", 3000), "upstream_oversize", "oversize", 502},
		"odd-status": {"HTTP/1.1 042 Odd\r\n" + head + "2\r\n\r\n{}", "upstream_failed", "status", 502},
		// A refusal arrived with its status, whatever became of its body. As a 502
		// it read like a reason to try again.
		"refusal cut":      {"HTTP/1.1 422 No\r\nRetry-After: 30\r\n" + head + "1000\r\n\r\n{\"partial\":", "upstream_read", "read", 422},
		"refusal oversize": {"HTTP/1.1 503 Busy\r\nRetry-After: 30\r\n" + head + "3000\r\n\r\n" + strings.Repeat("x", 3000), "upstream_oversize", "oversize", 503},
	} {
		t.Run(name, func(t *testing.T) {
			var trail string
			var srv *Server
			ts := newAPI(t, func(s *Server) { srv, s.maxBody, trail = s, 2048, s.audit.f.Name() })
			acct := mustCreate(t, ts, map[string]any{"id": "x", "b": map[string]any{"target_url": raw(c.answer)}})
			r := call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{"k":1}`)
			if r.status != c.status || r.json(t)["code"] != c.code {
				t.Errorf("want %d %s, got %d %s", c.status, c.code, r.status, r.body)
			}
			if got := r.hdr.Get("Retry-After"); (got == "30") != (c.status != 502) {
				t.Errorf("Retry-After: got %q", got)
			}
			if e := srv.logs.List("x", 1)[0]; e.Status != c.status || e.Err != r.json(t)["error"] {
				t.Errorf("the activity log says %d %q, the caller was told %s", e.Status, e.Err, r.body)
			}
			b, _ := os.ReadFile(trail)
			if !strings.Contains(string(b), `"event":"ingest.error"`) || !strings.Contains(string(b), fmt.Sprintf("%q:%q", "kind", c.kind)) {
				t.Errorf("no ingest.error with kind %s on the trail:\n%s", c.kind, b)
			}
			if strings.Contains(string(b), "server.panic") {
				t.Error("the answer panicked the handler")
			}
		})
	}
}

// Every account talks to one host, and net/http keeps two idle connections per
// host by default, so concurrent traffic reconnected on nearly every request.
// Then a cap of 100 across all hosts did the same to several busy ones: what
// went idle past it was closed, and the next burst had to dial again.
func TestUpstreamConnectionsAreReused(t *testing.T) {
	for name, tc := range map[string]struct{ hosts, workers, each, bursts int }{
		"one destination":      {hosts: 1, workers: 16, each: 20, bursts: 1},
		"several destinations": {hosts: 4, workers: 40, each: 3, bursts: 10},
	} {
		t.Run(name, func(t *testing.T) {
			var opened atomic.Int64
			ts := newAPI(t)
			toks := make([]string, tc.hosts)
			for h := range toks {
				up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					time.Sleep(2 * time.Millisecond)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{}`)
				}))
				up.Config.ConnState = func(_ net.Conn, st http.ConnState) {
					if st == http.StateNew {
						opened.Add(1)
					}
				}
				up.Start()
				defer up.Close()
				toks[h] = sideToken(mustCreate(t, ts, map[string]any{"id": fmt.Sprintf("x%d", h), "b": map[string]any{"target_url": up.URL}}), "a")
			}

			// One pooled client: the callers' own connections are not the subject.
			callers := tc.hosts * tc.workers
			hc := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: callers}}
			defer hc.CloseIdleConnections()
			send := func(h int) error {
				r, err := http.NewRequest("POST", fmt.Sprintf("%s/t/x%d/a2b", ts.URL, h), strings.NewReader(`{"k":1}`))
				if err != nil {
					return err
				}
				r.Header.Set("Authorization", "Bearer "+toks[h])
				resp, err := hc.Do(r)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 {
					return fmt.Errorf("got %d %s", resp.StatusCode, b)
				}
				return nil
			}
			for b := 0; b < tc.bursts; b++ {
				var wg sync.WaitGroup
				for i := 0; i < callers; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for j := 0; j < tc.each; j++ {
							if err := send(i % tc.hosts); err != nil {
								t.Error(err)
							}
						}
					}()
				}
				wg.Wait()
			}
			if n := opened.Load(); n > int64(2*callers) {
				t.Errorf("%d bursts of %d callers to %d destinations opened %d connections", tc.bursts, callers, tc.hosts, n)
			}
		})
	}
}
