package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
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
