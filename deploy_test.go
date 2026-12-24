package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
