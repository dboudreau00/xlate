package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Each protection here could be taken out with every other test still passing.
// That is how they were found: by taking them out, one at a time.

// The console runs its own script and nothing else. The hash has to be that of the
// script as a browser sees it, or the console is dead.
func TestConsolePolicyFitsThePage(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.adminHTML, s.adminCSP = adminHTML, consoleCSP(adminHTML) })
	r := call(t, ts, "GET", "/admin/", "", nil)
	page := string(r.body)
	if strings.Count(page, "<script") != 1 || strings.Count(page, "</script") != 1 {
		t.Fatal("the policy covers one <script> without attributes; the page has something else")
	}
	script := page[strings.Index(page, "<script>")+len("<script>") : strings.Index(page, "</script>")]
	sum := sha256.Sum256([]byte(strings.ReplaceAll(script, "\r\n", "\n")))
	csp := r.hdr.Get("Content-Security-Policy")
	if want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "';"; !strings.Contains(csp, want) {
		t.Errorf("want %s in %s", want, csp)
	}
	if m := regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=|javascript:`).FindString(page); m != "" {
		t.Errorf("the policy forbids inline handlers, and the page has one: %s", m)
	}
	// A checkout on Windows may have other line ends. The browser hashes the same.
	if consoleCSP(bytes.ReplaceAll(adminHTML, []byte("\n"), []byte("\r\n"))) != csp {
		t.Error("the policy depends on how the file was checked out")
	}
}

func TestActivityLogSaysHowManyItHolds(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.logs = NewRing(7) })
	if r := admin(t, ts, "GET", "/api/admin/logs", nil); fmt.Sprint(r.json(t)["size"]) != "7" {
		t.Errorf("got %s", r.body)
	}
}
