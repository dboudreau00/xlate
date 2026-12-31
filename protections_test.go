package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Each protection here could be taken out with every other test still passing.
// That is how they were found: by taking them out, one at a time.

// deadlineRecorder is a ResponseWriter that notes, in order, when the write
// deadline was set or lifted and how much each Write carried. Whether every
// write is covered can then be checked without a socket or a clock.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	events  []string
	armed   bool
	bare    int // writes with no fresh deadline
	largest int
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.armed = !t.IsZero()
	d.events = append(d.events, map[bool]string{true: "arm", false: "lift"}[d.armed])
	return nil
}

func (d *deadlineRecorder) Write(b []byte) (int, error) {
	if !d.armed {
		d.bare++
	}
	d.armed = false // one deadline covers one piece
	d.largest = max(d.largest, len(b))
	d.events = append(d.events, "write")
	return d.ResponseRecorder.Write(b)
}

// Some answers never pass through pacedWriter: the mux's own redirects and a
// bare 204. The deadline set when the request came in is all they have.
func TestEveryAnswerHasAWriteDeadline(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, map[string]any{"id": "x"})
	for name, tc := range map[string]struct {
		method, path string
		status       int
	}{
		"the redirect to the console": {"GET", "/", http.StatusFound},
		"the mux cleaning a path":     {"GET", "//" + strings.Repeat("a", 60_000), 0},
		"a 204 without a body":        {"DELETE", "/api/admin/accounts/x", http.StatusNoContent},
	} {
		r := httptest.NewRequest(tc.method, "http://x/", nil)
		r.URL.Path = tc.path
		r.Header.Set("Authorization", "Bearer "+testAdminToken)
		d := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		srv.routes().ServeHTTP(d, r)
		if tc.status != 0 && d.Code != tc.status {
			t.Fatalf("%s: got %d", name, d.Code)
		}
		if len(d.events) == 0 || d.events[0] != "arm" || d.bare > 0 {
			t.Errorf("%s (%d): written without a deadline: %v", name, d.Code, d.events)
		}
	}
}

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
	lf := bytes.ReplaceAll(adminHTML, []byte("\r\n"), []byte("\n"))
	if consoleCSP(lf) != csp || consoleCSP(bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))) != csp {
		t.Error("the policy depends on how the file was checked out")
	}
}

func TestActivityLogSaysHowManyItHolds(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.logs = NewRing(7) })
	if r := admin(t, ts, "GET", "/api/admin/logs", nil); fmt.Sprint(r.json(t)["size"]) != "7" {
		t.Errorf("got %s", r.body)
	}
}

// A JSON answer can be megabytes (the account list), so it goes out in pieces
// as the console page does, each with a deadline of its own.
func TestJSONAnswersArePaced(t *testing.T) {
	d := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	want := strings.Repeat("x", 5*writePiece)
	writeJSON(d, http.StatusOK, want)
	if d.largest > writePiece || d.bare > 0 {
		t.Errorf("largest write %d bytes (at most %d), %d writes without a deadline", d.largest, writePiece, d.bare)
	}
	var got string
	if err := json.Unmarshal(d.Body.Bytes(), &got); err != nil || got != want {
		t.Errorf("the body did not arrive whole: %d bytes, %v", d.Body.Len(), err)
	}
}

// Which records are on disk before Emit returns, and which rely on the OS.
func TestWhichAuditRecordsAreSynced(t *testing.T) {
	a := openGroupAudit(t)
	var syncs atomic.Int32
	a.syncFn = func() error { syncs.Add(1); return nil }
	for event, want := range map[string]int32{
		"server.start": 1, "account.update": 1, "account.rotate": 1, "tripwire.trip": 1, "alert.failed": 1,
		"ingest.denied": 1, "ingest.blocked": 1, "admin.denied": 1, "admin.access": 1,
		"ingest.ok": 0, "ingest.error": 0, "ingest.limited": 0,
	} {
		syncs.Store(0)
		if err := a.Emit("system", event, nil); err != nil {
			t.Fatal(err)
		}
		if got := syncs.Load(); got != want {
			t.Errorf("%s: %d fsyncs, want %d", event, got, want)
		}
	}
}

// A record written while an fsync runs is not covered by it: the fsync may
// have passed that part of the file already. It needs one of its own.
func TestAuditRecordWrittenDuringAnFsyncGetsItsOwn(t *testing.T) {
	a := openGroupAudit(t)
	var syncs atomic.Int32
	entered, release := blockSyncs(t, a, func() { syncs.Add(1) })
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- a.Emit("system", "account.update", nil) }()
	<-entered
	go func() { second <- a.Emit("system", "account.update", nil) }()
	waitFor(t, "the second record", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.seq == 2
	})
	release()
	if err := <-first; err != nil {
		t.Error(err)
	}
	if err := <-second; err != nil {
		t.Error(err)
	}
	if n := syncs.Load(); n != 2 {
		t.Errorf("%d fsyncs, want 2: the second record was called durable by one that began before it was written", n)
	}
}

// The state file is replaced, never rewritten in place: a crash in the middle
// of a save would otherwise leave half a file with every credential in it.
func TestStateFileIsReplacedNotRewritten(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(asInput(Account{ID: "x"})); err != nil {
		t.Fatal(err)
	}
	// A second name for the file as it is now. A rename leaves it alone.
	was := s.path + ".was"
	if err := os.Link(s.path, was); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	before, _ := os.ReadFile(was)
	if _, err := s.SetEnabled("x", true); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(was)
	if err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(s.path); string(now) == string(before) {
		t.Fatal("setup: the save changed nothing")
	}
	if string(after) != string(before) {
		t.Error("the save wrote into the existing file")
	}
}

func TestPersistFailureRollsBackSetEnabled(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(asInput(Account{ID: "x", Enabled: true})); err != nil {
		t.Fatal(err)
	}
	blockWrites(t, s)
	if _, err := s.SetEnabled("x", false); err == nil {
		t.Fatal("SetEnabled should have failed")
	}
	if a, _ := s.Get("x"); !a.Enabled {
		t.Error("a freeze that was not saved is live in memory")
	}
}

// Both clocks are UTC wherever the host is. CI runs in UTC, so nothing else
// would notice a conversion that has gone missing.
func TestHostTimeZoneDoesNotMatter(t *testing.T) {
	was := time.Local
	time.Local = time.FixedZone("test", 5*3600+1800)
	t.Cleanup(func() { time.Local = was })

	for _, tc := range []struct{ format, value string }{{epochSec, "1709283600"}, {epochMS, "1709283600000"}} {
		tr := &Transform{Kind: "date", AFormat: tc.format, BFormat: "rfc3339"}
		if v, err := tr.apply(json.Number(tc.value), AtoB); err != nil || v != "2024-03-01T09:00:00Z" {
			t.Errorf("%s: got %v (%v)", tc.format, v, err)
		}
	}
	s := NewStats()
	s.Record(LogEntry{Account: "a", AccountKnown: true, Direction: "a2b", Status: 200, Time: time.Now().UTC()})
	var charted uint64
	for _, p := range s.Snapshot().Series {
		charted += p.Total
	}
	if charted != 1 {
		t.Errorf("the chart shows %d requests, want 1", charted)
	}
}

func TestDateEpochMustBeWhole(t *testing.T) {
	tr := &Transform{Kind: "date", AFormat: epochSec, BFormat: "rfc3339"}
	if v, err := tr.apply(json.Number("1709283600.9"), AtoB); err == nil {
		t.Errorf("a fraction was dropped without a word: %v", v)
	}
}

func TestDeletedAccountLeavesNoLockBehind(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.trip = NewTripwire(0, time.Minute, time.Hour, "lock") })
	mustCreate(t, ts, map[string]any{"id": "x"})
	call(t, ts, "POST", "/t/x/a2b", wrongToken, `{}`)
	admin(t, ts, "DELETE", "/api/admin/accounts/x", nil)
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	if r := call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{}`); r.json(t)["code"] != "no_target" {
		t.Errorf("the new account inherited the old one's lock: %d %s", r.status, r.body)
	}
}

// A stop gives up on an alert only after both attempts had their full time.
func TestDrainCoversBothAttemptsAtAnAlert(t *testing.T) {
	if need := 2*NewAlerter("https://hook.example/x", "", nil).client.Timeout + alertPause; alertDrain < need {
		t.Errorf("a stop waits %v for an alert, which can take %v", alertDrain, need)
	}
}

func TestDrainCoversTheSlowestAccount(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(asInput(Account{ID: "slow", TimeoutSec: 240})); err != nil {
		t.Fatal(err)
	}
	if got := s.MaxTimeout(); got != 240*time.Second {
		t.Errorf("shutdown would wait %v for an account that may take 240s", got)
	}
}

func TestAdminBodyCapIsItsOwnRefusal(t *testing.T) {
	ts := newAPI(t)
	r := admin(t, ts, "POST", "/api/admin/accounts", `{"id":"a","name":"`+strings.Repeat("x", maxAdminBody)+`"}`)
	if r.status != 400 || !strings.Contains(string(r.body), fmt.Sprintf("exceeds %d bytes", maxAdminBody)) {
		t.Errorf("want the size refusal, got %d %.200s", r.status, r.body)
	}
}

func TestAnswerOfExactlyMaxBodyIsRelayed(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 2048))
	}))
	defer up.Close()
	ts := newAPI(t, func(s *Server) { s.maxBody = 2048 })
	acct := mustCreate(t, ts, map[string]any{"id": "x", "b": map[string]any{"target_url": up.URL}})
	if r := call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{}`); r.status != 200 || len(r.body) != 2048 {
		t.Errorf("got %d with %d bytes", r.status, len(r.body))
	}
}
