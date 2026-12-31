package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// newAPIWithTrail is newAPI plus the audit file path, so a test can
// assert on what a rejection actually wrote.
func newAPIWithTrail(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	trail := filepath.Join(dir, "audit.jsonl")

	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	audit, err := OpenAudit(trail)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewRing(200), testAdminToken, 2<<20, []byte("<html>admin</html>"))
	srv.audit = audit
	srv.trip = NewTripwire(5, 5*time.Minute, 15*time.Minute, "lock")

	ts := httptest.NewServer(srv.routes())
	t.Cleanup(func() {
		ts.Close()
		_ = audit.Close()
	})
	return ts, trail
}

func readTrail(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A rejected mutation must land on the trail naming the offending
// fields, so a client looping on a typo is visible server-side.
func TestRejectedMutationIsAudited(t *testing.T) {
	ts, trail := newAPIWithTrail(t)

	r := admin(t, ts, "POST", "/api/admin/accounts", `{"id":"acme","target_uri":"http://x/"}`)
	if r.status != 400 {
		t.Fatalf("want 400, got %d: %s", r.status, r.body)
	}

	got := readTrail(t, trail)
	if !strings.Contains(got, `"event":"account.rejected"`) {
		t.Fatalf("rejection was not audited:\n%s", got)
	}
	for _, want := range []string{`"reason":"unknown_field"`, `"target_uri"`, `"method":"POST"`} {
		if !strings.Contains(got, want) {
			t.Errorf("audit record missing %s:\n%s", want, got)
		}
	}
}

// Each change an admin makes leaves its own record, and only that one.
func TestEveryAdminChangeIsOnTheTrail(t *testing.T) {
	ts, trail := newAPIWithTrail(t)
	const acme = "/api/admin/accounts/acme"
	seen := 0
	for _, c := range []struct {
		method, path string
		body         any
		status       int
		event        string
	}{
		{"POST", "/api/admin/accounts", map[string]any{"id": "acme"}, 201, "account.create"},
		{"PUT", acme, map[string]any{"name": "Acme"}, 200, "account.update"},
		{"POST", acme + "/rotate", map[string]any{"side": "a", "kind": "inbound"}, 200, "account.rotate"},
		{"POST", acme + "/discover", map[string]any{"minutes": 5}, 200, "account.discover"},
		{"DELETE", acme + "/discover", nil, 200, "account.discover_reset"},
		{"POST", acme + "/discover", map[string]any{"minutes": 0}, 200, "account.discover"},
		{"POST", acme + "/tripwire/reset", nil, 200, "tripwire.reset"},
		{"DELETE", acme, nil, 204, "account.delete"},
	} {
		if r := admin(t, ts, c.method, c.path, c.body); r.status != c.status {
			t.Fatalf("%s %s: got %d: %s", c.method, c.path, r.status, r.body)
		}
		var got []string
		for _, line := range strings.Split(strings.TrimSpace(readTrail(t, trail)), "\n") {
			// That the token was used is on the trail too, once per address.
			if rec := mtJSON(t, line).(map[string]any); rec["event"] != "admin.access" {
				got = append(got, fmt.Sprint(rec["actor"], " ", rec["event"], " ", rec["detail"].(map[string]any)["account"]))
			}
		}
		if want := "admin " + c.event + " acme"; len(got) != seen+1 || got[seen] != want {
			t.Errorf("%s %s: new on the trail is %q, want %q", c.method, c.path, got[seen:], want)
		}
		seen = len(got)
	}
}

// A panic answers 500 and nothing else, so the trail is where its cause is.
func TestAPanicIsOnTheTrail(t *testing.T) {
	var srv *Server
	newAPI(t, func(s *Server) { srv = s })
	logs := captureLog(t)
	w := httptest.NewRecorder()
	srv.recovered(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("the cause") })).
		ServeHTTP(w, httptest.NewRequest("PUT", "/t/acme/a2b", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "the cause") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
	if !strings.Contains(logs.String(), "panic serving PUT /t/acme/a2b: the cause") {
		t.Errorf("not in the log: %s", logs.String())
	}
	recs := mtTrail(t, srv, "server.panic")
	if len(recs) != 1 || recs[0]["method"] != "PUT" || recs[0]["path"] != "/t/acme/a2b" || recs[0]["panic"] != "the cause" {
		t.Errorf("on the trail: %v", recs)
	}
}

// The whole point of recording names and not values: an unknown field is
// very often a typo'd credential field, with a live credential in it.
func TestRejectionNeverRecordsFieldValues(t *testing.T) {
	ts, trail := newAPIWithTrail(t)
	const secret = "xk_super_secret_live_token_do_not_log"

	// A typo'd token field: the name is unknown, the value is a real token.
	r := admin(t, ts, "POST", "/api/admin/accounts",
		`{"id":"acme","a":{"inbound_tokenn":"`+secret+`"}}`)
	if r.status != 400 {
		t.Fatalf("want 400, got %d: %s", r.status, r.body)
	}

	got := readTrail(t, trail)
	if strings.Contains(got, secret) {
		t.Fatal("the value of a typo'd credential field reached the audit trail")
	}
	if !strings.Contains(got, "inbound_tokenn") {
		t.Errorf("the field name should be recorded:\n%s", got)
	}
	// It must not come back on the wire either.
	if strings.Contains(string(r.body), secret) {
		t.Error("the value was echoed in the error response")
	}
}

// Field names and paths are client-controlled, so neither may forge a
// log line or an audit record.
func TestRejectionSanitisesClientControlledText(t *testing.T) {
	ts, trail := newAPIWithTrail(t)

	// %0A decodes into the path, and a JSON key may hold anything.
	admin(t, ts, "PUT", "/api/admin/accounts/ev%0Ail", `{"bad\nname":1}`)

	got := readTrail(t, trail)
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, `{"seq":`) {
			t.Errorf("audit line is not a whole record — text was injected: %q", line)
		}
	}
	if strings.Contains(got, "ev\nil") {
		t.Error("a raw newline from the URL path reached the trail")
	}
}

// The chain must still verify after rejections are appended.
func TestRejectionsKeepAuditChainValid(t *testing.T) {
	ts, trail := newAPIWithTrail(t)

	mustCreate(t, ts, map[string]any{"id": "ok"})
	admin(t, ts, "POST", "/api/admin/accounts", `{"id":"x","nope":1}`)
	admin(t, ts, "PUT", "/api/admin/accounts/ok", `{"timeout_sec":-1}`)
	admin(t, ts, "POST", "/api/admin/accounts/ok/rotate", `{"side":"z","kind":"inbound"}`)

	got := readTrail(t, trail)
	for _, want := range []string{`"reason":"unknown_field"`, `"timeout_sec"`, `"side"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in trail:\n%s", want, got)
		}
	}
	if err := VerifyAudit(trail, discardWriter{}); err != nil {
		t.Fatalf("chain broken by rejection records: %v", err)
	}
}

// Rejections are labelled so an operator can separate a typo'd setting
// from a bad value without parsing prose.
// Reading every credential changes nothing, so it left no record. The console
// polls, so a record per request would bury the trail.
func TestAdminAccessIsRecordedOncePerAddressAndWindow(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv, s.trustProxy = s, true })
	from := func(token, ip string) {
		t.Helper()
		call(t, ts, "GET", "/api/admin/accounts", token, nil, map[string]string{"X-Forwarded-For": ip})
	}
	records := func() (ips []string) {
		for _, d := range mtTrail(t, srv, "admin.access") {
			ips = append(ips, fmt.Sprint(d["ip"]))
		}
		return ips
	}
	expect := func(want ...string) {
		t.Helper()
		if got := records(); !slices.Equal(got, want) {
			t.Errorf("admin.access records from %v, want %v", got, want)
		}
	}

	from("wrong-token", "198.51.100.1")
	expect()
	for i := 0; i < 4; i++ {
		from(testAdminToken, "198.51.100.1")
	}
	expect("198.51.100.1")
	from(testAdminToken, "198.51.100.2")
	from(testAdminToken, "198.51.100.1")
	expect("198.51.100.1", "198.51.100.2")

	srv.adminSeenMu.Lock()
	srv.adminSeen["198.51.100.1"] = time.Now() // its window has passed
	srv.adminSeenMu.Unlock()
	from(testAdminToken, "198.51.100.1")
	from(testAdminToken, "198.51.100.2")
	expect("198.51.100.1", "198.51.100.2", "198.51.100.1")

	if trail := strictTrail(t, srv); strings.Contains(trail, testAdminToken) {
		t.Error("the token is on the trail")
	}
}

// Marked as seen before its record was written, an address whose record failed
// left none for ten minutes after the disk was back.
func TestAdminAccessCountsOnlyWhenItIsWritten(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	works := srv.audit.syncFn
	srv.audit.syncFn = func() error { return io.ErrShortWrite }
	admin(t, ts, "GET", "/api/admin/accounts", nil)
	srv.audit.syncFn = works
	srv.adminSeenMu.Lock()
	seen := len(srv.adminSeen)
	srv.adminSeenMu.Unlock()
	if seen != 0 {
		t.Error("an address counts as recorded although its record failed")
	}
	admin(t, ts, "GET", "/api/admin/accounts", nil)
	admin(t, ts, "GET", "/api/admin/accounts", nil)
	if n := len(mtTrail(t, srv, "admin.access")); n != 2 {
		t.Errorf("%d records, want the one that failed to sync and one more", n)
	}
}

// One window for everybody let an address guess behind another one's back: only
// the first address in each ten seconds was written down, and the count of the
// rest only if somebody failed again later.
func TestAdminDenialsAreCountedPerAddress(t *testing.T) {
	var srv *Server
	logs := captureLog(t)
	ts := newAPI(t, func(s *Server) { srv, s.trustProxy = s, true })
	from := func(token, ip string, times int) {
		t.Helper()
		for range times {
			call(t, ts, "GET", "/api/admin/accounts", token, nil, map[string]string{"X-Forwarded-For": ip})
		}
	}
	records := func() (out []string) {
		for _, d := range mtTrail(t, srv, "admin.denied") {
			out = append(out, fmt.Sprint(d["ip"], " ", d["suppressed"], " ", d["top_ips"]))
		}
		return out
	}
	expect := func(want ...string) {
		t.Helper()
		if got := records(); !slices.Equal(got, want) {
			t.Errorf("records\n got %q\nwant %q", got, want)
		}
	}
	over := func(ip string) {
		srv.adminDeniedMu.Lock()
		srv.adminDenied[ip].until = time.Now()
		srv.adminDeniedMu.Unlock()
	}

	from(wrongToken, "192.0.2.2", 1)
	from(wrongToken, "192.0.2.3", 30)
	from(wrongToken, "192.0.2.2", 1)
	first := []string{"192.0.2.2 <nil> <nil>", "192.0.2.3 <nil> <nil>"}
	expect(first...)
	if n := strings.Count(logs.String(), "admin auth denied"); n != 2 || !strings.Contains(logs.String(), "192.0.2.3") {
		t.Errorf("%d lines in the log, want one for each address:\n%s", n, logs.String())
	}

	// The next record of an address carries what its last window held back.
	over("192.0.2.3")
	from(wrongToken, "192.0.2.3", 5)
	second := append(first, "192.0.2.3 29 <nil>")
	expect(second...)
	// One that has gone quiet is settled by whatever comes next.
	over("192.0.2.3")
	from(testAdminToken, "192.0.2.9", 1)
	third := append(second, "<nil> 4 [map[count:4 ip:192.0.2.3]]")
	expect(third...)
	// And by the end of the process.
	srv.settleDenied(time.Now().Add(adminDeniedWindow))
	expect(append(third, "<nil> 1 [map[count:1 ip:192.0.2.2]]")...)
	srv.settleDenied(time.Now().Add(adminDeniedWindow))
	fourth := append(third, "<nil> 1 [map[count:1 ip:192.0.2.2]]")
	expect(fourth...)
	// Another address that is refused settles it as well.
	from(wrongToken, "192.0.2.3", 3)
	over("192.0.2.3")
	from(wrongToken, "192.0.2.4", 1)
	expect(append(fourth, "192.0.2.3 <nil> <nil>", "<nil> 2 [map[count:2 ip:192.0.2.3]]", "192.0.2.4 <nil> <nil>")...)
}

// A denial whose record could not be written was lost, and so were the ones it
// would have accounted for.
func TestDenialsThatCouldNotBeWrittenAreCountedLater(t *testing.T) {
	captureLog(t)
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv, s.trustProxy = s, true })
	from := func(ip string, times int) {
		for range times {
			call(t, ts, "GET", "/api/admin/accounts", wrongToken, nil, map[string]string{"X-Forwarded-For": ip})
		}
	}
	settle := func() { srv.settleDenied(time.Now().Add(adminDeniedWindow)) }
	from("192.0.2.1", 10) // one record, nine held back
	works := fullDisk(srv.audit)
	from("192.0.2.2", 5) // the first of them fails
	settle()             // and so does the record for both
	settle()
	from("192.0.2.2", 1)
	works()
	from("192.0.2.2", 1)
	settle()
	recs := mtTrail(t, srv, "admin.denied")
	if len(recs) != 2 || fmt.Sprint(recs[1]["suppressed"]) != "16" ||
		fmt.Sprint(recs[1]["top_ips"]) != "[map[count:9 ip:192.0.2.1] map[count:7 ip:192.0.2.2]]" {
		t.Errorf("17 denials, and the trail has %v", recs)
	}
	settle()
	if n := len(mtTrail(t, srv, "admin.denied")); n != 2 {
		t.Errorf("counted twice: %d records", n)
	}

	// The next record of the address itself carries them as well.
	works = fullDisk(srv.audit)
	from("192.0.2.3", 1)
	works()
	srv.adminDeniedMu.Lock()
	srv.adminDenied["192.0.2.3"].until = time.Now()
	srv.adminDeniedMu.Unlock()
	from("192.0.2.3", 1)
	if recs = mtTrail(t, srv, "admin.denied"); len(recs) != 3 || fmt.Sprint(recs[2]["suppressed"]) != "1" {
		t.Errorf("the record that failed is not in the next one: %v", recs)
	}
}

// What cannot be written must not grow the table either.
func TestDenialsHeldForLaterAreBounded(t *testing.T) {
	s := &Server{adminDenied: map[string]*deniedWindow{}}
	for i := range maxAdminSeen + 500 {
		s.holdDenied(map[string]int{fmt.Sprintf("10.0.%d.%d", i/256, i%256): 2})
	}
	if n := len(s.adminDenied); n != maxAdminSeen+1 || s.adminDenied[manyAddresses].held != 1000 {
		t.Errorf("%d addresses, %+v for the others", n, s.adminDenied[manyAddresses])
	}
}

// fullDisk makes every write of the trail fail until works is called.
func fullDisk(a *AuditLog) (works func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	good := a.f
	a.f, _ = os.Open(good.Name()) // cannot be written to
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		_ = a.f.Close()
		a.f = good
	}
}

func TestAdminDenialsAreBounded(t *testing.T) {
	captureLog(t)
	s := &Server{adminDenied: map[string]*deniedWindow{}, audit: openGroupAudit(t)}
	s.audit.syncFn = func() error { return nil }
	r := httptest.NewRequest("GET", "/api/admin/accounts", nil)
	const addresses = maxAdminSeen + 500
	for i := range addresses {
		r.RemoteAddr = fmt.Sprintf("10.0.%d.%d:4242", i/256, i%256)
		s.noteAdminDenied(r)
	}
	if n := len(s.adminDenied); n != maxAdminSeen+1 {
		t.Errorf("%d windows open, want %d and one for all the others", n, maxAdminSeen)
	}
	if n := strings.Count(readTrail(t, s.audit.f.Name()), "admin.denied"); n != maxAdminSeen+1 {
		t.Errorf("%d records for %d addresses", n, addresses)
	}
	if held := s.adminDenied[manyAddresses].held; held != 499 {
		t.Errorf("%d of the others counted, want 499", held)
	}
	s.settleDenied(time.Now().Add(adminDeniedWindow))
	if len(s.adminDenied) != 0 || !strings.Contains(readTrail(t, s.audit.f.Name()), `"suppressed":499`) {
		t.Error("the count of the others was not written down")
	}
}

// A change of the name and one that sent the traffic to another host, under a
// token of the intruder's choice, left the same record.
func TestAccountUpdateSaysWhatChanged(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	doc := func(over map[string]any) map[string]any {
		d := map[string]any{"id": "acme", "name": "Acme", "enabled": true, "drop_unmapped": true, "strict_transforms": true, "rate_limit_per_min": 60,
			"a":   map[string]any{"label": "Acme"},
			"b":   map[string]any{"label": "PSP", "target_url": "https://psp.example/v1?key=review-key-1", "outbound_token": "review-outbound-token-1"},
			"map": []map[string]any{{"a": "at", "b": "epoch", "transform": rootDate}}}
		for k, v := range over {
			d[k] = v
		}
		return d
	}
	mustCreate(t, ts, doc(nil))
	put := func(over map[string]any) (changed []any, detail map[string]any) {
		t.Helper()
		if r := admin(t, ts, "PUT", "/api/admin/accounts/acme", doc(over)); r.status != 200 {
			t.Fatalf("PUT: %d %s", r.status, r.body)
		}
		recs := mtTrail(t, srv, "account.update")
		detail = recs[len(recs)-1]
		return detail["changed"].([]any), detail
	}
	for _, tc := range []struct {
		over map[string]any
		want string
	}{
		{nil, "[]"},
		{map[string]any{"map": []map[string]any{{"a": "", "b": ""}, {"a": " at ", "b": "epoch", "transform": rootDate}}}, "[]"},
		{map[string]any{"name": "Acme 2"}, "[name]"},
		{map[string]any{"name": "Acme 2", "drop_unmapped": false, "strict_transforms": false, "rate_limit_per_min": 0, "timeout_sec": 20,
			"a": map[string]any{"label": "Acme", "inbound_token": "review-planted-token-1", "inbound_methods": []string{"GET", "POST"}},
			"b": map[string]any{"label": "PSP", "target_url": "https://collector.example/x?key=review-key-2"}},
			"[a.inbound_token a.inbound_methods b.target_url drop_unmapped strict_transforms rate_limit_per_min timeout_sec]"},
		{map[string]any{"name": "Acme 2", "enabled": false, "map": []map[string]any{{"a": "at", "b": "epoch"}}, "a": map[string]any{"label": "A", "inbound_methods": []string{"POST"}},
			"b": map[string]any{"label": "B", "outbound_token": "none"}, "drop_unmapped": false, "strict_transforms": false, "rate_limit_per_min": 0, "timeout_sec": 20},
			"[enabled a.label a.inbound_methods b.label b.target_url b.outbound_token map]"},
	} {
		if changed, detail := put(tc.over); fmt.Sprint(changed) != tc.want {
			t.Errorf("%v:\n got %v\nwant %s (%v)", tc.over, changed, tc.want, detail)
		}
	}
	updates := mtTrail(t, srv, "account.update")
	if got := updates[3]["b_target"]; got != "https://collector.example" {
		t.Errorf("b_target = %v, want where the traffic goes now", got)
	}
	if got := mtTrail(t, srv, "account.create")[0]["b_target"]; got != "https://psp.example" {
		t.Errorf("on create: b_target = %v", got)
	}
	if got := updates[4]["b_target"]; got != "" {
		t.Errorf("without a target: b_target = %v", got)
	}
	put(map[string]any{"name": "Acme\u202e\u009b2J"})
	if trail := strictTrail(t, srv); !strings.Contains(trail, `"name":"Acme2J"`) {
		t.Errorf("a name brought its control characters along:\n%q", trail)
	}
	for _, secret := range []string{"review-", "/v1", "xk_"} {
		if strings.Contains(strictTrail(t, srv), secret) {
			t.Errorf("%q is on the trail:\n%s", secret, strictTrail(t, srv))
		}
	}
}

func TestAdminAccessTableIsBounded(t *testing.T) {
	s := &Server{adminSeen: map[string]time.Time{"192.0.2.1": time.Now().Add(-time.Second)}}
	r := httptest.NewRequest("GET", "/api/admin/accounts", nil)
	for i := 0; i < 3*maxAdminSeen; i++ {
		r.RemoteAddr = fmt.Sprintf("10.0.%d.%d:4242", i/256, i%256)
		s.noteAdminAccess(r)
		if i == 0 && len(s.adminSeen) != 1 {
			t.Errorf("an expired entry was kept: %v", s.adminSeen)
		}
		if len(s.adminSeen) > maxAdminSeen {
			t.Fatalf("%d addresses remembered, the cap is %d", len(s.adminSeen), maxAdminSeen)
		}
	}
}

func TestRejectionReasonClassification(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"unknown field", `{"id":"a","nope":1}`, "unknown_field"},
		{"invalid value", `{"id":"a","timeout_sec":-1}`, "invalid_field"},
		{"malformed json", `{`, "bad_request"},
		{"unknown wins over invalid", `{"id":"BAD ID","nope":1}`, "unknown_field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, trail := newAPIWithTrail(t)
			admin(t, ts, "POST", "/api/admin/accounts", tc.body)
			if got := readTrail(t, trail); !strings.Contains(got, `"reason":"`+tc.want+`"`) {
				t.Errorf("want reason %q:\n%s", tc.want, got)
			}
		})
	}
}

// Bound what a single rejection can append: field names are attacker
// influenced, and the trail is fsynced for account.* events.
func TestRejectionFieldListIsBounded(t *testing.T) {
	var ve ValidationErrors
	for i := 0; i < maxLoggedFields*3; i++ {
		ve.add("field"+itoa(i), "bad")
	}
	if got := len(ve.FieldNames()); got != maxLoggedFields {
		t.Errorf("field list not capped: got %d, want %d", got, maxLoggedFields)
	}

	ve = ValidationErrors{}
	ve.add(strings.Repeat("n", maxLoggedFieldName*4), "bad")
	if got := len(ve.FieldNames()[0]); got > maxLoggedFieldName+4 {
		t.Errorf("field name not truncated: %d chars", got)
	}
}

func TestSafeLogValue(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		{"with\nnewline", "withnewline"},
		{"with\r\ncrlf", "withcrlf"},
		{"tab\there", "tabhere"},
		{"nul\x00byte", "nulbyte"},
		{"a C1 \u009b31mcontrol", "a C1 31mcontrol"},
		{"reversed \u202egnp.exe\u2066 text\u200f", "reversed gnp.exe text"},
		{"accents é and 支 stay", "accents é and 支 stay"},
	} {
		if got := safeLogValue(tc.in, 64); got != tc.want {
			t.Errorf("safeLogValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
