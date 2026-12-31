package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func discoverOn(t *testing.T, ts *httptest.Server, id string, minutes int) map[string]any {
	t.Helper()
	r := admin(t, ts, "POST", "/api/admin/accounts/"+id+"/discover",
		map[string]any{"minutes": minutes})
	if r.status != 200 {
		t.Fatalf("discover %d: want 200, got %d: %s", minutes, r.status, r.body)
	}
	return r.json(t)
}

func discoverReport(t *testing.T, ts *httptest.Server, id string) map[string]any {
	t.Helper()
	r := admin(t, ts, "GET", "/api/admin/accounts/"+id+"/discover", nil)
	if r.status != 200 {
		t.Fatalf("discover status: want 200, got %d: %s", r.status, r.body)
	}
	return r.json(t)
}

// paths flattens a direction report into path -> comma-joined types.
func paths(t *testing.T, report map[string]any, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	d, _ := report[dir].(map[string]any)
	if d == nil {
		return out
	}
	fields, _ := d["fields"].([]any)
	for _, f := range fields {
		fe := f.(map[string]any)
		types := []string{}
		if ts, ok := fe["types"].([]any); ok {
			for _, x := range ts {
				types = append(types, fmt.Sprint(x))
			}
		}
		out[fmt.Sprint(fe["path"])] = strings.Join(types, ",")
	}
	return out
}

// The onboarding path: a partner POSTs before the account is wired, and
// we learn their vocabulary from the request instead of guessing.
func TestDiscoveryLearnsSchemaFromUnwiredAccount(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "partner", "enabled": true})
	tok := sideToken(acct, "a")

	discoverOn(t, ts, "partner", 30)

	// No target_url yet: the forward fails, but the shape is captured.
	r := call(t, ts, "POST", "/t/partner/a2b", tok, `{
		"paymentReference": "P-9",
		"customer": {"id": "C-1", "vip": true},
		"amountMinor": 2499,
		"currency": "USD",
		"createdAt": "2024-03-01T09:00:00Z",
		"lineItems": [{"sku": "A"}],
		"note": null
	}`)
	if r.status != 502 || r.json(t)["code"] != "no_target" {
		t.Fatalf("want 502/no_target, got %d: %s", r.status, r.body)
	}

	got := paths(t, discoverReport(t, ts, "partner"), "a2b")
	want := map[string]string{
		"paymentReference": "string",
		"customer":         "object",
		"customer.id":      "string",
		"customer.vip":     "bool",
		"amountMinor":      "number",
		"currency":         "string",
		"createdAt":        "string",
		"lineItems":        "array",
		"note":             "null",
	}
	for path, typ := range want {
		if got[path] != typ {
			t.Errorf("path %q: want type %q, got %q (full: %v)", path, typ, got[path], got)
		}
	}
}

// The rule that makes this feature acceptable at all.
func TestDiscoveryNeverRecordsValues(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "pii", "enabled": true})
	tok := sideToken(acct, "a")
	discoverOn(t, ts, "pii", 30)

	const (
		pan   = "4111111111111111"
		email = "ada@example.com"
		ssn   = "078-05-1120"
	)
	call(t, ts, "POST", "/t/pii/a2b", tok, fmt.Sprintf(`{
		"card_number": %q,
		"contact": {"email": %q},
		"tax_id": %q,
		"amount": 1999
	}`, pan, email, ssn))

	report := admin(t, ts, "GET", "/api/admin/accounts/pii/discover", nil)
	logs := admin(t, ts, "GET", "/api/admin/logs?account=pii", nil)
	for _, secret := range []string{pan, email, ssn, "1999"} {
		if strings.Contains(string(report.body), secret) {
			t.Errorf("value %q leaked into the discovery report", secret)
		}
		if strings.Contains(string(logs.body), secret) {
			t.Errorf("value %q leaked into the activity log", secret)
		}
	}
	// The field NAMES must be there — that is the point.
	got := paths(t, report.json(t), "a2b")
	for _, name := range []string{"card_number", "contact.email", "tax_id", "amount"} {
		if _, ok := got[name]; !ok {
			t.Errorf("field name %q should have been recorded: %v", name, got)
		}
	}
}

// JSON keyed by identifier puts data in the key position. Enumerating it
// would capture exactly what the feature promises not to.
func TestDiscoveryCollapsesIdentifierKeyedObjects(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "mapshape", "enabled": true})
	tok := sideToken(acct, "a")
	discoverOn(t, ts, "mapshape", 30)

	var b strings.Builder
	b.WriteString(`{"balances":{`)
	for i := 0; i < maxSiblingKeys+10; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"cust-%d@example.com":%d`, i, i)
	}
	b.WriteString(`},"total":42}`)

	call(t, ts, "POST", "/t/mapshape/a2b", tok, b.String())

	report := admin(t, ts, "GET", "/api/admin/accounts/mapshape/discover", nil)
	if strings.Contains(string(report.body), "cust-3@example.com") {
		t.Error("identifier keys were enumerated into the report")
	}
	got := paths(t, report.json(t), "a2b")
	if _, ok := got["balances."+mapKeyPlaceholder]; !ok {
		t.Errorf("expected a collapsed map placeholder, got %v", got)
	}
	if got["total"] != "number" {
		t.Errorf("sibling scalar should still be recorded: %v", got)
	}
}

func TestDiscoveryIsOffByDefault(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "quiet", "enabled": true})
	call(t, ts, "POST", "/t/quiet/a2b", sideToken(acct, "a"), `{"secret_field":"x"}`)

	report := admin(t, ts, "GET", "/api/admin/accounts/quiet/discover", nil)
	if report.json(t)["active"] != false {
		t.Error("discovery should be off by default")
	}
	if strings.Contains(string(report.body), "secret_field") {
		t.Error("shape was recorded without discovery being enabled")
	}
	logs := admin(t, ts, "GET", "/api/admin/logs?account=quiet", nil)
	if strings.Contains(string(logs.body), "secret_field") {
		t.Error("shape reached the activity log without discovery being enabled")
	}
}

// setWindow stores a discovery window directly: the route only takes whole
// minutes from now, and a PUT ignores the field.
func setWindow(t *testing.T, srv *Server, id string, fromNow time.Duration) {
	t.Helper()
	until := time.Now().UTC().Add(fromNow)
	if _, err := srv.store.SetDiscoverUntil(id, &until); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryExpires(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "expiring", "enabled": true})
	tok := sideToken(acct, "a")

	setWindow(t, srv, "expiring", time.Minute)
	call(t, ts, "POST", "/t/expiring/a2b", tok, `{"in_time":"x"}`)
	if n := srv.schemas.Report("expiring", AtoB).Requests; n != 1 {
		t.Fatalf("setup: an open window recorded %d requests", n)
	}

	setWindow(t, srv, "expiring", -time.Millisecond)
	call(t, ts, "POST", "/t/expiring/a2b", tok, `{"after_expiry":"x"}`)
	// Read from the store. The request records nothing, and it takes what the
	// expired window left with it.
	if n := srv.schemas.Report("expiring", AtoB).Requests; n != 0 {
		t.Errorf("after the window expired the store holds %d requests", n)
	}
	if e := srv.logs.List("expiring", 1)[0]; len(e.Fields) != 0 {
		t.Errorf("the activity entry carries a shape after the window expired: %v", e.Fields)
	}
	if discoverReport(t, ts, "expiring")["active"] != false {
		t.Error("an elapsed window should not be active")
	}
}

// Closing the window forgets what it learned, and so must letting it run out:
// that is how most windows end.
// The activity log holds a copy of each request's shapes. Forgetting the
// observations and leaving those would keep the partner's field names on show.
func TestForgettingObservationsClearsTheActivityRows(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	other := mustCreate(t, ts, map[string]any{"id": "other"})
	discoverOn(t, ts, "other", 30)
	call(t, ts, "POST", "/t/other/a2b", sideToken(other, "a"), `{"kept_field":"v"}`)
	logged := func(field string) bool {
		t.Helper()
		return strings.Contains(string(admin(t, ts, "GET", "/api/admin/logs", nil).body), field)
	}
	for name, forget := range map[string]func(){
		"closed":  func() { discoverOn(t, ts, "x", 0) },
		"cleared": func() { admin(t, ts, "DELETE", "/api/admin/accounts/x/discover", nil) },
		"ran out": func() { setWindow(t, srv, "x", -time.Millisecond); discoverReport(t, ts, "x") },
	} {
		discoverOn(t, ts, "x", 30)
		call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{"shown_field":"v"}`)
		if !logged("shown_field") {
			t.Fatalf("%s: setup: the activity row has no shape", name)
		}
		forget()
		if logged("shown_field") {
			t.Errorf("%s: the activity log still shows the shape", name)
		}
	}
	if !logged("kept_field") {
		t.Error("another account's open window lost its shapes")
	}
}

// An entry reaches the activity log when its request ends, and a destination
// may hold one for minutes. One that was on its way when the shapes were
// forgotten must not put them back.
func TestShapesDoNotComeBackWithARequestInFlight(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer up.Close()
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	for id, forget := range map[string]func(id string){
		"closed":  func(id string) { discoverOn(t, ts, id, 0) },
		"cleared": func(id string) { admin(t, ts, "DELETE", "/api/admin/accounts/"+id+"/discover", nil) },
		"deleted": func(id string) { admin(t, ts, "DELETE", "/api/admin/accounts/"+id, nil) },
		"ran-out": func(id string) { setWindow(t, srv, id, -time.Millisecond); discoverReport(t, ts, id) },
	} {
		acct := mustCreate(t, ts, map[string]any{"id": id, "b": map[string]any{"target_url": up.URL}})
		discoverOn(t, ts, id, 30)
		done := make(chan struct{})
		go func() {
			defer close(done)
			req, _ := http.NewRequest("POST", ts.URL+"/t/"+id+"/a2b", strings.NewReader(`{"late_field":"v"}`))
			req.Header.Set("Authorization", "Bearer "+sideToken(acct, "a"))
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		<-arrived
		forget(id)
		release <- struct{}{}
		<-done
		rows := srv.logs.List(id, 10)
		if len(rows) == 0 {
			t.Fatalf("%s: setup: the request left no activity row", id)
		}
		for _, e := range rows {
			if len(e.Fields) > 0 {
				t.Errorf("%s: the request that finished afterwards put its shapes back: %v", id, e.Fields)
			}
		}
	}
}

// Nothing happens at the moment a window runs out, and nobody may read the
// account's discovery status for a long time. The next request to it, or the
// next read of the activity log, does the forgetting.
func TestExpiredWindowIsForgottenWithoutAStatusRead(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	shapes := func(id string) (n int) {
		for _, e := range srv.logs.List(id, 50) {
			n += len(e.Fields)
		}
		return n
	}
	for _, id := range []string{"by-request", "by-log-read"} {
		acct := mustCreate(t, ts, map[string]any{"id": id})
		setWindow(t, srv, id, time.Minute)
		call(t, ts, "POST", "/t/"+id+"/a2b", sideToken(acct, "a"), `{"seen_field":"v"}`)
		if shapes(id) == 0 || !srv.schemas.Has(id) {
			t.Fatalf("%s: setup: nothing was recorded", id)
		}
		setWindow(t, srv, id, -time.Millisecond)
		if id == "by-request" {
			call(t, ts, "POST", "/t/"+id+"/a2b", sideToken(acct, "a"), `{"seen_field":"v"}`)
		} else if strings.Contains(string(admin(t, ts, "GET", "/api/admin/logs", nil).body), "seen_field") {
			t.Errorf("%s: the activity log still serves the shape", id)
		}
		if n := shapes(id); n != 0 || srv.schemas.Has(id) {
			t.Errorf("%s: still held after the window ran out: %d shapes on activity rows, observations kept: %v", id, n, srv.schemas.Has(id))
		}
	}
}

// slowly sends a message to account x and runs meanwhile when the server has
// begun with it, which is after it has loaded the account.
func slowly(t *testing.T, ts *httptest.Server, token, msg string, meanwhile func()) {
	t.Helper()
	body, writer := io.Pipe()
	req, err := http.NewRequest("POST", ts.URL+"/t/x/a2b", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	// The handler has loaded the account once it reads the body: a chunk goes
	// through only when somebody takes it.
	for range 200 {
		_, _ = writer.Write([]byte(strings.Repeat(" ", 8<<10)))
	}
	meanwhile()
	_, _ = writer.Write([]byte(msg))
	writer.Close()
	<-done
}

// A request that was sent slowly holds a copy of the account from before the
// window was extended. It used to forget what the longer window had learned.
func TestASlowRequestDoesNotEndALongerWindow(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	setWindow(t, srv, "x", 0) // runs out while the request below is on its way
	slowly(t, ts, sideToken(acct, "a"), `{}`, func() {
		discoverOn(t, ts, "x", 60)
		call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{"learned":1}`)
	})
	if n := srv.schemas.Report("x", AtoB).Requests; n != 1 {
		t.Errorf("the open window holds %d requests, want the one it learned from", n)
	}
}

// The other way round: the copy says that the window is open, and an admin has
// closed it since. What the request writes down then must not stay.
func TestASlowRequestLeavesNoShapeAfterTheWindowWasClosed(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	discoverOn(t, ts, "x", 60)
	slowly(t, ts, sideToken(acct, "a"), `{"too_late":1}`, func() { discoverOn(t, ts, "x", 0) })
	if srv.schemas.Has("x") {
		t.Error("the shape is still held after the window was closed")
	}
	if e := srv.logs.List("x", 1)[0]; len(e.Fields) != 0 {
		t.Errorf("the activity row has it: %v", e.Fields)
	}
}

// The report shared a list with the store, which sorts it when the next type
// turns up: what an admin was being sent changed while it was written.
func TestAReportIsNotChangedByLaterRequests(t *testing.T) {
	s := NewSchemaStore()
	for _, v := range []string{`{"f":1}`, `{"f":"x"}`, `{"f":null}`} {
		s.Observe("x", AtoB, mustObj(t, v))
	}
	rep := s.Report("x", AtoB)
	before := strings.Join(rep.Fields[0].Types, " ")
	s.Observe("x", AtoB, mustObj(t, `{"f":[]}`))
	if after := strings.Join(rep.Fields[0].Types, " "); after != before {
		t.Errorf("a report taken before the last request changed from %q to %q", before, after)
	}
}

// {"customer.id":1} and {"customer":{"id":1}} are listed under one name. Only
// the second can be mapped, and it can whichever came first.
func TestAPathIsMappableOnceItWasSeenInAUsableForm(t *testing.T) {
	flat, nested := `{"customer.id":1}`, `{"customer":{"id":1}}`
	for _, tc := range []struct {
		seen []string
		want bool
	}{
		{[]string{flat}, false}, {[]string{flat, nested}, true}, {[]string{nested, flat}, true},
		{[]string{`{"customer.id":1,"customer":{"id":1}}`}, true}, {[]string{`{"a.b":1,"a":{"b.c":2}}`}, false},
		{[]string{`{"a\u0001b":1,"ab":2}`}, true}, // both read "ab", the one no row can name first
	} {
		s := NewSchemaStore()
		for _, p := range tc.seen {
			s.Observe("x", AtoB, mustObj(t, p))
		}
		got := false
		for _, f := range s.Report("x", AtoB).Fields {
			got = got || f.Mappable
		}
		if got != tc.want {
			t.Errorf("%v: mappable %v, want %v", tc.seen, got, tc.want)
		}
	}
}

func TestDiscoveryForgetsWhenTheWindowRunsOut(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	learn := func() {
		t.Helper()
		setWindow(t, srv, "x", time.Minute)
		call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{"learned_field":"v"}`)
		if got := paths(t, discoverReport(t, ts, "x"), "a2b"); got["learned_field"] == "" {
			t.Fatalf("setup: field was not learned: %v", got)
		}
	}

	learn()
	setWindow(t, srv, "x", -time.Millisecond)
	if r := admin(t, ts, "GET", "/api/admin/accounts/x/discover", nil); strings.Contains(string(r.body), "learned_field") {
		t.Errorf("still listed after the window ran out: %s", r.body)
	}
	if n := srv.schemas.Report("x", AtoB).Requests; n != 0 {
		t.Error("still in memory after the expiry was noticed")
	}

	// Nobody looks between the two windows.
	learn()
	setWindow(t, srv, "x", -time.Millisecond)
	if rep := discoverOn(t, ts, "x", 30); len(paths(t, rep, "a2b")) != 0 {
		t.Errorf("a new window opened with what the last one learned: %v", rep["a2b"])
	}

	// Extending a window that is still open loses nothing.
	learn()
	if rep := discoverOn(t, ts, "x", 60); paths(t, rep, "a2b")["learned_field"] == "" {
		t.Errorf("extending the window dropped what it had learned: %v", rep["a2b"])
	}
}

func TestDiscoveryWindowIsBounded(t *testing.T) {
	ts := newAPI(t)
	mustCreate(t, ts, map[string]any{"id": "bounded"})

	tooLong := int(maxDiscoverWindow/time.Minute) + 1
	r := admin(t, ts, "POST", "/api/admin/accounts/bounded/discover", map[string]any{"minutes": tooLong})
	if r.status != 400 {
		t.Fatalf("want 400, got %d: %s", r.status, r.body)
	}
	if _, ok := r.fieldErrors(t)["minutes"]; !ok {
		t.Errorf("want a field error on minutes, got %v", r.fieldErrors(t))
	}

	for _, bad := range []map[string]any{{}, {"minutes": -1}} {
		if r := admin(t, ts, "POST", "/api/admin/accounts/bounded/discover", bad); r.status != 400 {
			t.Errorf("%v: want 400, got %d", bad, r.status)
		}
	}
	// The stored field is validated too, not just the endpoint.
	r = admin(t, ts, "PUT", "/api/admin/accounts/bounded", map[string]any{
		"discover_until": time.Now().UTC().Add(72 * time.Hour).Format(time.RFC3339)})
	if r.status != 400 {
		t.Errorf("an over-long stored window should be rejected, got %d: %s", r.status, r.body)
	}
}

// Turning discovery off must also drop what was collected.
func TestDiscoveryOffForgetsObservations(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "forget", "enabled": true})
	tok := sideToken(acct, "a")
	discoverOn(t, ts, "forget", 30)
	call(t, ts, "POST", "/t/forget/a2b", tok, `{"learned_field":"x"}`)

	if got := paths(t, discoverReport(t, ts, "forget"), "a2b"); got["learned_field"] == "" {
		t.Fatalf("setup: field was not learned: %v", got)
	}
	discoverOn(t, ts, "forget", 0)

	report := admin(t, ts, "GET", "/api/admin/accounts/forget/discover", nil)
	if report.json(t)["active"] != false {
		t.Error("discovery should be off")
	}
	if strings.Contains(string(report.body), "learned_field") {
		t.Error("observations survived being switched off")
	}
}

func TestDiscoveryResetKeepsWindowOpen(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "reset", "enabled": true})
	tok := sideToken(acct, "a")
	discoverOn(t, ts, "reset", 30)
	call(t, ts, "POST", "/t/reset/a2b", tok, `{"old_field":"x"}`)

	r := admin(t, ts, "DELETE", "/api/admin/accounts/reset/discover", nil)
	if r.status != 200 {
		t.Fatalf("reset: %d %s", r.status, r.body)
	}
	if r.json(t)["active"] != true {
		t.Error("reset should not close the window")
	}
	if strings.Contains(string(r.body), "old_field") {
		t.Error("reset did not forget observations")
	}

	call(t, ts, "POST", "/t/reset/a2b", tok, `{"new_field":"x"}`)
	if got := paths(t, discoverReport(t, ts, "reset"), "a2b"); got["new_field"] == "" {
		t.Errorf("should still be recording after a reset: %v", got)
	}
}

// a2b and b2a are two different vocabularies; mixing them would produce a
// map that is wrong in one direction.
func TestDiscoveryKeepsDirectionsApart(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()

	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "dirs", "enabled": true,
		"a": map[string]any{"target_url": up.URL},
		"b": map[string]any{"target_url": up.URL}})
	discoverOn(t, ts, "dirs", 30)

	call(t, ts, "POST", "/t/dirs/a2b", sideToken(acct, "a"), `{"side_a_field":"x"}`)
	call(t, ts, "POST", "/t/dirs/b2a", sideToken(acct, "b"), `{"side_b_field":"y"}`)

	report := discoverReport(t, ts, "dirs")
	a2b, b2a := paths(t, report, "a2b"), paths(t, report, "b2a")
	if _, ok := a2b["side_a_field"]; !ok {
		t.Errorf("a2b should hold side A's field: %v", a2b)
	}
	if _, ok := a2b["side_b_field"]; ok {
		t.Errorf("a2b must not hold side B's field: %v", a2b)
	}
	if _, ok := b2a["side_b_field"]; !ok {
		t.Errorf("b2a should hold side B's field: %v", b2a)
	}
}

// The payload arrives on the activity log entry too, so "see it in the
// log" works without a second call.
func TestDiscoveryShapeAppearsOnTheActivityLog(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "logged", "enabled": true})
	discoverOn(t, ts, "logged", 30)
	call(t, ts, "POST", "/t/logged/a2b", sideToken(acct, "a"), `{"ref":"R-1","qty":3}`)

	r := admin(t, ts, "GET", "/api/admin/logs?account=logged", nil)
	entries, _ := r.json(t)["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %s", len(entries), r.body)
	}
	fields, _ := entries[0].(map[string]any)["fields"].([]any)
	got := map[string]bool{}
	for _, f := range fields {
		got[fmt.Sprint(f)] = true
	}
	for _, want := range []string{"ref:string", "qty:number"} {
		if !got[want] {
			t.Errorf("activity entry should carry %q, got %v", want, fields)
		}
	}
	if strings.Contains(string(r.body), "R-1") {
		t.Error("a value leaked onto the activity log")
	}
}

// The report offers starter mapping rows so the operator can wire from
// what was actually sent.
func TestDiscoverySuggestsMappablePairsOnly(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "suggest", "enabled": true})
	discoverOn(t, ts, "suggest", 30)
	call(t, ts, "POST", "/t/suggest/a2b", sideToken(acct, "a"),
		`{"ref":"R","nested":{"leaf":1},"items":[1,2]}`)

	r := admin(t, ts, "GET", "/api/admin/accounts/suggest/discover", nil)
	sug, _ := r.json(t)["suggest"].(map[string]any)
	rows, _ := sug["a2b"].([]any)
	got := map[string]bool{}
	for _, row := range rows {
		got[fmt.Sprint(row.(map[string]any)["a"])] = true
	}
	if !got["ref"] || !got["nested.leaf"] {
		t.Errorf("scalar leaves should be suggested: %v", got)
	}
	// Containers and arrays are not addressable as mapping sources.
	if got["nested"] || got["items"] {
		t.Errorf("containers and arrays must not be suggested: %v", got)
	}
}

// The starter rows are there to be filled in and saved. A field that is null in
// one message and an object or a list in the next was offered twice over, as
// itself and by what is in it, and a map does not take both.
func TestStarterRowsCanBeSavedTogether(t *testing.T) {
	for name, tc := range map[string]struct {
		seen []string
		want string
	}{
		"null, then an object": {[]string{`{"customer":null,"n":1}`, `{"customer":{"id":1},"n":1}`}, "customer.id n"},
		"null, then a list":    {[]string{`{"lines":null}`, `{"lines":[{"sku":"s"}]}`}, "lines[].sku"},
		"a value, then both":   {[]string{`{"x":"v"}`, `{"x":{"a":1}}`, `{"x":[{"a":1,"b":2}]}`}, "x[].a x[].b"},
		"one line, then two":   {[]string{`{"o":{"l":{"sku":1}}}`, `{"o":{"l":[{"sku":1},{"sku":2}]}}`}, "o.l[].sku"},
		"always null":          {[]string{`{"note":null}`}, "note"},
		"inside elements":      {[]string{`{"l":[{"tax":null},{"tax":{"rate":1}}]}`}, "l[].tax.rate"},
	} {
		s := NewSchemaStore()
		for _, p := range tc.seen {
			s.Observe("x", AtoB, mustObj(t, p))
		}
		rows := suggestPairs(s.Report("x", AtoB), AtoB)
		var got []string
		for i := range rows {
			got = append(got, rows[i].A)
			rows[i].B = fmt.Sprintf("f%d", i)
			if strings.Contains(rows[i].A, "[]") {
				rows[i].B = "arr[]." + rows[i].B
			}
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: got %v, want %s", name, got, tc.want)
		}
		if ve := validateAccountDoc(&Account{ID: "x", Map: rows}); len(ve) > 0 {
			t.Errorf("%s: the starter rows cannot be saved: %v", name, ve)
		}
	}
}

// A map takes names of any script by their characters, so discovery must not
// call one unmappable for its bytes.
func TestDiscoveryCountsCharactersNotBytes(t *testing.T) {
	for _, c := range []string{"k", "é", "客", "\U0001f98a"} {
		for n, mappable := range map[int]bool{maxDiscoverKeyLen: true, maxDiscoverKeyLen + 1: false, 40 * maxDiscoverKeyLen: false} {
			s := NewSchemaStore()
			s.Observe("x", AtoB, map[string]any{strings.Repeat(c, n): "v"})
			f := s.Report("x", AtoB).Fields[0]
			want := strings.Repeat(c, min(n, maxDiscoverKeyLen))
			if !mappable {
				want += "…"
			}
			if f.Mappable != mappable || f.Path != want {
				t.Errorf("%d of %q: mappable %v, listed as %q", n, c, f.Mappable, f.Path)
			}
		}
	}
}

// Every name fits and the path does not: a starter row with it was refused.
func TestDiscoveryOffersNoPathLongerThanAMapTakes(t *testing.T) {
	name := strings.Repeat("客", 63)
	for last, mappable := range map[string]bool{name + "客": false, name: true} {
		s := NewSchemaStore()
		s.Observe("x", AtoB, map[string]any{name + "客": map[string]any{name: map[string]any{name: map[string]any{last: "v"}}}})
		rep := s.Report("x", AtoB)
		path := strings.Join([]string{name + "客", name, name, last}, ".")
		if got := len(suggestPairs(rep, AtoB)) == 1; got != mappable || (validateDotPath(path) == nil) != mappable {
			t.Errorf("%d characters: offered %v, a map takes it: %v", len([]rune(path)), got, validateDotPath(path))
		}
	}
}

func TestDiscoveryPathCountIsBounded(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "wide", "enabled": true})
	discoverOn(t, ts, "wide", 30)

	// Nested so no single object exceeds the sibling cap, but the total
	// path count does: 20 groups x 20 leaves = 420 paths.
	var b strings.Builder
	b.WriteString("{")
	for g := 0; g < 20; g++ {
		if g > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"g%02d":{`, g)
		for i := 0; i < 20; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"f%02d":%d`, i, i)
		}
		b.WriteString("}")
	}
	b.WriteString("}")
	call(t, ts, "POST", "/t/wide/a2b", sideToken(acct, "a"), b.String())

	report := discoverReport(t, ts, "wide")
	d, _ := report["a2b"].(map[string]any)
	fields, _ := d["fields"].([]any)
	if len(fields) > maxDiscoveredPaths {
		t.Errorf("path count not bounded: got %d, want at most %d", len(fields), maxDiscoveredPaths)
	}
	if d["truncated"] != true {
		t.Error("truncation should be reported so the operator knows the list is partial")
	}
}

// A legitimately wide record must be enumerated, not mistaken for an
// identifier-keyed map — 40-field payment objects are ordinary.
func TestDiscoveryEnumeratesWideRecords(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "wide-record", "enabled": true})
	discoverOn(t, ts, "wide-record", 30)

	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 40; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"business_field_%02d":"v"`, i)
	}
	b.WriteString("}")
	call(t, ts, "POST", "/t/wide-record/a2b", sideToken(acct, "a"), b.String())

	got := paths(t, discoverReport(t, ts, "wide-record"), "a2b")
	if len(got) != 40 {
		t.Errorf("a 40-field record should be enumerated, got %d paths: %v", len(got), got)
	}
	if _, collapsed := got[mapKeyPlaceholder]; collapsed {
		t.Error("a wide business record was mistaken for an identifier-keyed map")
	}
}

func TestDiscoveryUnknownAccount(t *testing.T) {
	ts := newAPI(t)
	for _, m := range []string{"GET", "DELETE"} {
		if r := call(t, ts, m, "/api/admin/accounts/ghost/discover", testAdminToken, nil); r.status != 404 {
			t.Errorf("%s: want 404, got %d", m, r.status)
		}
	}
	r := admin(t, ts, "POST", "/api/admin/accounts/ghost/discover", map[string]any{"minutes": 10})
	if r.status != 404 {
		t.Errorf("POST: want 404, got %d: %s", r.status, r.body)
	}
}
