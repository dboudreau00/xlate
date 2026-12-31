package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tripwire and its alerts when something goes wrong around them: a disk that
// is full, an account that is enabled again, a token that was just replaced, an
// account that is gone.

const wrongToken = "review-wrong-token-01"

func shortAlertPause(t *testing.T) {
	was := alertPause
	alertPause = 10 * time.Millisecond
	t.Cleanup(func() { alertPause = was })
}

// alertHook receives alerts and hands them on, decoded.
func alertHook(t *testing.T) (url string, alerts <-chan map[string]any) {
	t.Helper()
	got := make(chan map[string]any, 16)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		got <- m
	}))
	t.Cleanup(hook.Close)
	return hook.URL, got
}

func nextAlert(t *testing.T, alerts <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case a := <-alerts:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("no alert within 10s")
		return nil
	}
}

func guess(t *testing.T, ts *httptest.Server, id string, n int) (codes string) {
	t.Helper()
	for range n {
		codes += itoa(call(t, ts, "POST", "/t/"+id+"/a2b", wrongToken, `{}`).status) + " "
	}
	return strings.TrimSpace(codes)
}

// A freeze that could not be saved left the account open, told whoever got the
// alert that it was closed, and was never tried again.
func TestAFreezeThatCannotBeSavedLocks(t *testing.T) {
	hook, alerts := alertHook(t)
	var srv *Server
	ts := newAPI(t, func(s *Server) {
		srv, s.trip = s, NewTripwire(2, time.Minute, time.Hour, "freeze")
		s.alerter = NewAlerter(hook, "", s.audit)
	})
	acct := mustCreate(t, ts, map[string]any{"id": "frz"})
	blockWrites(t, srv.store)
	if got := guess(t, ts, "frz", 4); got != "401 401 401 429" {
		t.Errorf("got %s, want the account closed after the third", got)
	}
	if a := nextAlert(t, alerts); a["action_taken"] == "account disabled" || !strings.Contains(fmt.Sprint(a["action_taken"]), "locked instead") {
		t.Errorf("the alert says %v", a["action_taken"])
	}
	if r := call(t, ts, "POST", "/t/frz/a2b", sideToken(acct, "a"), `{}`); r.json(t)["code"] != "account_locked" {
		t.Errorf("the right token: %d %s", r.status, r.body)
	}
	if trail := strictTrail(t, srv); !strings.Contains(trail, "tripwire.freeze_failed") || strings.Contains(trail, "account.frozen") {
		t.Errorf("the trail does not say that the freeze failed:\n%s", trail)
	}

	// The disk is back and the lock runs out. The next trip freezes.
	if err := os.RemoveAll(srv.store.path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	age(srv.trip, "frz", time.Hour)
	if got := guess(t, ts, "frz", 3); got != "401 401 401" {
		t.Errorf("after the lock: %s", got)
	}
	if a := nextAlert(t, alerts); a["action_taken"] != "account disabled" || fmt.Sprint(a["trip_number"]) != "2" {
		t.Errorf("the second alert says %v, trip %v", a["action_taken"], a["trip_number"])
	}
	if a, _ := srv.store.Get("frz"); a.Enabled {
		t.Error("the account is still enabled")
	}
}

// -trip-lock is only checked for the mode named after it. A freeze that falls
// back to a lock must get one whatever it says.
func TestTheFallbackLockHasALength(t *testing.T) {
	tw := NewTripwire(0, time.Minute, 0, "freeze")
	tw.RecordDenied("x", "192.0.2.1")
	tw.Lock("x")
	if locked, left := tw.Gate("x"); !locked || left < time.Minute {
		t.Errorf("locked %v for %v", locked, left)
	}
}

// After a freeze the tripwire stays tripped, and tripped it neither counts nor
// alerts. Enabling the account again without a reset left it unwatched.
func TestEnablingAnAccountArmsItsTripwire(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv, s.trip = s, NewTripwire(2, time.Minute, time.Hour, "freeze") })
	mustCreate(t, ts, map[string]any{"id": "frz", "enabled": true})
	guess(t, ts, "frz", 3)
	put := func(doc map[string]any) {
		t.Helper()
		if r := admin(t, ts, "PUT", "/api/admin/accounts/frz", doc); r.status != 200 {
			t.Fatalf("PUT: %d %s", r.status, r.body)
		}
	}
	state := func() string { return fmt.Sprint(srv.trip.Status("frz")["state"]) }

	put(map[string]any{"name": "still frozen"})
	if state() != "tripped" {
		t.Errorf("an edit that does not enable the account changed the tripwire to %s", state())
	}
	put(map[string]any{"enabled": true})
	if state() != "armed" {
		t.Errorf("enabled again, and the tripwire is %s", state())
	}
	put(map[string]any{"enabled": true, "name": "nothing to arm"})
	guess(t, ts, "frz", 3)
	if a, _ := srv.store.Get("frz"); a.Enabled {
		t.Error("the second campaign did not freeze the account")
	}
	if trips := mtTrail(t, srv, "tripwire.trip"); len(trips) != 2 || fmt.Sprint(trips[1]["trip_number"]) != "2" {
		t.Errorf("trips on the trail: %v", trips)
	}
	NewTripwire(1, time.Minute, time.Minute, "lock").Rearm("never seen") // nothing to do, and no panic
}

// The number of trips says how often an account was attacked. Pressing Reset after
// each lock, as the guide says to, made every one of them the first.
func TestAResetKeepsTheNumberOfTrips(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv, s.trip = s, NewTripwire(2, time.Minute, time.Hour, "lock") })
	mustCreate(t, ts, map[string]any{"id": "x"})
	attack := func(number string) {
		t.Helper()
		if got := guess(t, ts, "x", 4); got != "401 401 401 429" {
			t.Errorf("before trip %s: %s", number, got)
		}
		trips := mtTrail(t, srv, "tripwire.trip")
		if n := fmt.Sprint(trips[len(trips)-1]["trip_number"]); n != number {
			t.Errorf("trip_number %s, want %s", n, number)
		}
	}
	for _, number := range []string{"1", "2", "3"} {
		attack(number)
		r := admin(t, ts, "POST", "/api/admin/accounts/x/tripwire/reset", nil).json(t)["tripwire"].(map[string]any)
		if r["state"] != "armed" || fmt.Sprint(r["count"]) != "0" || fmt.Sprint(r["trips"]) != number {
			t.Errorf("after the reset: %v, want armed with %s trips", r, number)
		}
	}
	// They are the account's own, not those of its name.
	admin(t, ts, "DELETE", "/api/admin/accounts/x", nil)
	mustCreate(t, ts, map[string]any{"id": "x"})
	attack("1")
}

// Which accounts the tripwire disabled was known until the next restart, and an
// admin then found one that was off for no reason to be seen.
func TestAFrozenAccountSaysSo(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv, s.trip = s, NewTripwire(2, time.Minute, time.Hour, "freeze") })
	mustCreate(t, ts, map[string]any{"id": "x", "enabled": true, "frozen": true})
	frozen := func(on *Store) bool {
		t.Helper()
		a, ok := on.Get("x")
		if !ok {
			t.Fatal("the account is gone")
		}
		return a.Frozen
	}
	put := func(doc map[string]any) {
		t.Helper()
		if r := admin(t, ts, "PUT", "/api/admin/accounts/x", doc); r.status != 200 {
			t.Fatalf("PUT %v: %d %s", doc, r.status, r.body)
		}
	}
	if frozen(srv.store) {
		t.Error("a client can create an account that says it was frozen")
	}
	put(map[string]any{"enabled": false, "frozen": true})
	if frozen(srv.store) {
		t.Error("disabled by hand, and it says frozen")
	}
	put(map[string]any{"enabled": true})
	guess(t, ts, "x", 3)
	put(map[string]any{"name": "still frozen", "frozen": false})
	again, err := OpenStore(srv.store.path)
	if err != nil {
		t.Fatal(err)
	}
	if !frozen(srv.store) || !frozen(again) {
		t.Errorf("after a freeze and an edit: %v, after a restart: %v, want both true", frozen(srv.store), frozen(again))
	}
	put(map[string]any{"enabled": true})
	if frozen(srv.store) {
		t.Error("enabled again, and it still says frozen")
	}
	if b, _ := os.ReadFile(srv.store.path); strings.Contains(string(b), "frozen") {
		t.Error("an account that is not frozen has the field in its document")
	}
}

// Only enabling does it. An edit of the name must not open a locked account.
func TestAnEditDoesNotEndALock(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.trip = NewTripwire(2, time.Minute, time.Hour, "lock") })
	mustCreate(t, ts, map[string]any{"id": "x"})
	guess(t, ts, "x", 3)
	if r := admin(t, ts, "PUT", "/api/admin/accounts/x", map[string]any{"enabled": true, "name": "new"}); r.status != 200 {
		t.Fatalf("PUT: %d %s", r.status, r.body)
	}
	if got := guess(t, ts, "x", 1); got != "429" {
		t.Errorf("after an edit the locked account answers %s, want 429", got)
	}
}

// A refusal was counted only once its record was on disk, so every guess that
// came in meanwhile got past the gate: as many as there were connections.
func TestAGuessIsCountedBeforeItsRecordIsOnDisk(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, map[string]any{"id": "x"})
	_, release := blockSyncs(t, srv.audit, nil)
	written := func() uint64 {
		srv.audit.mu.Lock()
		defer srv.audit.mu.Unlock()
		return srv.audit.seq
	}
	const guesses = 20
	done := make(chan struct{}, guesses)
	for i := range guesses {
		before := written()
		go func() {
			call(t, ts, "POST", "/t/x/a2b", wrongToken, `{}`)
			done <- struct{}{}
		}()
		waitFor(t, fmt.Sprintf("the record of guess %d", i+1), func() bool { return written() > before })
	}
	release()
	for range guesses {
		<-done
	}
	if n := len(mtTrail(t, srv, "ingest.denied")); n != 6 {
		t.Errorf("%d of %d guesses were answered, want 6", n, guesses)
	}
}

// Guesses that arrive together were all past the gate before the first of them was
// counted, and each was told whether it was right.
func TestGuessesThatArriveTogether(t *testing.T) {
	for range 10 {
		var srv *Server
		ts := newAPI(t, func(s *Server) { srv = s })
		mustCreate(t, ts, map[string]any{"id": "x"})
		h := srv.routes()
		var told atomic.Int32
		var wg sync.WaitGroup
		begin := make(chan struct{})
		for range 200 {
			wg.Go(func() {
				r := httptest.NewRequest("POST", "/t/x/a2b", strings.NewReader(`{}`))
				r.Header.Set("Authorization", "Bearer "+wrongToken)
				w := httptest.NewRecorder()
				<-begin
				h.ServeHTTP(w, r)
				if w.Code == 401 {
					told.Add(1)
				}
			})
		}
		close(begin)
		wg.Wait()
		trips := mtTrail(t, srv, "tripwire.trip")
		if n := told.Load(); n < 1 || n > 6 || len(trips) != 1 {
			t.Fatalf("%d of 200 guesses were answered 401 and %d trips recorded, want at most 6 and one", n, len(trips))
		}
	}
}

// A freeze takes several disk syncs, and the account was open during all of them.
// The lock that closes it meanwhile must not outlive the freeze: an admin who
// enables the account would find it shut.
func TestAnAccountIsClosedWhileItsFreezeIsSaved(t *testing.T) {
	var srv *Server
	// A lock as short as this one is not what the freeze has to rely on.
	ts := newAPI(t, func(s *Server) { srv, s.trip = s, NewTripwire(2, time.Minute, time.Nanosecond, "freeze") })
	acct := mustCreate(t, ts, map[string]any{"id": "x"})
	right := func() string {
		r := call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{}`)
		return fmt.Sprint(r.status, " ", r.json(t)["code"])
	}
	guess(t, ts, "x", 2)
	works := srv.audit.syncFn
	entered, release := blockSyncs(t, srv.audit, nil)
	done := make(chan string)
	go func() { done <- guess(t, ts, "x", 1) }()
	<-entered
	written := func() uint64 {
		srv.audit.mu.Lock()
		defer srv.audit.mu.Unlock()
		return srv.audit.seq
	}
	before, got := written(), make(chan string, 1)
	go func() { got <- right() }()
	// Refused, it leaves a record, and waits for the disk as well.
	waitFor(t, "the request with the right token", func() bool { return len(got) > 0 || written() > before })
	release()
	if first := <-done; first != "401" {
		t.Errorf("the attempt that tripped it got %s, want 401", first)
	}
	if g := <-got; g != "429 account_locked" {
		t.Errorf("while the freeze was being saved, the right token got %s", g)
	}
	srv.audit.syncMu.Lock()
	srv.audit.syncFn = works
	srv.audit.syncMu.Unlock()

	if g := right(); g != "403 account_disabled" {
		t.Errorf("frozen, and the right token got %s", g)
	}
	if st := srv.trip.Status("x")["state"]; st != "tripped" {
		t.Errorf("frozen, and the tripwire is %v", st)
	}
	if r := admin(t, ts, "PUT", "/api/admin/accounts/x", map[string]any{"enabled": true}); r.status != 200 {
		t.Fatalf("PUT: %d %s", r.status, r.body)
	}
	if g := right(); g != "502 no_target" {
		t.Errorf("enabled again, and the right token got %s", g)
	}
}

// The end of one freeze is not the end of a later trip's lock.
func TestAFreezeEndsOnlyItsOwnLock(t *testing.T) {
	tw := NewTripwire(0, time.Minute, time.Hour, "freeze")
	first := tw.RecordDenied("x", "192.0.2.1")
	tw.Rearm("x") // an admin was quicker
	second := tw.RecordDenied("x", "192.0.2.1")
	tw.Frozen("x", first.Trips)
	if locked, _ := tw.Gate("x"); !locked {
		t.Error("the first freeze opened the account while the second was being saved")
	}
	tw.Frozen("x", second.Trips)
	if locked, _ := tw.Gate("x"); locked {
		t.Error("still locked after its own freeze")
	}
	tw.Frozen("never seen", 1) // nothing to do, and no panic
}

// The trail said that the tripwire had frozen an account that an admin had
// disabled, and the account's own document did not agree.
func TestAnAccountDisabledByHandIsNotFrozen(t *testing.T) {
	var srv *Server
	hook, alerts := alertHook(t)
	ts := newAPI(t, func(s *Server) {
		srv, s.trip = s, NewTripwire(2, time.Minute, time.Hour, "freeze")
		s.alerter = NewAlerter(hook, "", s.audit)
	})
	acct := mustCreate(t, ts, map[string]any{"id": "x", "enabled": false})
	guess(t, ts, "x", 3)
	if a := nextAlert(t, alerts); a["action_taken"] != "account was already disabled" {
		t.Errorf("the alert says %v", a["action_taken"])
	}
	if n := len(mtTrail(t, srv, "tripwire.trip")); n != 1 {
		t.Errorf("%d trips on the trail, want 1", n)
	}
	if recs := mtTrail(t, srv, "account.frozen"); len(recs) != 0 {
		t.Errorf("the trail says %v", recs)
	}
	if a, _ := srv.store.Get("x"); a.Frozen {
		t.Error("the document says frozen")
	}
	if r := call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{}`); r.status != 403 {
		t.Errorf("the right token got %d, want 403", r.status)
	}

	// One that was open is, and the trail says who did it.
	mustCreate(t, ts, map[string]any{"id": "open"})
	guess(t, ts, "open", 3)
	if a := nextAlert(t, alerts); a["action_taken"] != "account disabled" {
		t.Errorf("the alert for an open account says %v", a["action_taken"])
	}
	if recs := mtTrail(t, srv, "account.frozen"); len(recs) != 1 || recs[0]["account"] != "open" || recs[0]["by"] != "tripwire" {
		t.Errorf("the trail says %v, want one freeze by the tripwire", recs)
	}
}

// Nothing happens at the moment a lock runs out, so the console went on showing a
// quiet account as tripped until its next request.
func TestATripThatIsOverIsShownAsArmed(t *testing.T) {
	for _, mode := range []string{"lock", "alert"} {
		tw := NewTripwire(1, time.Minute, time.Hour, mode)
		tw.RecordDenied("x", "192.0.2.1")
		tw.RecordDenied("x", "192.0.2.1")
		if st := tw.Status("x"); st["state"] == "armed" || st["count"] != 2 {
			t.Errorf("%s: just tripped, and the state is %v", mode, st)
		}
		age(tw, "x", time.Hour)
		if st := tw.Status("x"); st["state"] != "armed" || st["count"] != 0 || st["trips"] != 1 {
			t.Errorf("%s: an hour later the state is %v", mode, st)
		}
		if tw.RecordDenied("x", "192.0.2.1") != nil || tw.RecordDenied("x", "192.0.2.1") == nil {
			t.Errorf("%s: it does not count from the beginning again", mode)
		}
	}
	// A freeze is over when an admin says so.
	tw := NewTripwire(0, time.Minute, time.Hour, "freeze")
	tw.Frozen("x", tw.RecordDenied("x", "192.0.2.1").Trips)
	age(tw, "x", time.Hour)
	if st := tw.Status("x")["state"]; st != "tripped" {
		t.Errorf("freeze: an hour later the state is %v", st)
	}
}

// A partner goes on sending the old token until it has the new one. Each of
// those counted as a guess, so rotating a token in use locked the account, for
// the other side as well.
func TestARetiredTokenIsRefusedButNoGuess(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	a, b := newMtPartner(t), newMtPartner(t)
	mustCreate(t, ts, mtDoc("rot", a, b, nil, nil))
	send := func(dir, tok string) int { return call(t, ts, "POST", "/t/rot/"+dir, tok, `{}`).status }

	fresh := admin(t, ts, "POST", "/api/admin/accounts/rot/rotate", map[string]string{"side": "a", "kind": "inbound"}).json(t)["token"].(string)
	for range 20 {
		if st := send("a2b", mtAIn); st != 401 {
			t.Fatalf("the retired token: %d", st)
		}
	}
	if x, y := send("a2b", fresh), send("b2a", mtBIn); x != 200 || y != 200 {
		t.Errorf("after 20 requests with the retired token: the new one %d, the other side %d", x, y)
	}
	if recs := mtTrail(t, srv, "ingest.denied"); len(recs) != 20 || recs[0]["reason"] != "retired_token" {
		t.Errorf("%d records, the first %v", len(recs), recs[0])
	}

	// A token replaced by an update is retired as well, on its own side only.
	doc := mtDoc("rot", a, b, nil, nil)
	doc["a"].(map[string]any)["inbound_token"] = ""
	doc["b"].(map[string]any)["inbound_token"] = "review-replaced-token-01"
	if r := admin(t, ts, "PUT", "/api/admin/accounts/rot", doc); r.status != 200 {
		t.Fatalf("PUT: %d %s", r.status, r.body)
	}
	for range 10 {
		send("b2a", mtBIn)
	}
	if st := send("a2b", fresh); st != 200 {
		t.Errorf("after 10 requests with a token replaced by an update: %d", st)
	}
	for range 6 {
		send("b2a", mtAIn) // the other side's old token is a guess here
	}
	if st := send("a2b", fresh); st != 429 {
		t.Errorf("guesses no longer lock the account: %d", st)
	}

	// Nothing of it outlives the account.
	admin(t, ts, "DELETE", "/api/admin/accounts/rot", nil)
	mustCreate(t, ts, mtDoc("rot", a, b, nil, nil))
	if srv.store.Retired("rot", "a", mtAIn) || srv.store.Retired("rot", "b", mtBIn) {
		t.Error("an account made later under the same id knows the old one's tokens")
	}
}

// interrupted runs act when the answer begins, which is after a request has
// loaded its account and before it writes down what became of it.
type interrupted struct {
	*httptest.ResponseRecorder
	act func()
}

func (w interrupted) WriteHeader(code int) {
	w.act()
	w.ResponseRecorder.WriteHeader(code)
}

func TestADeletedAccountStaysGone(t *testing.T) {
	for name, tok := range map[string]string{"refused": wrongToken, "answered": mtAIn} {
		var srv *Server
		ts := newAPI(t, func(s *Server) { srv = s })
		mustCreate(t, ts, mtDoc("gone", newMtPartner(t), newMtPartner(t), nil, nil))
		r := httptest.NewRequest("POST", "http://x/t/gone/a2b", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		srv.routes().ServeHTTP(interrupted{httptest.NewRecorder(), func() {
			if r := admin(t, ts, "DELETE", "/api/admin/accounts/gone", nil); r.status != 204 {
				t.Errorf("delete: %d", r.status)
			}
		}}, r)
		if rows := srv.stats.Snapshot().Accounts; len(rows) != 0 {
			t.Errorf("%s while it was deleted: it is back on the dashboard: %+v", name, rows)
		}
		if n := srv.trip.Status("gone")["count"]; n != 0 {
			t.Errorf("%s while it was deleted: %v refusals wait for the next account of that name", name, n)
		}
	}
}

// ---------------------------------------------------------------------------
// Alerts

// A webhook that fails once is tried again; one that fails twice is recorded.
func TestAlertRetryAndFailureRecord(t *testing.T) {
	shortAlertPause(t)
	if a := NewAlerter("http://127.0.0.1:1/", "", nil); a.client.Timeout <= 0 {
		t.Error("alert delivery has no timeout")
	}
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer hook.Close()
	audit := openGroupAudit(t)
	for _, to := range []string{hook.URL, closedPort(t)} {
		a := NewAlerter(to, "", audit)
		a.Send(map[string]any{"event": "tripwire"})
		if !a.Wait(20 * time.Second) {
			t.Fatal("still not delivered")
		}
	}
	trail := readTrail(t, audit.f.Name())
	if !strings.Contains(trail, `"attempt":2`) || strings.Count(trail, "alert.sent") != 1 || strings.Count(trail, "alert.failed") != 1 {
		t.Errorf("want a second attempt that succeeds and a recorded failure:\n%s", trail)
	}
}

// A receiver behind a proxy that is down answers with a code that has no name, and
// the record gave no reason at all.
func TestAlertFailureNamesTheStatus(t *testing.T) {
	for code, want := range map[int]string{522: "webhook returned 522", 404: "webhook returned 404 Not Found"} {
		if got := (&httpStatusError{code}).Error(); got != want {
			t.Errorf("%d: %q, want %q", code, got, want)
		}
	}
}

// Webhook URLs carry credentials wherever a URL has room for one. net/http
// writes the URL in its own way, so a search for the configured text misses it.
func TestAlertFailureNamesTheHostOnly(t *testing.T) {
	shortAlertPause(t)
	logs := captureLog(t)
	host := strings.TrimPrefix(closedPort(t), "http://")
	for _, to := range []string{
		"http://" + host + "/hooks/review-secret",
		"http://" + host + "/hook?sig=review-secret",
		"HTTP://" + host + "/hooks/review-secret",
		"http://review-secret:pw@" + host + "/hooks/review-secret",
		"http://" + host + "/hooks/review-secret|x",
	} {
		audit := openGroupAudit(t)
		a := NewAlerter(to, "", audit)
		a.Send(map[string]any{"event": "tripwire"})
		if !a.Wait(20 * time.Second) {
			t.Fatal("still not given up")
		}
		trail := readTrail(t, audit.f.Name())
		if !strings.Contains(trail, "alert.failed") || !strings.Contains(trail, "://"+host) {
			t.Errorf("%s: no record that names the host:\n%s", to, trail)
		}
		if strings.Contains(trail+logs.String(), "review-secret") {
			t.Errorf("%s: written down:\n%s%s", to, trail, logs.String())
		}
	}
}

// An alert is on its way for seconds, and an attack is when people restart
// things. What became of it was lost with the process.
func TestWaitingForAnAlert(t *testing.T) {
	var none *Alerter
	if !none.Wait(time.Nanosecond) {
		t.Error("without a webhook there is nothing to wait for")
	}
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { <-release }))
	defer hook.Close()
	audit := openGroupAudit(t)
	a := NewAlerter(hook.URL, "", audit)
	a.Send(map[string]any{"event": "tripwire"})
	if a.Wait(50 * time.Millisecond) {
		t.Error("said to be delivered while it was on its way")
	}
	close(release)
	if !a.Wait(20 * time.Second) {
		t.Fatal("not delivered")
	}
	if trail := readTrail(t, audit.f.Name()); !strings.Contains(trail, "alert.sent") {
		t.Errorf("no record when the wait was over:\n%s", trail)
	}
}

// With the trail unwritable the outcome has to be in the log at least.
func TestAnAlertThatCannotBeRecordedIsLogged(t *testing.T) {
	logs := captureLog(t)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer hook.Close()
	audit := openGroupAudit(t)
	audit.syncFn = func() error { return io.ErrShortWrite }
	a := NewAlerter(hook.URL, "", audit)
	a.Send(map[string]any{"event": "tripwire"})
	if !a.Wait(20 * time.Second) {
		t.Fatal("not delivered")
	}
	if !strings.Contains(logs.String(), "AUDIT WRITE FAILED (alert.sent)") {
		t.Errorf("not in the log:\n%s", logs.String())
	}
}

// Addresses were counted for as long as the process ran, so an alert could name a
// partner with an old token and not the attacker.
func TestAnAlertNamesThoseWhoTrippedIt(t *testing.T) {
	tw := NewTripwire(5, time.Minute, time.Hour, "lock")
	for i := range 2000 {
		// One every 40 seconds: the window is never empty and never full.
		if tw.RecordDenied("x", fmt.Sprintf("198.51.100.%d", i%250)) != nil {
			t.Fatal("tripped")
		}
		age(tw, "x", 40*time.Second)
	}
	var trip *TripInfo
	for trip == nil {
		trip = tw.RecordDenied("x", "203.0.113.66")
	}
	total := 0
	for _, ip := range trip.TopIPs {
		total += ip.Count
	}
	if first := trip.TopIPs[0]; first.IP != "203.0.113.66" || first.Count != 5 || total != trip.Count {
		t.Errorf("%d refusals, and the alert names %v", trip.Count, trip.TopIPs)
	}
}

// The second alert must name who attacked this time, not everyone since start.
func TestTripwireSecondCampaignNamesItsOwnAddresses(t *testing.T) {
	tw := NewTripwire(0, time.Minute, time.Hour, "alert")
	tw.RecordDenied("x", "192.0.2.1")
	age(tw, "x", time.Minute)
	info := tw.RecordDenied("x", "192.0.2.2")
	if info == nil || len(info.TopIPs) != 1 || info.TopIPs[0].IP != "192.0.2.2" {
		t.Errorf("got %+v", info)
	}
}
