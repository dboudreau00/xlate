package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tripwire tracks refused ingest attempts (401s) per account over a
// sliding window and fires once when the count exceeds the threshold.
//
// Semantics:
//   - keyed by account: credential guessing is an account-level signal,
//     and an attacker rotating source IPs must not evade it. The IPs of
//     the refusals that tripped it are for the alert, not for triggering.
//   - only 401s feed the counter. 403s (disabled account) are an admin
//     decision already; counting them would let a frozen account
//     re-alarm forever.
//   - one alert per trip. The state stays tripped until the lock expires
//     (mode "lock"), or until manual reset (modes "freeze" and "alert").
//
// Modes:
//   - lock   temporary lockout; ingest answers 429 + Retry-After until
//     the lock expires, then the counter re-arms. In-memory: a
//     restart clears it (documented).
//   - freeze account.Enabled is persisted false; 403 until an admin
//     re-enables it, which also re-arms. Survives restart. If the flag cannot
//     be saved the account is locked instead, as in mode lock. It is also
//     locked while the freeze is on its way to the disk.
//   - alert  notify only, no blocking.
type Tripwire struct {
	Threshold int
	Window    time.Duration
	LockFor   time.Duration
	Mode      string // lock | freeze | alert

	mu sync.Mutex
	m  map[string]*twState
}

// Everything the tripwire keeps is sized by attacker traffic, so it needs a
// ceiling. Only the newest Threshold+1 refusals can change the verdict, so older
// ones are dropped. Without this the slice grows to hold every refused attempt
// inside the window and the prune below re-scans all of them on every request:
// quadratic work under exactly the flood it exists to detect.
const (
	maxTripThreshold = 10000

	defaultTripLock = 15 * time.Minute
)

// sampleCap is the most refusals worth keeping for one account.
func (t *Tripwire) sampleCap() int {
	n := t.Threshold + 1
	if n < 1 {
		n = 1
	}
	if n > maxTripThreshold+1 {
		n = maxTripThreshold + 1
	}
	return n
}

type twState struct {
	refused     []refusal
	lockedUntil time.Time
	tripped     bool
	trips       int
}

// refusal keeps its address beside its time, so that an alert names those who
// tripped it. A tally of its own outlived the window: it named addresses that
// had done nothing for days, and once it was full not the attacker at all.
type refusal struct {
	at time.Time
	ip string
}

// TripInfo is handed to the server when a trip fires so it can audit,
// alert, and apply the mode's action.
type TripInfo struct {
	Account string
	Count   int
	FirstAt time.Time
	LastAt  time.Time
	TopIPs  []IPCount
	Trips   int
}

type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

func NewTripwire(threshold int, window, lockFor time.Duration, mode string) *Tripwire {
	return &Tripwire{Threshold: threshold, Window: window, LockFor: lockFor, Mode: mode, m: map[string]*twState{}}
}

// RecordDenied registers a refused attempt. It returns non-nil exactly
// once per trip: the moment the count first exceeds Threshold.
func (t *Tripwire) RecordDenied(account, ip string) *TripInfo {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	st := t.m[account]
	if st == nil {
		st = &twState{}
		t.m[account] = st
	}
	// Prune outside the window. The slice is capped at sampleCap, so this
	// is bounded work per call rather than a scan of the whole flood.
	cut := now.Add(-t.Window)
	st.refused = slices.DeleteFunc(st.refused, func(r refusal) bool { return !r.at.After(cut) })

	// A fully drained window re-arms an "alert"-mode account so a later
	// campaign alerts again. Without this an account alerts once per
	// process lifetime and every subsequent attack is silent. "freeze"
	// stays tripped on purpose: the account is disabled until an admin
	// enables it again (see Rearm), and "lock" re-arms in Gate when the lock
	// expires.
	if t.over(st, now) {
		st.rearm()
	}

	st.refused = append(st.refused, refusal{now, ip})
	if lim := t.sampleCap(); len(st.refused) > lim {
		// append handles the overlap; only the newest are retained.
		st.refused = append(st.refused[:0], st.refused[len(st.refused)-lim:]...)
	}
	if st.tripped || len(st.refused) <= t.Threshold {
		return nil
	}
	st.tripped = true
	st.trips++
	switch t.Mode {
	case "lock":
		st.lockedUntil = now.Add(t.lockFor())
	case "freeze":
		// Until the freeze is saved, which takes several disk syncs. Its length
		// is not that of -trip-lock, which may be shorter than those: Frozen
		// ends it, and Lock replaces it.
		st.lockedUntil = now.Add(defaultTripLock)
	}
	ips := map[string]int{}
	for _, r := range st.refused {
		ips[r.ip]++
	}
	return &TripInfo{
		Account: account,
		Count:   len(st.refused),
		FirstAt: st.refused[0].at,
		LastAt:  now,
		TopIPs:  topIPs(ips, 5),
		Trips:   st.trips,
	}
}

// over reports whether a trip has ended by itself: its lock has expired or, in
// mode alert, no refusal is left in the window. Nothing happens at that moment,
// so whoever looks next has to find out.
func (t *Tripwire) over(st *twState, now time.Time) bool {
	if !st.lockedUntil.IsZero() {
		return !now.Before(st.lockedUntil)
	}
	return st.tripped && t.Mode == "alert" && t.inWindow(st, now) == 0
}

// inWindow counts the refusals that are not older than the window.
func (t *Tripwire) inWindow(st *twState, now time.Time) (n int) {
	cut := now.Add(-t.Window)
	for _, r := range st.refused {
		if r.at.After(cut) {
			n++
		}
	}
	return n
}

// Gate reports whether ingest for the account is currently locked and,
// if so, for how much longer. An expired lock re-arms the counter.
func (t *Tripwire) Gate(account string) (locked bool, remaining time.Duration) {
	if t == nil {
		return false, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.m[account]
	if st == nil || st.lockedUntil.IsZero() {
		return false, 0
	}
	now := time.Now()
	if t.over(st, now) {
		st.rearm()
		return false, 0
	}
	return true, st.lockedUntil.Sub(now)
}

// rearm starts the count again but carries the cumulative trip count
// forward. It is the escalation signal — an account on its fifth trip is a
// different conversation from one on its first — and zeroing it made every
// alert read as "trip_number: 1".
func (st *twState) rearm() {
	*st = twState{trips: st.trips}
}

// Rearm clears counter, lock, and tripped flag, for an admin who asks for it or
// has just enabled the account: a freeze leaves the tripwire tripped, and tripped
// it neither counts nor alerts.
func (t *Tripwire) Rearm(account string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.m[account]; st != nil {
		st.rearm()
	}
}

// Lock closes an account in memory for the time of a lock, for a freeze that
// could not be saved. When it ends the tripwire is armed again, so the next
// trip tries the freeze once more.
func (t *Tripwire) Lock(account string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.m[account]; st != nil {
		st.lockedUntil = time.Now().Add(t.lockFor())
	}
}

// Frozen ends the lock that kept the account closed while its freeze was saved.
// The account is disabled now, and a lock left behind would keep it shut after an
// admin has enabled it. It stays tripped. trip is the number of the trip that was
// saved: the lock of a later one, after an admin was quicker, is not its own.
func (t *Tripwire) Frozen(account string, trip int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.m[account]; st != nil && st.trips == trip {
		st.lockedUntil = time.Time{}
	}
}

// lockFor is LockFor, or the default where -trip-lock has none that would lock:
// it is only checked at start for the mode that is named after it.
func (t *Tripwire) lockFor() time.Duration {
	if t.LockFor <= 0 {
		return defaultTripLock
	}
	return t.LockFor
}

// Forget drops everything about an account that is deleted, the number of its
// trips included. One made later under the same id begins at zero.
func (t *Tripwire) Forget(account string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, account)
}

// Status describes tripwire state for the admin API/UI.
func (t *Tripwire) Status(account string) map[string]any {
	if t == nil {
		return map[string]any{"state": "armed", "count": 0}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.m[account]
	if st == nil {
		return map[string]any{"state": "armed", "count": 0}
	}
	now := time.Now()
	if t.over(st, now) {
		st.rearm()
	}
	out := map[string]any{"state": "armed", "count": t.inWindow(st, now), "trips": st.trips}
	if st.tripped {
		out["state"] = "tripped"
	}
	if rem := st.lockedUntil.Sub(now); rem > 0 {
		out["state"] = "locked"
		out["unlock_in_sec"] = int(rem.Seconds())
	}
	return out
}

func topIPs(m map[string]int, n int) []IPCount {
	out := make([]IPCount, 0, len(m))
	for ip, c := range m {
		out = append(out, IPCount{IP: ip, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Alerter delivers alert payloads to a webhook, optionally HMAC-signed.
// An unauthenticated alert channel is spoofable, which defeats the point
// of a security signal — set a secret in anything beyond a lab.
type Alerter struct {
	URL    string
	Secret string
	client *http.Client
	audit  *AuditLog
	busy   sync.WaitGroup // deliveries not finished
}

func NewAlerter(url, secret string, audit *AuditLog) *Alerter {
	if url == "" {
		return nil
	}
	return &Alerter{URL: url, Secret: secret, audit: audit, client: &http.Client{
		Timeout: 5 * time.Second,
		// Same rule as the ingest client: never follow a redirect. Go
		// strips Authorization across origins but not X-Xlate-Signature,
		// so following one would hand a valid signature and the alert
		// body to whatever the Location names. post() treats the 3xx as
		// a failure, which lands in the audit trail as alert.failed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// alertPause is how long a failed delivery waits before its one retry. A test
// shortens it.
var alertPause = 2 * time.Second

// Send dispatches asynchronously with one retry. Alert delivery must
// never block or fail the data plane; outcomes land in the audit trail.
func (a *Alerter) Send(payload map[string]any) {
	if a == nil {
		return
	}
	a.busy.Go(func() {
		// A panic in a goroutine takes the whole process with it — the
		// handler's recover only covers the request goroutine. Alert
		// delivery must never be able to kill the gateway.
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic during alert delivery: %v", rec)
			}
		}()
		body, err := json.Marshal(payload)
		if err != nil {
			return
		}
		record := func(event string, detail map[string]any) {
			detail["url"], detail["event"] = redactURL(a.URL), payload["event"]
			if err := a.audit.Emit("system", event, detail); err != nil {
				log.Printf("AUDIT WRITE FAILED (%s): %v", event, err)
			}
		}
		attempt := 1
		if err = a.post(body); err != nil {
			time.Sleep(alertPause)
			attempt++
			err = a.post(body)
		}
		if err == nil {
			record("alert.sent", map[string]any{"attempt": attempt})
			return
		}
		why := redactErr(err, a.URL)
		log.Printf("alert delivery failed: %s: %s", redactURL(a.URL), why)
		record("alert.failed", map[string]any{"err": why})
	})
}

// Wait lets deliveries finish before the process ends, for at most limit, and
// reports whether they did. What becomes of an alert belongs on the trail, and
// an attack is a time when people restart things.
func (a *Alerter) Wait(limit time.Duration) bool {
	if a == nil {
		return true
	}
	done := make(chan struct{})
	go func() {
		a.busy.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(limit):
		return false
	}
}

// redactURL reduces a webhook or target URL to scheme://host for logs and the
// audit trail. Webhook URLs routinely carry the credential in the path
// or query (Slack, Discord, generic token-in-query receivers), and the
// trail's own rule is that credentials never appear in it.
func redactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable url)"
	}
	return u.Scheme + "://" + u.Host
}

// redactErr makes the error of an outbound request fit for a log: it keeps
// which host was called and what went wrong, and nothing either side sent.
//
// net/http puts the request's URL into the error, re-serialised and quoted, so
// that it can differ from the configured one in more than the query a GET adds.
// That part is therefore written anew, not searched for.
func redactErr(err error, rawURL string) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		s = fmt.Sprintf("%s %q: %v", ue.Op, redactURL(ue.URL), ue.Err)
	}
	if rawURL != "" {
		s = strings.ReplaceAll(s, rawURL, redactURL(rawURL))
	}
	// After the URL, net/http quotes what the other side sent if that was not
	// good HTTP: a status line, a header, a Location. That can be payload. What
	// it says in its own words about names, connections and certificates is not
	// quoted, and stays.
	if head, tail, ok := strings.Cut(s, `": `); ok {
		if why, _, quotes := strings.Cut(tail, `"`); quotes {
			s = head + `": ` + strings.TrimRight(why, " [(") + " …"
		}
	}
	return s
}

func (a *Alerter) post(body []byte) error {
	req, err := http.NewRequest(http.MethodPost, a.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "xlate/"+version)
	if a.Secret != "" {
		mac := hmac.New(sha256.New, []byte(a.Secret))
		mac.Write(body)
		req.Header.Set("X-Xlate-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &httpStatusError{resp.StatusCode}
	}
	return nil
}

type httpStatusError struct{ code int }

// The number is what counts: many codes, those of a proxy in front of a receiver
// that is down among them, have no name here.
func (e *httpStatusError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("webhook returned %d %s", e.code, http.StatusText(e.code)))
}
