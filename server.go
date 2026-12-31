package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	store      *Store
	logs       *Ring
	audit      *AuditLog
	trip       *Tripwire
	limiter    *RateLimiter
	alerter    *Alerter
	schemas    *SchemaStore
	stats      *Stats
	trustProxy bool
	adminToken string
	maxBody    int64
	client     *http.Client
	startedAt  time.Time
	adminHTML  []byte
	adminCSP   string
	work       workSlots

	// Admin-plane denials are audited coalesced, per source address: one
	// record opens a window, repeats inside it are counted, and the count is
	// written once the window is over (see noteAdminDenied). Uncoalesced, a
	// flood of bad admin tokens would grow the trail (and fsync) once per
	// probe; one window for everybody let one address hide behind another.
	adminDeniedMu sync.Mutex
	adminDenied   map[string]*deniedWindow

	// Accepted admin requests are coalesced too, per source address: the
	// address, and until when it needs no further record.
	adminSeenMu sync.Mutex
	adminSeen   map[string]time.Time
}

// upstreamPing is how long an HTTP/2 connection to a destination may be silent
// before it is asked for a sign of life, and how long that may take. A test
// shortens it.
var upstreamPing = 15 * time.Second

func NewServer(store *Store, logs *Ring, adminToken string, maxBody int64, adminHTML []byte) *Server {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0, // governed by per-request context
		// An account sends everything to one host, and net/http keeps only two
		// idle connections per host unless told otherwise: past two requests in
		// flight nearly every one would pay for a new connection. There is no
		// cap across all hosts, because with several busy destinations that
		// would be the lower one and bring the reconnecting back.
		MaxIdleConns:        0,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		// HTTP/2 puts every request to a destination on one connection. When its
		// other end goes away without a word (a failover, a firewall that forgot
		// the flow) nothing tells, and each request waits out its timeout on it
		// until the system gives up, after about 15 minutes. So a silent one is
		// asked, and replaced if it does not answer.
		HTTP2: &http.HTTP2Config{SendPingTimeout: upstreamPing, PingTimeout: upstreamPing},
	}
	return &Server{
		store:       store,
		logs:        logs,
		limiter:     NewRateLimiter(),
		schemas:     NewSchemaStore(),
		stats:       NewStats(),
		adminSeen:   map[string]time.Time{},
		adminDenied: map[string]*deniedWindow{},
		adminToken:  adminToken,
		maxBody:     maxBody,
		startedAt:   time.Now(),
		adminHTML:   adminHTML,
		adminCSP:    consoleCSP(adminHTML),
		work:        newWorkSlots(),
		client: &http.Client{
			Transport: transport,
			// Never follow redirects on forwarded requests; hand the 3xx
			// back to the caller instead of replaying the request.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Data plane. Every method reaches the handler: which ones a side may use
	// is that side's setting, so the 405 is answered there, once the account
	// is known.
	mux.HandleFunc("/t/{id}/{dir}", s.handleIngest)

	// Control plane.
	mux.HandleFunc("GET /api/admin/accounts", s.admin(s.handleAccountsList))
	mux.HandleFunc("POST /api/admin/accounts", s.admin(s.handleAccountCreate))
	mux.HandleFunc("GET /api/admin/accounts/{id}", s.admin(s.handleAccountGet))
	mux.HandleFunc("PUT /api/admin/accounts/{id}", s.admin(s.handleAccountUpdate))
	mux.HandleFunc("DELETE /api/admin/accounts/{id}", s.admin(s.handleAccountDelete))
	mux.HandleFunc("POST /api/admin/accounts/{id}/rotate", s.admin(s.handleRotate))
	mux.HandleFunc("POST /api/admin/accounts/{id}/test", s.admin(s.handleTest))
	mux.HandleFunc("GET /api/admin/accounts/{id}/discover", s.admin(s.handleDiscoverStatus))
	mux.HandleFunc("POST /api/admin/accounts/{id}/discover", s.admin(s.handleDiscoverSet))
	mux.HandleFunc("DELETE /api/admin/accounts/{id}/discover", s.admin(s.handleDiscoverReset))
	mux.HandleFunc("POST /api/admin/accounts/{id}/tripwire/reset", s.admin(s.handleTripwireReset))
	mux.HandleFunc("GET /api/admin/tripwire", s.admin(s.handleTripwireStatus))
	mux.HandleFunc("GET /api/admin/logs", s.admin(s.handleLogs))
	mux.HandleFunc("GET /api/admin/stats", s.admin(s.handleStats))

	// UI + health.
	mux.HandleFunc("GET /admin/", s.handleAdminUI)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})

	// Wrong-method and unknown-route fallbacks. ServeMux answers both
	// with plain text by default, which would be the only two responses
	// in the whole API that are not the documented JSON envelope.
	mux.HandleFunc("/api/admin/accounts", methodNotAllowed("GET", "POST"))
	mux.HandleFunc("/api/admin/accounts/{id}", methodNotAllowed("GET", "PUT", "DELETE"))
	mux.HandleFunc("/api/admin/accounts/{id}/rotate", methodNotAllowed("POST"))
	mux.HandleFunc("/api/admin/accounts/{id}/test", methodNotAllowed("POST"))
	mux.HandleFunc("/api/admin/accounts/{id}/discover", methodNotAllowed("GET", "POST", "DELETE"))
	mux.HandleFunc("/api/admin/accounts/{id}/tripwire/reset", methodNotAllowed("POST"))
	mux.HandleFunc("/api/admin/tripwire", methodNotAllowed("GET"))
	mux.HandleFunc("/api/admin/logs", methodNotAllowed("GET"))
	mux.HandleFunc("/api/admin/stats", methodNotAllowed("GET"))
	mux.HandleFunc("/admin/", methodNotAllowed("GET"))
	mux.HandleFunc("/healthz", methodNotAllowed("GET"))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		jsonErrorCode(w, http.StatusNotFound, "not_found", "no such route")
	})

	return s.recovered(timedWrites(s.readToTheEnd(mux)))
}

const (
	// writeTimeout is how long a write may wait on a client that is not
	// reading.
	writeTimeout = 60 * time.Second
	// writePiece is how much of a body goes out under one deadline: a slow
	// client gets a new one for every piece it takes.
	writePiece = 64 << 10
)

// responseWriteTimeout is writeTimeout; a test shortens it.
var responseWriteTimeout = writeTimeout

// armWrite gives the next write its deadline. The error is dropped: a writer
// without deadlines (a test recorder) needs none, and a dead connection shows
// at the write itself.
func armWrite(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(responseWriteTimeout))
}

// disarmWrite lifts it, for a handler about to wait on something else. Over
// HTTP/2 a deadline that passes resets the stream even if nothing is being
// written, and arming it again does not bring the stream back.
func disarmWrite(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

// timedWrites arms the deadline for every request, which covers the answers
// that are not written through pacedWriter (the mux's redirects, a bare 204).
func timedWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		armWrite(w)
		next.ServeHTTP(w, r)
	})
}

// readToTheEnd takes in what a handler has left of a request body, because most
// refusals (a wrong token, a locked account) are given before it is read. When the
// connection is to close after the answer, which HTTP/1.0 and "Connection: close"
// ask for, the system resets it over the unread bytes, and many callers see that
// in place of the answer. On a connection that stays open net/http reads on by
// itself. ReadTimeout bounds how long it may take.
func (s *Server) readToTheEnd(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		// A body that is too long is not worth the wait, and a caller that asked
		// first (Expect: 100-continue) has not sent any.
		if r.Close && r.ContentLength != 0 && r.ContentLength <= s.maxBody && r.Header.Get("Expect") == "" {
			_, _ = io.CopyN(io.Discard, r.Body, s.maxBody)
		}
	})
}

// pacedWriter writes a response body in pieces, each under a deadline of its
// own. A client that stops reading is dropped; one that reads slowly gets the
// whole body.
type pacedWriter struct{ w http.ResponseWriter }

func (p pacedWriter) Write(b []byte) (int, error) {
	sent := 0
	for {
		piece := b[sent:min(len(b), sent+writePiece)]
		armWrite(p.w)
		n, err := p.w.Write(piece)
		sent += n
		if err != nil || sent >= len(b) {
			return sent, err
		}
	}
}

// methodNotAllowed answers 405 with an Allow header and the standard
// error envelope.
func methodNotAllowed(allowed ...string) http.HandlerFunc {
	allow := strings.Join(allowed, ", ")
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", allow)
		jsonErrorCode(w, http.StatusMethodNotAllowed, "method_not_allowed",
			"method not allowed; try "+allow)
	}
}

// recovered converts handler panics into a clean 500 instead of a dropped
// connection. The stack goes to the server log and an audit record only —
// never to the wire.
func (s *Server) recovered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				path := safeLogValue(r.URL.Path, 200)
				log.Printf("panic serving %s %s: %v\n%s", safeLogValue(r.Method, 16), path, rec, debug.Stack())
				s.auditEmit("system", "server.panic", map[string]any{
					"method": safeLogValue(r.Method, 16), "path": path, "panic": fmt.Sprint(rec),
				})
				jsonErrorCode(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// auditEmit shields the data plane from audit I/O failures: they are
// loud in the server log but never fail a request. It reports whether the
// record was written.
func (s *Server) auditEmit(actor, event string, detail map[string]any) bool {
	err := s.audit.Emit(actor, event, detail)
	if err != nil {
		log.Printf("AUDIT WRITE FAILED (%s): %v", event, err)
	}
	return err == nil
}

// auditRejected records an admin mutation that was refused, and answers
// the caller. Successful mutations were already audited; refused ones
// left no trace anywhere, so a client looping on a typo'd field was
// invisible server-side.
//
// Only field NAMES are recorded. An unknown field can carry a
// credential — "inbound_tokenn" with a real token in it is exactly the
// mistake this catches — so the value never reaches the log or the
// trail. Names are sanitised and bounded by FieldNames.
func (s *Server) auditRejected(w http.ResponseWriter, r *http.Request, account string, err error) {
	var ve ValidationErrors
	if !errors.As(err, &ve) {
		ve = ValidationErrors{{Message: err.Error(), kind: kindBadRequest}}
	}
	var (
		reason = ve.Kind()
		fields = ve.FieldNames()
		ip     = s.clientIP(r)
		path   = safeLogValue(r.URL.Path, 256)
		method = safeLogValue(r.Method, 16)
	)
	log.Printf("admin %s %s rejected from %s: %s %v", method, path, ip, reason, fields)
	s.auditEmit("admin", "account.rejected", map[string]any{
		"account": safeLogValue(account, 64),
		"method":  method,
		"path":    path,
		"ip":      ip,
		"reason":  reason,
		"fields":  fields,
	})
	writeValidationError(w, err)
}

// ---------------------------------------------------------------------------
// Data plane

// logSegment is a path segment as the activity log keeps it. The log holds it
// before anything is checked, so it is bounded and cleaned, and one that was
// changed ends in an ellipsis so it cannot pass for the account it resembles.
// The result is a copy: a substring would keep the whole request line alive.
func logSegment(seg string, max int) string {
	c := safeLogValue(seg, max)
	if c != seg {
		c = strings.TrimSuffix(c, "…") + "…"
	}
	return c
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := r.PathValue("id")
	dirStr := r.PathValue("dir")

	entry := LogEntry{Time: start.UTC(), Account: logSegment(id, maxAccountIDLen), Direction: logSegment(dirStr, 16), Method: safeLogValue(r.Method, 16)}
	defer func() {
		entry.LatencyMs = time.Since(start).Milliseconds()
		s.logs.Add(entry)
		s.stats.Record(entry)
		if entry.AccountKnown && !s.store.Has(id) {
			// Deleted while this was in flight. The delete has cleared the
			// counters already, or is about to; asked in this order, one of the
			// two sees the other's work.
			s.stats.Forget(id)
		}
	}()

	ip := s.clientIP(r)
	fail := func(status int, code, msg string) {
		entry.Status = status
		if status >= 500 || status == http.StatusUnauthorized {
			entry.Err = msg
		}
		jsonErrorCode(w, status, code, msg)
	}

	dir, ok := ParseDirection(dirStr)
	if !ok {
		fail(http.StatusNotFound, "bad_direction", "direction must be a2b or b2a")
		return
	}
	acct, ok := s.store.Get(id)
	if !ok {
		fail(http.StatusNotFound, "not_found", "unknown account")
		return
	}
	entry.AccountKnown = true

	from, to := acct.A, acct.B
	if dir == BtoA {
		from, to = acct.B, acct.A
	}
	// A method this side may not send is refused before the tripwire gate and
	// before authentication, which is where a wrong method has always been
	// refused. It is no credential guess, so it must not feed the tripwire, and
	// it must cost nothing: no audit record, no rate-limit token.
	method, known := dataMethod(r.Method)
	if !known || !from.allows(method) {
		allow := strings.Join(from.methodList(), ", ")
		w.Header().Set("Allow", allow)
		fail(http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed; try "+allow)
		return
	}

	// Tripwire gate sits in front of authentication: while locked, the
	// endpoint answers 429 to every caller, valid credentials included.
	// That is the point of a lockout — during an active credential-
	// guessing burst the safe state is closed.
	shut := func() bool {
		locked, rem := s.trip.Gate(id)
		if !locked {
			return false
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(rem.Seconds())+1))
		entry.Status = http.StatusTooManyRequests
		entry.Err = "tripwire locked"
		s.auditEmit("account:"+id, "ingest.blocked", map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip, "unlock_in_sec": int(rem.Seconds()) + 1,
		})
		jsonErrorCode(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked")
		return true
	}
	if shut() {
		return
	}

	valid := from.InboundToken != "" && tokenEqual(bearerFrom(r), from.InboundToken)
	detail := map[string]any{"account": id, "dir": dirStr, "method": method, "ip": ip}
	var trip *TripInfo
	if !valid {
		side := "a"
		if dir == BtoA {
			side = "b"
		}
		if s.store.Retired(id, side, bearerFrom(r)) {
			// The token from before the last rotation. A partner that has not
			// changed over yet is not guessing, and counting it would lock the
			// account for both sides every time a token in use is rotated.
			detail["reason"] = "retired_token"
		} else if trip = s.trip.RecordDenied(id, ip); !s.store.Has(id) {
			// Deleted meanwhile: an account made later under the same id must
			// not begin with somebody else's refusals.
			s.trip.Forget(id)
			trip = nil
		}
	}
	// Asked again, because the account may have been locked since the first time.
	// Of many guesses that arrive together all are past the gate at once, and the
	// answers would say which of them was right. The one that trips gets its 401.
	if trip == nil && shut() {
		return
	}
	if !valid {
		w.Header().Set("WWW-Authenticate", `Bearer realm="xlate"`)
		fail(http.StatusUnauthorized, "auth_invalid", "invalid token")
		// Counted first, written second. The write waits for the disk, and every
		// guess that arrived in the meantime used to get past the gate.
		s.auditEmit("account:"+id, "ingest.denied", detail)
		if trip != nil {
			s.onTrip(trip)
		}
		return
	}
	if !acct.Enabled {
		fail(http.StatusForbidden, "account_disabled", "account disabled")
		s.auditEmit("account:"+id, "ingest.denied", map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip, "reason": "disabled",
		})
		return
	}
	// The rate limit comes after authentication on purpose: account ids are
	// not secrets, so metering anonymous traffic would let anyone who has
	// read one spend the partner's allowance. Floods without credentials are
	// the tripwire's business. It also comes before the body is read, so a
	// refused request costs almost nothing.
	if refusal := s.limiter.Allow(id, dir, acct.RateLimitPerMin); refusal != nil {
		secs := int(refusal.RetryAfter.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		entry.Status = http.StatusTooManyRequests
		entry.Err = "rate limited"
		entry.RateLimited = true
		if refusal.Report && !s.auditEmit("account:"+id, "ingest.limited", map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip,
			"limit_per_min": acct.RateLimitPerMin, "refused": refusal.Suppressed,
		}) {
			s.limiter.Unreported(id, dir, refusal.Suppressed)
		}
		jsonErrorCode(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
		return
	}
	// Correlation headers are forwarded verbatim to the destination and
	// the caller is the opposite party, not an operator: refuse values
	// that could not legally be written into an outbound header.
	if err := validateCorrelationHeaders(r); err != nil {
		entry.Status = http.StatusBadRequest
		writeValidationError(w, err)
		return
	}

	body, err := readLimited(w, r, s.maxBody)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fail(http.StatusRequestEntityTooLarge, "payload_too_large", fmt.Sprintf("body exceeds %d bytes", s.maxBody))
		} else {
			fail(http.StatusBadRequest, "bad_body", "could not read body")
		}
		return
	}

	// From here to the answer nothing is written for a while: a place to work in
	// and the destination may each take longer than writeTimeout.
	disarmWrite(w)
	free, ok := s.work.take(r.Context(), len(body))
	if !ok && stopping(r) {
		// Not sent, and the caller is still there: a 400 would tell it that
		// something is wrong with the request.
		s.hungUp(w, r, &entry, id, dirStr, method)
		return
	}
	if !ok {
		entry.Status, entry.Err = statusHungUp, "the caller hung up"
		jsonErrorCode(w, http.StatusBadRequest, "bad_body", "could not read body")
		return
	}
	defer free()
	w = freeing{w, free}

	// POST, PUT and PATCH carry a JSON object, or an array where a row of the
	// map addresses one ("[].sku"). GET and DELETE carry no body, so their input
	// is the query string, translated as the same kind of object.
	// The query of a POST, PUT or PATCH is not read, as it never has been.
	var payload map[string]any
	query := !methodHasBody(method)
	if query {
		if len(body) > 0 {
			entry.Status = http.StatusBadRequest
			writeValidationError(w, ValidationErrors{{Field: "body",
				Message: method + " carries no body; send the parameters in the query string"}})
			return
		}
		entry.ReqBytes = len(r.URL.RawQuery)
		if payload, err = queryPayload(r.URL.RawQuery); err != nil {
			entry.Status = http.StatusBadRequest
			writeValidationError(w, err)
			return
		}
	} else {
		entry.ReqBytes = len(body)
		rooted := addressesRoot(acct.Map, dir)
		if payload, err = decodeBody(body, rooted); err != nil {
			msg := "body must be a single JSON object"
			if rooted {
				msg = "body must be a single JSON object or array"
			}
			if errors.Is(err, errNotUTF8) {
				msg = "body must be encoded in UTF-8"
			}
			fail(http.StatusBadRequest, "bad_json", msg)
			return
		}
	}

	// Record the payload's shape while onboarding. This runs before
	// Translate, which mutates the payload in place, and before the
	// no_target check below — the whole point is to learn a partner's
	// vocabulary from the requests they send while the account is still
	// half-wired. Paths and types only; never a value.
	if acct.discovering() {
		entry.shapeGen = s.logs.Gen()
		entry.Fields = s.schemas.Observe(acct.ID, dir, payload)
	}
	if acct.DiscoverUntil != nil && s.schemas.Has(acct.ID) {
		// The window may have run out since the last request, and nobody may read
		// the status for a long time. Or it was closed since this request began,
		// and then what was just written down came too late. Asked in this order,
		// whoever is later, this or the one who closes it, does the forgetting.
		s.forgetIfClosed(acct.ID)
	}

	// Checked after decoding so an unwired account still yields its
	// schema to discovery. A request that cannot be forwarded is still a
	// request you can learn the field names from.
	if to.TargetURL == "" {
		fail(http.StatusBadGateway, "no_target", "destination side has no target_url configured")
		return
	}

	// A query carries filters and selectors. One that fails to convert and
	// travels on raw can be ignored by the destination, which widens what a GET
	// returns or a DELETE removes, so a query is always strict.
	tres := Translate(payload, acct.Map, dir, TranslateOptions{DropUnmapped: acct.DropUnmapped, Strict: acct.StrictTransforms || query})
	entry.Applied = tres.Applied
	entry.Warnings = tres.Warned
	if len(tres.Refused) > 0 {
		// An array the map addresses cannot be translated as mapped: too long,
		// not an array, or holding something that is not an object. Strict or
		// not, nothing is forwarded, because passing it on would show the
		// destination the sender's own field names. The sender is told which
		// of its own paths and why, never a value.
		refused := boundedRefusals(tres.Refused)
		entry.Status = http.StatusUnprocessableEntity
		entry.Err = "array refused"
		s.auditEmit("account:"+id, "ingest.rejected", map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip, "reason": "array", "fields": refusalPaths(refused),
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  "one or more arrays could not be translated as mapped",
			"code":   "array_invalid",
			"fields": refused,
		})
		return
	}
	if query && acct.DropUnmapped {
		// Translate has taken out of the payload what the map names. A parameter
		// that is still there would be dropped, and a request without one of its
		// filters asks for more than its sender meant: a DELETE for everything.
		if err := unmappedParams(payload); err != nil {
			entry.Status, entry.Err = http.StatusBadRequest, "query: parameter not mapped"
			writeValidationError(w, err)
			return
		}
	}
	if len(tres.Failed) > 0 || (query && len(tres.Blocked) > 0) {
		// Strict mode: nothing is forwarded. The sender is told which of its
		// own fields could not be converted. Never the destination's names
		// and never a value; the trail gets names only, like every record.
		//
		// A parameter that cannot go where the map says would travel on under
		// the name its sender gave it. In a query that is refused as well.
		reason, paths := "transform", tres.Failed
		msg, why := "one or more fields could not be converted to the destination's format", "value does not match its declared format"
		entry.Err = "strict: transform refused"
		if len(paths) == 0 {
			reason, paths = "blocked", tres.Blocked
			msg, why = "one or more parameters could not be placed as mapped", "another parameter is where the map puts this one"
			entry.Err = "query: parameter blocked"
		}
		entry.Status = http.StatusUnprocessableEntity
		s.auditEmit("account:"+id, "ingest.rejected", map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip, "reason": reason, "fields": boundedPaths(paths),
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  msg,
			"code":   "transform_failed",
			"fields": pathErrors(paths, why),
		})
		return
	}

	// A bodied method forwards the translated object. GET and DELETE forward
	// it as query parameters appended to the target's own. Scheme, host and
	// path are always the operator's: the caller adds encoded parameters and
	// nothing else.
	var (
		target  = to.TargetURL
		outBody io.Reader
	)
	if query {
		vals, err := queryValues(tres.Out)
		if err != nil {
			fail(http.StatusInternalServerError, "internal", "could not encode translated query")
			return
		}
		if target, err = withQuery(to.TargetURL, vals); errors.Is(err, errQueryClash) {
			entry.Status = http.StatusBadRequest
			writeValidationError(w, ValidationErrors{{Field: "query", Message: "contains a parameter that cannot be forwarded"}})
			return
		} else if err != nil {
			fail(http.StatusBadGateway, "bad_target", "invalid destination target_url")
			return
		}
	} else {
		b, err := json.Marshal(bodyOf(tres.Out))
		if err != nil {
			fail(http.StatusInternalServerError, "internal", "could not encode translated payload")
			return
		}
		outBody = bytes.NewReader(b)
	}

	ctx, cancel := context.WithTimeout(r.Context(), acct.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, outBody)
	if err != nil {
		fail(http.StatusBadGateway, "bad_target", "invalid destination target_url")
		return
	}
	if outBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "xlate/"+version)
	if to.OutboundToken != "" {
		req.Header.Set("Authorization", "Bearer "+to.OutboundToken)
	}
	// Correlation headers pass through untouched (validated above).
	for _, h := range correlationHeaders {
		v := r.Header.Get(h)
		if v == "" {
			continue
		}
		if h == idempotencyKey {
			// net/http takes a request with this header for one it may send
			// again by itself, once for every idle connection that breaks before
			// an answer. The destination acts each time, and one record shows
			// for all of them. It knows the header by this spelling only, and to
			// whoever receives it the letter case means nothing.
			h = strings.ToLower(h)
		}
		req.Header[h] = []string{v}
	}

	free()
	resp, err := s.client.Do(req)
	if err != nil && r.Context().Err() != nil {
		s.hungUp(w, r, &entry, id, dirStr, method)
		return
	}
	if err != nil {
		// Detail goes to activity/audit logs only; the caller is the
		// opposite party and does not need our internal topology.
		// net/http embeds the request URL in the error, and target URLs
		// can carry a credential in the query; redact before it is stored.
		redacted := truncate(redactErr(err, to.TargetURL), 240)
		entry.Status = http.StatusBadGateway
		entry.Err = redacted
		s.auditEmit("account:"+id, "ingest.error", map[string]any{
			"account": id, "dir": dirStr, "method": method, "kind": classifyNetErr(err), "err": redacted,
		})
		jsonErrorCode(w, http.StatusBadGateway, "upstream_failed", "upstream request failed")
		return
	}
	defer resp.Body.Close()
	entry.Upstream = resp.StatusCode
	// From here on the destination has the request and may have acted on it, so
	// an answer that cannot be relayed still leaves a record.
	//
	// The caller gets a 502 for it, unless the destination refused the request.
	// That refusal keeps its status and its Retry-After: as a 502 it would look
	// like a failure worth trying again.
	withheld := func() int {
		if resp.StatusCode < 400 {
			return http.StatusBadGateway
		}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		return resp.StatusCode
	}
	unusable := func(kind, code, msg string) {
		fail(withheld(), code, msg)
		entry.Err = msg // a 4xx has none by itself, and would look relayed
		s.auditEmit("account:"+id, "ingest.error", map[string]any{
			"account": id, "dir": dirStr, "method": method, "kind": kind, "upstream": resp.StatusCode,
		})
	}
	if resp.StatusCode < 200 {
		// Not a final status. Relaying it would panic in WriteHeader (below
		// 100) or leave the caller waiting for the real answer.
		unusable("status", "upstream_failed", "upstream request failed")
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBody+1))
	if err != nil && r.Context().Err() != nil {
		s.hungUp(w, r, &entry, id, dirStr, method)
		return
	}
	if err != nil {
		unusable("read", "upstream_read", "error reading upstream response")
		return
	}
	if int64(len(respBody)) > s.maxBody {
		unusable("oversize", "upstream_oversize", "upstream response too large")
		return
	}
	entry.RespBytes = len(respBody)

	// refuse withholds an answer the caller could not read in its own words. The
	// destination has already acted on the request, so this cannot undo it. It
	// keeps a value in the wrong representation, or the destination's own field
	// names, from reaching the caller, who is told that the answer was unusable
	// and nothing about it.
	refuse := func(reason string, fields []string, why string) {
		status := withheld()
		entry.Status, entry.Err = status, why
		detail := map[string]any{
			"account": id, "dir": dirStr, "method": method, "ip": ip, "reason": reason, "upstream": resp.StatusCode,
		}
		if len(fields) > 0 {
			detail["fields"] = fields
		}
		s.auditEmit("account:"+id, "ingest.rejected", detail)
		jsonErrorCode(w, status, "upstream_invalid", "upstream response could not be converted")
	}

	// A relayed redirect keeps its Location, or the caller gets a bare 3xx it
	// cannot act on. But a server that redirects repeats the query it was called
	// with, in the Location and often in the body, and the target's own query is
	// where an operator may have put a credential. So with one there, the
	// Location goes without a query and the body does not go at all.
	location := ""
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location = resp.Header.Get("Location")
		if hasQuery(to.TargetURL) {
			location, respBody = withoutQuery(location), nil
		}
	}

	// Reverse-map JSON object responses so the caller reads its own
	// vocabulary on the return leg. Anything else passes through raw. The body
	// decides, not its label: frameworks send JSON as text/plain, as text/html
	// or with no Content-Type at all, and going by that would hand the caller
	// the destination's field names. The first byte keeps text and HTML away
	// from the decoder.
	ct := resp.Header.Get("Content-Type")
	outResp := respBody
	rooted := addressesRoot(acct.Map, dir.Reverse())
	// A byte order mark is not part of the document, and the decoder refuses it.
	doc := trimMarks(respBody)
	// Compressed in a way net/http did not ask for and does not undo, a body
	// cannot be told apart from a document, let alone read. The label alone does
	// not say so: some servers put the character set there, or "none". Text is
	// not compressed, and what is compressed is not text.
	encoding := resp.Header.Get("Content-Encoding")
	unread := encoding != "" && !strings.EqualFold(encoding, "identity") && notText(respBody)
	if unread {
		w.Header().Set("Content-Encoding", encoding)
	}
	if first := openingByte(doc); !unread && (first == '{' || (rooted && first == '[')) {
		free, ok := s.work.take(r.Context(), len(doc))
		if !ok {
			s.hungUp(w, r, &entry, id, dirStr, method)
			return
		}
		defer free()
		w = freeing{w, free}
		rm, err := decodeBody(doc, rooted)
		if unread = err != nil; !unread {
			rr := Translate(rm, acct.Map, dir.Reverse(), TranslateOptions{Strict: acct.StrictTransforms})
			// Return-leg warnings count too. Dropping them made a permanently
			// broken response format invisible: the value failed open on every
			// request and nothing said so.
			entry.Warnings += rr.Warned
			if len(rr.Refused) > 0 {
				refuse("response_array", refusalPaths(boundedRefusals(rr.Refused)), "array: response refused")
				return
			}
			if len(rr.Failed) > 0 {
				refuse("response_transform", boundedPaths(rr.Failed), "strict: response transform refused")
				return
			}
			if b, err := json.Marshal(bodyOf(rr.Out)); err == nil {
				outResp = b
				entry.Applied += rr.Applied
			}
		}
		free()
	}
	if unread && len(acct.Map) > 0 {
		// It may well be a document in the destination's field names, with its
		// values unconverted. That is what strict is there to stop; without it
		// the answer crosses as it came, and the warning says so.
		if acct.StrictTransforms {
			w.Header().Del("Content-Encoding")
			refuse("response_unreadable", nil, "strict: response could not be read")
			return
		}
		entry.Warnings++
	}

	if ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	if location != "" {
		w.Header().Set("Location", location)
	}
	// The actionable half of a relayed 429 or 503.
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		w.Header().Set("Retry-After", ra)
	}
	w.Header().Set("X-Xlate-Applied", strconv.Itoa(entry.Applied))
	if entry.Warnings > 0 {
		w.Header().Set("X-Xlate-Warnings", strconv.Itoa(entry.Warnings))
	}
	entry.Status = resp.StatusCode
	s.auditEmit("account:"+id, "ingest.ok", map[string]any{
		"account": id, "dir": dirStr, "method": method, "upstream": resp.StatusCode,
		"req_bytes": entry.ReqBytes, "resp_bytes": entry.RespBytes,
		"applied": entry.Applied, "warnings": entry.Warnings,
	})
	w.WriteHeader(resp.StatusCode)
	_, _ = pacedWriter{w}.Write(outResp)
}

// statusHungUp is how the activity log shows a request whose caller did not
// wait for the answer. It is the number nginx uses for it.
const statusHungUp = 499

// stopping reports whether the request was cut by a stop, and not by its caller.
func stopping(r *http.Request) bool { return errors.Is(context.Cause(r.Context()), errStopping) }

// hungUp records a forward that ended because its caller went away, or because a
// stop could not wait for it any longer. The destination may have the request and
// may have acted on it. It is not at fault, so this must not count as one of its
// failures. What is written reaches a caller that was cut, and one that closed
// its sending side and still listens.
func (s *Server) hungUp(w http.ResponseWriter, r *http.Request, entry *LogEntry, id, dir, method string) {
	kind := "caller_gone"
	entry.Status, entry.Err = statusHungUp, "the caller hung up"
	if stopping(r) {
		kind, entry.Err = "stopped", "cut by a stop"
	}
	s.auditEmit("account:"+id, "ingest.error", map[string]any{
		"account": id, "dir": dir, "method": method, "kind": kind,
	})
	jsonErrorCode(w, http.StatusBadGateway, "upstream_failed", "upstream request failed")
}

// onTrip runs the tripwire procedure: audit first (fsynced), then alert,
// then the configured containment action. Ordering is deliberate — the
// forensic record must exist before anything that can fail or block.
func (s *Server) onTrip(info *TripInfo) {
	action := s.trip.Mode
	s.auditEmit("system", "tripwire.trip", map[string]any{
		"account": info.Account, "count": info.Count, "window_sec": int(s.trip.Window.Seconds()),
		"mode": action, "top_ips": info.TopIPs, "trip_number": info.Trips,
		"first_at": info.FirstAt.UTC().Format(time.RFC3339), "last_at": info.LastAt.UTC().Format(time.RFC3339),
	})
	s.logs.Add(LogEntry{
		Time: time.Now().UTC(), Account: info.Account, Direction: "trip",
		Status: http.StatusTooManyRequests,
		Err:    fmt.Sprintf("tripwire: %d refused attempts in %s (mode %s)", info.Count, s.trip.Window, action),
	})
	taken := map[string]string{"lock": "ingest locked", "freeze": "account disabled", "alert": "none"}[action]
	if action == "freeze" {
		// Only the flag is written. The request's copy of the account
		// predates its own fsyncs and any admin rotate or edit since.
		if changed, err := s.store.SetEnabled(info.Account, false); err != nil {
			// The account has to be closed all the same, and whoever gets the
			// alert must not be told that it is frozen.
			s.trip.Lock(info.Account)
			taken = "account could not be disabled; ingest locked instead"
			log.Printf("tripwire freeze failed for %s, locked instead: %v", info.Account, err)
			s.auditEmit("system", "tripwire.freeze_failed", map[string]any{"account": info.Account, "err": err.Error()})
		} else {
			s.trip.Frozen(info.Account, info.Trips)
			if changed {
				s.auditEmit("system", "account.frozen", map[string]any{"account": info.Account, "by": "tripwire"})
			} else {
				// An admin had closed it, or an earlier trip.
				taken = "account was already disabled"
			}
		}
	}
	s.alerter.Send(map[string]any{
		"event":        "tripwire",
		"instance":     "xlate/" + version,
		"ts":           time.Now().UTC().Format(time.RFC3339),
		"account":      info.Account,
		"count":        info.Count,
		"window_sec":   int(s.trip.Window.Seconds()),
		"mode":         action,
		"action_taken": taken,
		"lock_sec":     int(s.trip.lockFor().Seconds()),
		"first_at":     info.FirstAt.UTC().Format(time.RFC3339),
		"last_at":      info.LastAt.UTC().Format(time.RFC3339),
		"top_ips":      info.TopIPs,
		"trip_number":  info.Trips,
	})
}

// ---------------------------------------------------------------------------
// Control plane

func (s *Server) handleAccountsList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.List())
}

func (s *Server) handleAccountCreate(w http.ResponseWriter, r *http.Request) {
	var in accountInput
	if err := decodeStrict(w, r, &in); err != nil {
		s.auditRejected(w, r, "", err)
		return
	}
	out, err := s.store.Create(&in)
	if err != nil {
		if isRejection(err) {
			s.auditRejected(w, r, in.ID, err)
			return
		}
		writeStoreError(w, err)
		return
	}
	s.auditEmit("admin", "account.create", accountDetail(out))
	writeJSON(w, http.StatusCreated, out)
}

// accountDetail is what the trail says about an account that was made or
// changed. Where the traffic goes is part of it, but only as far as the host:
// the rest of a target URL can hold a credential. A name can hold characters
// that change how a terminal shows the line.
func accountDetail(a *Account) map[string]any {
	return map[string]any{
		"account": a.ID, "name": safeLogValue(a.Name, 4*maxNameLen), "enabled": a.Enabled, "map_size": len(a.Map),
		"a_methods": a.A.methodList(), "b_methods": a.B.methodList(),
		"a_target": redactURL(a.A.TargetURL), "b_target": redactURL(a.B.TargetURL),
	}
}

func (s *Server) handleTripwireReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.store.Get(id); !ok {
		jsonError(w, http.StatusNotFound, "account not found")
		return
	}
	s.trip.Rearm(id)
	s.auditEmit("admin", "tripwire.reset", map[string]any{"account": id})
	writeJSON(w, http.StatusOK, map[string]any{"account": id, "tripwire": s.trip.Status(id)})
}

// handleTripwireStatus returns state for every account in one call so
// the UI can badge the table without N round trips.
func (s *Server) handleTripwireStatus(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{}
	for _, a := range s.store.List() {
		out[a.ID] = s.trip.Status(a.ID)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAccountGet(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		jsonError(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, acct)
}

func (s *Server) handleAccountUpdate(w http.ResponseWriter, r *http.Request) {
	var in accountInput
	if err := decodeStrict(w, r, &in); err != nil {
		s.auditRejected(w, r, r.PathValue("id"), err)
		return
	}
	in.ID = r.PathValue("id") // path is authoritative; IDs are immutable
	out, changed, err := s.store.Update(&in)
	if err != nil {
		if isRejection(err) {
			s.auditRejected(w, r, in.ID, err)
			return
		}
		writeStoreError(w, err)
		return
	}
	if out.Enabled && slices.Contains(changed, "enabled") {
		// After a freeze this is what brings the account back, and it has to
		// bring its tripwire back as well.
		s.trip.Rearm(out.ID)
	}
	detail := accountDetail(out)
	detail["changed"] = changed
	s.auditEmit("admin", "account.update", detail)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.trip.Forget(id)
	s.limiter.Forget(id)
	s.forgetShapes(id)
	s.stats.Forget(id)
	s.auditEmit("admin", "account.delete", map[string]any{"account": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Side string `json:"side"`
		Kind string `json:"kind"`
	}
	if err := decodeStrict(w, r, &in); err != nil {
		s.auditRejected(w, r, r.PathValue("id"), err)
		return
	}
	var ve ValidationErrors
	if in.Side != "a" && in.Side != "b" {
		ve.add("side", `must be "a" or "b"`)
	}
	if in.Kind != "inbound" && in.Kind != "outbound" {
		ve.add("kind", `must be "inbound" or "outbound"`)
	}
	if len(ve) > 0 {
		s.auditRejected(w, r, r.PathValue("id"), ve)
		return
	}
	tok, err := s.store.Rotate(r.PathValue("id"), in.Side, in.Kind)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// The slot is auditable; the value is a credential and never is.
	s.auditEmit("admin", "account.rotate", map[string]any{
		"account": r.PathValue("id"), "side": in.Side, "kind": in.Kind,
	})
	writeJSON(w, http.StatusOK, map[string]string{"token": tok, "side": in.Side, "kind": in.Kind})
}

// forgetShapes drops what discovery learned about an account: the observations
// and the copies of them on its activity rows.
func (s *Server) forgetShapes(id string) {
	if s.schemas.Forget(id) {
		s.logs.DropFields(id)
	}
}

// forgetIfClosed drops them unless the window is open now. It asks the store:
// a request's own copy of the account can be older than the window.
func (s *Server) forgetIfClosed(id string) {
	if acct, ok := s.store.Get(id); !ok || !acct.discovering() {
		s.forgetShapes(id)
	}
}

// forgetExpiredShapes does it for every account whose window has run out.
// Nothing happens at that moment, so whatever next shows shapes checks first.
func (s *Server) forgetExpiredShapes() {
	for _, id := range s.schemas.Accounts() {
		s.forgetIfClosed(id)
	}
}

// handleDiscoverStatus returns what has been learned about a partner's
// vocabulary, per direction, plus starter mapping rows.
func (s *Server) handleDiscoverStatus(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		jsonError(w, http.StatusNotFound, "account not found")
		return
	}
	// A window that ran out by itself takes its observations with it, as one
	// that is closed does.
	if !acct.discovering() {
		s.forgetShapes(acct.ID)
	}
	a2b := s.schemas.Report(acct.ID, AtoB)
	b2a := s.schemas.Report(acct.ID, BtoA)
	out := map[string]any{
		"account":  acct.ID,
		"active":   acct.discovering(),
		"a2b":      a2b,
		"b2a":      b2a,
		"suggest":  map[string]any{"a2b": suggestPairs(a2b, AtoB), "b2a": suggestPairs(b2a, BtoA)},
		"captures": "paths and JSON types only; values are never recorded",
	}
	if acct.DiscoverUntil != nil {
		out["until"] = acct.DiscoverUntil.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDiscoverSet opens or closes a discovery window. Switching it off
// also forgets everything observed, so the data does not linger.
func (s *Server) handleDiscoverSet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Minutes *int `json:"minutes"`
	}
	if err := decodeStrict(w, r, &in); err != nil {
		s.auditRejected(w, r, r.PathValue("id"), err)
		return
	}
	if in.Minutes == nil {
		var ve ValidationErrors
		ve.add("minutes", "is required (0 turns discovery off)")
		s.auditRejected(w, r, r.PathValue("id"), ve)
		return
	}
	maxMinutes := int(maxDiscoverWindow / time.Minute)
	if *in.Minutes < 0 || *in.Minutes > maxMinutes {
		var ve ValidationErrors
		ve.add("minutes", "must be between 0 and %d", maxMinutes)
		s.auditRejected(w, r, r.PathValue("id"), ve)
		return
	}

	id := r.PathValue("id")
	// Extending an open window keeps what it learned. A new one starts empty,
	// even if nobody has looked since the last one ran out.
	if acct, ok := s.store.Get(id); ok && !acct.discovering() {
		s.forgetShapes(id)
	}
	var until *time.Time
	if *in.Minutes > 0 {
		u := time.Now().UTC().Add(time.Duration(*in.Minutes) * time.Minute)
		until = &u
	}
	out, err := s.store.SetDiscoverUntil(id, until)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if *in.Minutes == 0 {
		s.forgetShapes(id)
	}
	// Discovery changes what the gateway retains about partner traffic,
	// so opening and closing the window is itself an audited event.
	s.auditEmit("admin", "account.discover", map[string]any{
		"account": id, "minutes": *in.Minutes, "active": out.discovering(),
	})
	s.handleDiscoverStatus(w, r)
}

// handleDiscoverReset forgets observations without closing the window.
func (s *Server) handleDiscoverReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.store.Get(id); !ok {
		jsonError(w, http.StatusNotFound, "account not found")
		return
	}
	s.forgetShapes(id)
	s.auditEmit("admin", "account.discover_reset", map[string]any{"account": id})
	s.handleDiscoverStatus(w, r)
}

// handleTest is a dry run: translate without forwarding.
func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Direction string          `json:"direction"`
		Payload   json.RawMessage `json:"payload"`
	}
	if err := decodeStrict(w, r, &in); err != nil {
		writeValidationError(w, err)
		return
	}
	acct, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		jsonError(w, http.StatusNotFound, "account not found")
		return
	}
	var ve ValidationErrors
	dir, dirOK := ParseDirection(in.Direction)
	if !dirOK {
		ve.add("direction", `must be "a2b" or "b2a"`)
	}
	// The same rule as the data plane: a bare array is a payload only where a
	// row addresses one on the sending side, and it previews as it would go out.
	var payload map[string]any
	if len(in.Payload) == 0 || bytes.Equal(bytes.TrimSpace(in.Payload), []byte("null")) {
		ve.add("payload", "must be a JSON object")
	} else if dirOK {
		rooted := addressesRoot(acct.Map, dir)
		var err error
		payload, err = decodeBody(in.Payload, rooted)
		switch {
		case errors.Is(err, errNotUTF8):
			ve.add("payload", "must be encoded in UTF-8")
		case err != nil && rooted:
			ve.add("payload", "must be a JSON object or array")
		case err != nil:
			ve.add("payload", "must be a JSON object")
		}
	}
	if len(ve) > 0 {
		writeValidationError(w, ve)
		return
	}
	res := Translate(payload, acct.Map, dir, TranslateOptions{DropUnmapped: acct.DropUnmapped, Strict: acct.StrictTransforms})
	warnings := res.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	out := map[string]any{
		"translated": bodyOf(res.Out),
		"applied":    res.Applied,
		"warnings":   warnings,
	}
	if omitted := res.Warned - len(warnings); omitted > 0 {
		out["warnings_omitted"] = omitted
	}
	// Only present when strict mode or the array rules would refuse this
	// payload, so the preview of what would have been forwarded is not
	// mistaken for it. Refused arrays leave the preview as the sender wrote it.
	if len(res.Failed) > 0 || len(res.Refused) > 0 {
		out["rejected"] = true
	}
	if len(res.Failed) > 0 {
		out["failed"] = res.Failed
	}
	if len(res.Refused) > 0 {
		out["refused"] = boundedRefusals(res.Refused)
	}
	writeJSON(w, http.StatusOK, out)
}

// maxLogRows is the most rows of the activity log in one answer.
const maxLogRows = 5000

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	// Too large a number is still a number: Atoi returns the largest there is.
	if n, _ := strconv.Atoi(r.URL.Query().Get("limit")); n > 0 {
		limit = min(n, maxLogRows)
	}
	s.forgetExpiredShapes()
	entries := s.logs.List(r.URL.Query().Get("account"), limit)
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "size": len(s.logs.buf)})
}

// handleStats powers the dashboard: lifetime counters for this node
// plus a rolling per-minute series.
func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	snap := s.stats.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  version,
		"accounts": s.store.Count(),
		"stats":    snap,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"version":    version,
		"accounts":   s.store.Count(),
		"uptime_sec": int(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleAdminUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// frame-ancestors does not fall back to default-src; without it any
	// origin could frame the console around the admin-token prompt.
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", s.adminCSP)
	_, _ = pacedWriter{w}.Write(s.adminHTML)
}

// consoleCSP lets the console run its own script and no other: none that came in
// with an account's name or a partner's field, and no inline handler. The hash is
// taken from the page that is served, so it cannot fall behind it.
func consoleCSP(page []byte) string {
	_, script, _ := bytes.Cut(page, []byte("<script>"))
	script, _, _ = bytes.Cut(script, []byte("</script>"))
	// A browser hashes the script as it parsed it, and it reads \r\n as \n. A
	// checkout on Windows may have put those there.
	sum := sha256.Sum256(bytes.ReplaceAll(script, []byte("\r\n"), []byte("\n")))
	return "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

// ---------------------------------------------------------------------------
// Middleware + helpers

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Account documents carry every credential; no cache may keep one.
		w.Header().Set("Cache-Control", "no-store")
		if !tokenEqual(bearerFrom(r), s.adminToken) {
			s.noteAdminDenied(r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="xlate-admin"`)
			jsonError(w, http.StatusUnauthorized, "admin token required")
			return
		}
		s.noteAdminAccess(r)
		s.settleDenied(time.Now())
		h(w, r)
	}
}

const (
	adminAccessWindow = 10 * time.Minute
	maxAdminSeen      = 1024
)

// noteAdminAccess records that the admin token was used from an address.
// Reading the accounts returns every credential and changes nothing, so
// without this a stolen token leaves no trace until it is used to edit. One
// record per address and window: the console polls every few seconds.
func (s *Server) noteAdminAccess(r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now()
	s.adminSeenMu.Lock()
	if now.Before(s.adminSeen[ip]) {
		s.adminSeenMu.Unlock()
		return
	}
	for seen, until := range s.adminSeen {
		if !now.Before(until) {
			delete(s.adminSeen, seen)
		}
	}
	if len(s.adminSeen) >= maxAdminSeen {
		clear(s.adminSeen) // costs a repeated record, never a missing one
	}
	s.adminSeen[ip] = now.Add(adminAccessWindow)
	s.adminSeenMu.Unlock()
	if !s.auditEmit("admin", "admin.access", map[string]any{"ip": ip}) {
		// Not on the trail, so not seen. (Set before the write, so that two
		// requests at once leave one record.)
		s.adminSeenMu.Lock()
		delete(s.adminSeen, ip)
		s.adminSeenMu.Unlock()
	}
}

const adminDeniedWindow = 10 * time.Second

// manyAddresses stands for every address past the first maxAdminSeen that send
// bad admin tokens at the same time.
const manyAddresses = "(many)"

// deniedWindow counts the denials of one address that got no record.
type deniedWindow struct {
	until time.Time
	held  int
}

// endDenied takes out the windows that are over by now and returns what they
// held, by address.
func (s *Server) endDenied(now time.Time) map[string]int {
	held := map[string]int{}
	for ip, d := range s.adminDenied {
		if !now.Before(d.until) {
			if d.held > 0 {
				held[ip] = d.held
			}
			delete(s.adminDenied, ip)
		}
	}
	return held
}

// holdDenied counts denials whose record could not be written as held back, so
// that a later one accounts for them.
func (s *Server) holdDenied(held map[string]int) {
	s.adminDeniedMu.Lock()
	defer s.adminDeniedMu.Unlock()
	for ip, n := range held {
		d := s.adminDenied[ip]
		if d == nil && len(s.adminDenied) >= maxAdminSeen {
			ip = manyAddresses
			d = s.adminDenied[ip]
		}
		if d == nil {
			// Its window is a new one: a disk that is full is not asked again for
			// every request.
			d = &deniedWindow{until: time.Now().Add(adminDeniedWindow)}
			s.adminDenied[ip] = d
		}
		d.held += n
	}
}

// recordHeld writes down denials whose address has gone quiet since, in one
// record however many addresses there are.
func (s *Server) recordHeld(held map[string]int) {
	if len(held) == 0 {
		return
	}
	total := 0
	for _, n := range held {
		total += n
	}
	if !s.auditEmit("admin", "admin.denied", map[string]any{"suppressed": total, "top_ips": topIPs(held, maxLoggedFields)}) {
		s.holdDenied(held)
	}
}

// settleDenied writes down what the windows held that are over by now. A process
// about to end gives a time when they all are.
func (s *Server) settleDenied(now time.Time) {
	s.adminDeniedMu.Lock()
	held := s.endDenied(now)
	s.adminDeniedMu.Unlock()
	s.recordHeld(held)
}

// noteAdminDenied records a failed admin authentication. The data plane
// audits every denial; the admin plane coalesces to one record per address and
// 10s window because the admin token is a single credential: per-attempt
// records add flood surface, not signal. The ones held back are counted, and
// once the window is over the count goes out with the next record of that
// address, or with whatever else happens next on the admin plane.
func (s *Server) noteAdminDenied(r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now()
	s.adminDeniedMu.Lock()
	d := s.adminDenied[ip]
	var over map[string]int
	if d == nil || !now.Before(d.until) {
		over = s.endDenied(now)
		if d = nil; len(s.adminDenied) >= maxAdminSeen {
			ip = manyAddresses
			d = s.adminDenied[ip]
		}
	}
	if d != nil {
		d.held++
	} else {
		s.adminDenied[ip] = &deniedWindow{until: now.Add(adminDeniedWindow)}
	}
	s.adminDeniedMu.Unlock()
	held := over[ip]
	delete(over, ip)
	s.recordHeld(over)
	if d != nil {
		return
	}

	// The path is client-controlled and %0A survives URL decoding, so it
	// is neutralised before it reaches the process log.
	path := safeLogValue(r.URL.Path, 200)
	detail := map[string]any{"ip": ip, "path": path}
	if held > 0 {
		detail["suppressed"] = held
	}
	log.Printf("admin auth denied (ip %s, path %s, %d more suppressed in the last window)", safeLogValue(ip, 64), path, held)
	if !s.auditEmit("admin", "admin.denied", detail) {
		s.holdDenied(map[string]int{ip: held + 1})
	}
}

// bearerFrom extracts credentials from Authorization: Bearer or, as a
// fallback for clients that cannot set it, X-Api-Key.
func bearerFrom(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

// tokenEqual compares hashes so the comparison is constant-time and
// independent of candidate length.
func tokenEqual(candidate, want string) bool {
	if want == "" {
		return false
	}
	hc := sha256.Sum256([]byte(candidate))
	hw := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(hc[:], hw[:]) == 1
}

const (
	// A body under largeBody is cheap to work on and has places of its own, so
	// that it never waits behind large ones.
	largeBody  = 64 << 10
	largeSlots = 4
	smallSlots = 32
)

// workSlots limits how many messages are decoded, translated and encoded at one
// time. In that state a message takes up to 75 times its size in memory, and one
// partner sending a hundred large ones at once took 7 GB. The limits are fixed
// numbers because the work does not get faster beyond a few at a time, and the
// number of CPUs Go reports says nothing about how much memory there is.
type workSlots struct{ small, large chan struct{} }

func newWorkSlots() workSlots {
	return workSlots{small: make(chan struct{}, smallSlots), large: make(chan struct{}, largeSlots)}
}

// take waits for a place for a body of size bytes and returns what gives it
// back, which may be called more than once. It reports false if the caller goes
// away first. A place is for work alone: held during a forward or a write it
// would let one slow party stop all the others.
func (ws workSlots) take(ctx context.Context, size int) (free func(), ok bool) {
	slots := ws.small
	if size >= largeBody {
		slots = ws.large
	}
	select {
	case slots <- struct{}{}:
		return sync.OnceFunc(func() { <-slots }), true
	case <-ctx.Done():
		return nil, false
	}
}

// freeing gives a place in workSlots back when an answer begins, whichever
// branch writes it, so that a client slow to read holds none.
type freeing struct {
	http.ResponseWriter
	free func()
}

func (f freeing) WriteHeader(code int) {
	f.free()
	f.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the write deadline.
func (f freeing) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func readLimited(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

// writeValidationError renders field-level detail when the failure is a
// ValidationErrors, and a plain envelope otherwise.
func writeValidationError(w http.ResponseWriter, err error) {
	var ve ValidationErrors
	if errors.As(err, &ve) && len(ve) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  ve.Error(),
			"code":   "validation_failed",
			"fields": []FieldError(ve),
		})
		return
	}
	jsonError(w, http.StatusBadRequest, err.Error())
}

// writeStoreError maps store failures onto status codes by sentinel
// rather than by matching on error prose.
func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errAccountNotFound):
		jsonError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errAccountExists):
		jsonErrorCode(w, http.StatusConflict, "already_exists", err.Error())
	case isRejection(err):
		writeValidationError(w, err)
	default:
		// The document was fine and saving it failed: a full disk, a read-only
		// mount, a directory xlate does not own. That is the server's fault, so
		// not a 400, and the detail (a path) goes to the log, not the caller.
		log.Printf("STATE WRITE FAILED: %v", err)
		jsonError(w, http.StatusInternalServerError, "could not save the change; nothing was changed, see the server log")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(pacedWriter{w}).Encode(v)
}

// jsonErrorCode is the error envelope: a human message plus a stable
// machine code integrators can branch on without string-matching.
func jsonErrorCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// jsonError derives a generic code from the status for call sites where
// a more specific one adds nothing (mostly admin validation).
func jsonError(w http.ResponseWriter, status int, msg string) {
	code := map[int]string{
		http.StatusBadRequest:            "bad_request",
		http.StatusUnauthorized:          "unauthorized",
		http.StatusForbidden:             "forbidden",
		http.StatusNotFound:              "not_found",
		http.StatusRequestEntityTooLarge: "payload_too_large",
		http.StatusTooManyRequests:       "rate_limited",
		http.StatusBadGateway:            "upstream_failed",
	}[status]
	if code == "" {
		code = "internal"
	}
	jsonErrorCode(w, status, code, msg)
}

// clientIP returns the peer address; with -trust-proxy it honors the
// first X-Forwarded-For hop instead. Off by default because XFF is
// attacker-controlled unless a trusted proxy strips it — and this value
// feeds tripwire forensics.
//
// The hop must be an address. A proxy that appends instead of replacing hands
// over whatever the client wrote, and this value goes into an audit record
// before authentication: a header near net/http's 1 MB limit made a record too
// long to read back, and xlate could not start again.
func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		hop, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
		if ip, ok := parseHop(strings.TrimSpace(hop)); ok {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// parseHop reads one X-Forwarded-For entry, with or without a port, and
// returns the address in its canonical form. The zone is dropped: it is free
// text.
func parseHop(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return "", false
		}
		addr = ap.Addr()
	}
	return addr.WithZone("").String(), true
}

// classifyNetErr buckets upstream failures for the audit trail so
// operators can tell DNS rot from timeouts without parsing error prose.
func classifyNetErr(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "connect"
	}
	return "other"
}

// boundedPaths makes configured field paths safe and short enough for a log
// line, an audit record or an error body, and caps how many are listed.
func boundedPaths(paths []string) []string {
	if len(paths) > maxLoggedFields {
		paths = paths[:maxLoggedFields]
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = safeLogValue(p, maxLoggedFieldName)
	}
	return out
}

// pathErrors reports paths that share one problem in the same shape as every
// other field-level error.
func pathErrors(paths []string, why string) []FieldError {
	bounded := boundedPaths(paths)
	out := make([]FieldError, len(bounded))
	for i, p := range bounded {
		out[i] = FieldError{Field: p, Message: why}
	}
	return out
}

// boundedRefusals is boundedPaths for refusals that carry their reason. The
// paths are the map's own plus an index, and the reasons are fixed text and
// counts, so no value and no partner-chosen string is in either.
func boundedRefusals(fes []FieldError) []FieldError {
	if len(fes) > maxLoggedFields {
		fes = fes[:maxLoggedFields]
	}
	out := make([]FieldError, len(fes))
	for i, fe := range fes {
		out[i] = FieldError{Field: safeLogValue(fe.Field, maxLoggedFieldName), Message: fe.Message}
	}
	return out
}

// refusalPaths lists only the paths, for the audit trail, which gets names.
func refusalPaths(fes []FieldError) []string {
	out := make([]string, len(fes))
	for i, fe := range fes {
		out[i] = fe.Field
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
