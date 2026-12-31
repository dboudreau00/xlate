package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for the 2026-10 security review of v0.4.0.

// logCapture swaps the process logger's output for a buffer. log's own
// mutex serialises writers; the extra one covers the test's read.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func captureLog(t *testing.T) *logCapture {
	t.Helper()
	c := &logCapture{}
	prev := log.Writer()
	log.SetOutput(c)
	t.Cleanup(func() { log.SetOutput(prev) })
	return c
}

func TestCheckAdminToken(t *testing.T) {
	good := []string{
		strings.Repeat("a", minTokenLen),
		"xadm_" + strings.Repeat("0", 64),
		strings.Repeat("z", maxTokenLen),
	}
	for _, tok := range good {
		if err := checkAdminToken(tok); err != nil {
			t.Errorf("%d-char token refused: %v", len(tok), err)
		}
	}
	bad := map[string]string{
		"a":                                   "at least",
		strings.Repeat("a", minTokenLen-1):    "at least",
		strings.Repeat("a", maxTokenLen+1):    "at most",
		"has a space in it, sixteen+ chars":   "printable",
		"newline\nin the middle of a token":   "printable",
		"non-ascii-é-token-long-enough":       "printable",
		"tab\tinside-a-sufficiently-long-one": "printable",
	}
	for tok, want := range bad {
		err := checkAdminToken(tok)
		if err == nil {
			t.Errorf("token %q should be refused", tok)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("token %q: want error containing %q, got %q", tok, want, err)
		}
		if len(tok) >= 8 && strings.Contains(err.Error(), tok) {
			t.Errorf("error echoes the token: %q", err)
		}
	}
}

// %0A survives URL decoding, so a path containing it would forge a second
// process-log line if it were printed raw.
func TestAdminDeniedLogCannotBeForged(t *testing.T) {
	logs := captureLog(t)
	ts := newAPI(t)

	r := call(t, ts, "GET", "/api/admin/accounts/foo%0aFAKE%20EVENT:%20account.delete%0d%0a", "", nil)
	if r.status != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d: %s", r.status, r.body)
	}

	out := logs.String()
	var denied []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "admin auth denied") {
			denied = append(denied, line)
		}
		if strings.HasPrefix(strings.TrimSpace(line), "FAKE EVENT") {
			t.Errorf("forged log line made it into the process log: %q", line)
		}
	}
	if len(denied) != 1 {
		t.Fatalf("want exactly one denial line, got %d in:\n%s", len(denied), out)
	}
	if strings.Contains(denied[0], "\r") {
		t.Errorf("carriage return survived into the log line: %q", denied[0])
	}
	if !strings.Contains(denied[0], "fooFAKE EVENT: account.delete") {
		t.Errorf("denial line lost the (neutralised) path: %q", denied[0])
	}
}

func TestRedactErr(t *testing.T) {
	const secret = "sk_live_abc123"
	target := "https://partner.example/v1/pay?api_key=" + secret

	// The configured string and net/http's re-serialised form differ here:
	// the raw target carries an unescaped space the client will encode.
	rawTarget := "https://partner.example/v1/pay?api_key=" + secret + "&memo=a b"
	serialised := "https://partner.example/v1/pay?api_key=" + secret + "&memo=a%20b"

	for _, tc := range []struct {
		name string
		err  error
		raw  string
	}{
		{"same form", &url.Error{Op: "Post", URL: target, Err: errors.New("dial tcp 10.0.0.1:443: connect: connection refused")}, target},
		{"re-serialised form", &url.Error{Op: "Post", URL: serialised, Err: errors.New("context deadline exceeded")}, rawTarget},
		{"wrapped", fmt.Errorf("forward: %w", &url.Error{Op: "Post", URL: target, Err: errors.New("EOF")}), "https://elsewhere.example/"},
	} {
		got := redactErr(tc.err, tc.raw)
		if strings.Contains(got, secret) {
			t.Errorf("%s: credential survived redaction: %s", tc.name, got)
		}
		if !strings.Contains(got, "https://partner.example") {
			t.Errorf("%s: host should stay for diagnosis: %s", tc.name, got)
		}
	}
	if got := redactErr(nil, target); got != "" {
		t.Errorf("nil error should redact to empty, got %q", got)
	}
}

// What the other side sent is quoted by net/http, and goes. What went wrong is
// said in its own words, and stays: DEPLOYMENT.md tells people to look for it.
// The error quotes the URL, and quoting changes one that has a quote or a
// backslash in it. It was not recognised then and was written out whole.
func TestRedactErrKnowsAQuotedURL(t *testing.T) {
	for _, target := range []string{`http://127.0.0.1:1/hook?token=SEK"RET`, `http://127.0.0.1:1/hook?token=SEK\RET`, "http://127.0.0.1:1/h\u00a0k?token=SEKRET"} {
		_, err := (&http.Client{Timeout: 2 * time.Second}).Get(target)
		if err == nil {
			t.Fatal("the connection was expected to fail")
		}
		if got := redactErr(err, target); !strings.HasPrefix(got, `Get "http://127.0.0.1:1": dial tcp`) || strings.Contains(got, "SEK") {
			t.Errorf("%s: %s", target, got)
		}
	}
}

func TestRedactErrDropsWhatIsQuoted(t *testing.T) {
	const target = "https://b.example/pay?key=k"
	failed := func(why string) string {
		return redactErr(&url.Error{Op: "Post", URL: target, Err: errors.New(why)}, target)
	}
	for why, want := range map[string]string{
		`net/http: HTTP/1.x transport connection broken: malformed HTTP status code "4000-0000"`: `net/http: HTTP/1.x transport connection broken: malformed HTTP status code …`,
		`malformed MIME header: missing colon: "X-Card 4000-0000 Bob"`:                           `malformed MIME header: missing colon: …`,
		`failed to parse Location header "https://b.example/%zz?s=9": parse "x": bad`:            `failed to parse Location header …`,
		`message cannot contain multiple Content-Length headers; got ["5" "4000"]`:               `message cannot contain multiple Content-Length headers; got …`,
		// Nothing of these came from the destination's answer.
		`tls: failed to verify certificate: x509: certificate signed by unknown authority`: `tls: failed to verify certificate: x509: certificate signed by unknown authority`,
		`dial tcp: lookup b.example on 127.0.0.53:53: no such host`:                        `dial tcp: lookup b.example on 127.0.0.53:53: no such host`,
		`dial tcp 10.0.0.1:443: connect: connection refused`:                               `dial tcp 10.0.0.1:443: connect: connection refused`,
		`context deadline exceeded`:                                                        `context deadline exceeded`,
	} {
		if got := failed(why); got != `Post "https://b.example": `+want {
			t.Errorf("%s\nbecame %s", why, got)
		}
	}
}

// End to end: a failed forward must not put the target's query-string
// credential in the activity ring or on the audit trail.
func TestUpstreamFailureDoesNotLogTargetCredential(t *testing.T) {
	const secret = "sk_live_must_not_be_logged"
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	acct := mustCreate(t, ts, map[string]any{"id": "leaky", "enabled": true,
		"b": map[string]any{"target_url": "http://127.0.0.1:1/pay?api_key=" + secret}})

	r := call(t, ts, "POST", "/t/leaky/a2b", sideToken(acct, "a"), map[string]any{"x": 1})
	if r.status != http.StatusBadGateway {
		t.Fatalf("want 502, got %d: %s", r.status, r.body)
	}
	if bytes.Contains(r.body, []byte(secret)) {
		t.Errorf("credential reached the caller: %s", r.body)
	}

	entries := srv.logs.List("leaky", 10)
	if len(entries) == 0 || entries[0].Err == "" {
		t.Fatalf("expected a logged upstream error, got %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Err, secret) {
			t.Errorf("credential in the activity ring: %s", e.Err)
		}
	}
	if !strings.Contains(entries[0].Err, "127.0.0.1:1") {
		t.Errorf("host should remain for diagnosis: %s", entries[0].Err)
	}

	trail, err := os.ReadFile(srv.audit.f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(trail, []byte(secret)) {
		t.Errorf("credential on the audit trail:\n%s", trail)
	}
	if !bytes.Contains(trail, []byte("ingest.error")) {
		t.Errorf("expected an ingest.error record:\n%s", trail)
	}
}

// Go strips Authorization on a cross-origin redirect but not
// X-Xlate-Signature, so following one would give a third party a valid
// HMAC and the alert body.
func TestAlerterDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	var gotSig atomic.Value
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotSig.Store(r.Header.Get("X-Xlate-Signature"))
	}))
	defer elsewhere.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusFound)
	}))
	defer hook.Close()

	a := NewAlerter(hook.URL, "shared-secret", nil)
	err := a.post([]byte(`{"event":"tripwire.fired"}`))
	if err == nil {
		t.Fatal("a 302 from the webhook must be reported as a failure")
	}
	var se *httpStatusError
	if !errors.As(err, &se) || se.code != http.StatusFound {
		t.Errorf("want httpStatusError 302, got %T %v", err, err)
	}
	if n := hits.Load(); n != 0 {
		sig, _ := gotSig.Load().(string)
		t.Errorf("redirect target was contacted %d time(s), signature %q", n, sig)
	}
}

func TestAdminUIRefusesFraming(t *testing.T) {
	ts := newAPI(t)
	r := call(t, ts, "GET", "/admin/", "", nil)
	if r.status != http.StatusOK {
		t.Fatalf("want 200, got %d", r.status)
	}
	if got := r.hdr.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options: want DENY, got %q", got)
	}
	if csp := r.hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP lacks frame-ancestors 'none': %s", csp)
	}
}

// A client that declares a body and then stalls must not hold the
// connection: net/http drains the unread body before writing even a 401,
// and without ReadTimeout that drain has no deadline. The production
// listener config is used with only its timeout shortened for the test.
func TestStalledBodyDoesNotHoldConnection(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, map[string]any{"id": "stall", "enabled": true})

	// The real routes behind the production listener config. An
	// unauthenticated ingest is refused without reading the body, which
	// is the path that exposed the drain.
	hs := newHTTPServer("", srv.routes())
	if hs.ReadTimeout <= 0 || hs.ReadTimeout > time.Minute {
		t.Fatalf("ReadTimeout must be set and bounded, got %v", hs.ReadTimeout)
	}
	if hs.ReadHeaderTimeout <= 0 || hs.IdleTimeout <= 0 {
		t.Fatalf("header/idle timeouts must stay set: %v / %v", hs.ReadHeaderTimeout, hs.IdleTimeout)
	}
	hs.ReadTimeout = time.Second

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go hs.Serve(ln)
	defer hs.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /t/stall/a2b HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n")
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(10 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no response to a stalled-body request within 10s (ReadTimeout not enforced): %v", err)
	}
	if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 401") {
		t.Errorf("unexpected response: %q", buf[:n])
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("response took %v with a 1s ReadTimeout", d)
	} else {
		t.Logf("stalled request answered after %v", d)
	}
}

// ---------------------------------------------------------------------------
// Write deadlines

// shortWriteTimeout sets the deadline a response piece gets, for one test. It
// must run before newAPI, so that it is undone after the server has stopped.
func shortWriteTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	was := responseWriteTimeout
	responseWriteTimeout = d
	t.Cleanup(func() { responseWriteTimeout = was })
}

// realServer is the real routes behind the production listener config. Over TLS
// it speaks HTTP/2 to a client that offers it.
type realServer struct {
	hs       *http.Server
	cut      func()
	addr     string
	opened   atomic.Int32
	closed   chan struct{} // one value per connection closed
	returned chan string   // the protocol of each request whose handler is done
}

func newRealServer(t *testing.T, srv *Server, secure bool) *realServer {
	t.Helper()
	rs := &realServer{closed: make(chan struct{}, 64), returned: make(chan string, 64)}
	routes := srv.routes()
	hs := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routes.ServeHTTP(w, r)
		rs.returned <- r.Proto
	}))
	rs.hs, rs.cut = hs, cuttable(hs)
	hs.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			rs.opened.Add(1)
		case http.StateClosed:
			rs.closed <- struct{}{}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rs.addr = ln.Addr().String()
	ln = fixedBuffers{ln}
	if secure {
		donor := httptest.NewTLSServer(http.NotFoundHandler())
		hs.TLSConfig.Certificates = donor.TLS.Certificates
		donor.Close()
		go func() { _ = hs.ServeTLS(ln, "", "") }()
	} else {
		go func() { _ = hs.Serve(ln) }()
	}
	t.Cleanup(func() { _ = hs.Close() })
	return rs
}

// socketBuffer is a fixed size for both ends. Left alone, Linux lets them grow
// to several megabytes on loopback, which hides from the handler that a client
// reads slowly. Much smaller, and the transfer itself crawls.
const socketBuffer = 256 << 10

type fixedBuffers struct{ net.Listener }

func (l fixedBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(socketBuffer)
	}
	return c, err
}

func (rs *realServer) dial(ctx context.Context) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", rs.addr)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(socketBuffer)
	}
	return c, err
}

// client keeps its connection between requests, as a partner's would.
func (rs *realServer) client(t *testing.T) *http.Client {
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return rs.dial(ctx) },
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // a throwaway certificate on loopback
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: time.Minute}
}

// h2Get is what an HTTP/2 client sends for GET /admin/, written out by hand
// because net/http's client cannot be made to stop reading. With open set it
// allows the server to send as much as it likes; without, the server may send
// 64 KiB and must then wait to be allowed more.
func h2Get(open bool) []byte {
	b := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	if open {
		b = append(b, 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff) // SETTINGS: initial window
		b = append(b, 0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0x00, 0x00)       // WINDOW_UPDATE: the connection's
	} else {
		b = append(b, 0, 0, 0, 4, 0, 0, 0, 0, 0)
	}
	// :method GET, :scheme https, :path /admin/, :authority x
	fields := append([]byte{0x82, 0x87, 0x04, 7}, "/admin/"...)
	fields = append(fields, 0x01, 1, 'x')
	b = append(b, 0, 0, byte(len(fields)), 1, 5, 0, 0, 0, 1) // HEADERS, the whole request
	return append(b, fields...)
}

// Without a write deadline a client that asks for a page and never reads it
// held a connection and its handler until the peer went away, past every other
// timeout, and needed no credential to do it.
func TestStalledReaderIsDropped(t *testing.T) {
	shortWriteTimeout(t, 300*time.Millisecond)
	big := bytes.Repeat([]byte("x"), 16<<20)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(big)
	}))
	t.Cleanup(up.Close)

	const tok = "xk_stalled_reader_0123456789"
	for _, tc := range []struct {
		name, send, proto string
		h2, reads         bool
	}{
		{name: "the console page", proto: "HTTP/1.1", send: "GET /admin/ HTTP/1.1\r\nHost: x\r\n\r\n"},
		{name: "a relayed answer", proto: "HTTP/1.1",
			send: "POST /t/x/a2b HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + tok + "\r\nContent-Length: 2\r\n\r\n{}"},
		{name: "HTTP/2, connection not read", proto: "HTTP/2.0", h2: true, send: string(h2Get(true))},
		{name: "HTTP/2, stream not read", proto: "HTTP/2.0", h2: true, reads: true, send: string(h2Get(false))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var srv *Server
			ts := newAPI(t, func(s *Server) { srv, s.adminHTML, s.maxBody = s, big, 32<<20 })
			mustCreate(t, ts, map[string]any{"id": "x", "a": map[string]any{"inbound_token": tok}, "b": map[string]any{"target_url": up.URL}})
			rs := newRealServer(t, srv, tc.h2)
			c, err := rs.dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tc.h2 {
				c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
			}
			if _, err := io.WriteString(c, tc.send); err != nil {
				t.Fatal(err)
			}
			if tc.reads {
				go func() { _, _ = io.Copy(io.Discard, c) }()
			}
			select {
			case proto := <-rs.returned:
				if proto != tc.proto {
					t.Errorf("served over %s, want %s", proto, tc.proto)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the handler is still waiting on a client that does not read")
			}
			if tc.reads {
				return // only the stream was at fault, so the connection stays
			}
			select {
			case <-rs.closed:
			case <-time.After(20 * time.Second):
				// Seen three times on Windows and never explained. The handler is
				// done here, so what the server is waiting for is in the stacks.
				stacks := make([]byte, 1<<20)
				t.Errorf("the connection is still open\n%s", stacks[:runtime.Stack(stacks, true)])
			}
		})
	}
}

// A request that is refused before its body is read used to end in a reset
// connection when the connection was not to stay open, as with Python's urllib.
// The caller never saw the 401, or the Retry-After of a 429.
func TestARefusalArrivesOnAConnectionThatCloses(t *testing.T) {
	ts := newAPI(t, func(s *Server) { s.trip = nil })
	mustCreate(t, ts, map[string]any{"id": "x"})
	addr := strings.TrimPrefix(ts.URL, "http://")
	body := "{" + strings.Repeat(" ", 500_000) + "}"
	for head, want := range map[string]string{
		"POST /t/x/a2b HTTP/1.0\r\n":                                 "401",
		"POST /t/x/a2b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n": "401",
		"POST /t/nobody/a2b HTTP/1.0\r\n":                            "404",
		"PUT /t/x/a2b HTTP/1.0\r\n":                                  "405",
		"POST /api/admin/accounts HTTP/1.0\r\n":                      "401",
	} {
		for range 5 {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = fmt.Fprintf(c, "%sAuthorization: Bearer wrong\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", head, len(body))
			_, werr := io.WriteString(c, body)
			got, err := io.ReadAll(c)
			_ = c.Close()
			if status := strings.SplitN(string(got), " ", 3); werr != nil || err != nil || len(status) < 2 || status[1] != want {
				t.Fatalf("%q: want %s, got %.60q (write: %v, read: %v)", head, want, got, werr, err)
			}
		}
	}
}

// A caller that sends Expect waits for the answer before it sends the body, so the
// answer may not wait for the body.
func TestARefusalDoesNotWaitForABodyThatIsHeldBack(t *testing.T) {
	ts := newAPI(t)
	mustCreate(t, ts, map[string]any{"id": "x"})
	c, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "POST /t/x/a2b HTTP/1.1\r\nHost: x\r\nConnection: close\r\nExpect: 100-continue\r\nContent-Length: 5000\r\n\r\n")
	if got, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 401 ") {
		t.Fatalf("want a 401 at once, got %.80q, %v", got, err)
	}
}

// The deadline is for a client that has stopped, not for a slow one: as long as
// it keeps reading it gets everything, however long the whole body takes.
func TestSlowReaderGetsTheWholeAnswer(t *testing.T) {
	// Windows looks at a closed receive window again after 300 ms and then after
	// 600, so on loopback one piece can take that long whatever the client does.
	const deadline = 1500 * time.Millisecond
	shortWriteTimeout(t, deadline)
	page := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			var srv *Server
			newAPI(t, func(s *Server) { srv, s.adminHTML = s, page })
			secure := proto == "HTTP/2.0"
			rs := newRealServer(t, srv, secure)
			url := "http://" + rs.addr + "/admin/"
			if secure {
				url = "https://" + rs.addr + "/admin/"
			}
			start := time.Now()
			resp, err := rs.client(t).Get(url)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.Proto != proto {
				t.Fatalf("served over %s", resp.Proto)
			}
			var got bytes.Buffer
			for {
				n, err := io.CopyN(&got, resp.Body, 256<<10)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("cut off after %d of %d bytes and %v: %v", int64(got.Len())+n, len(page), time.Since(start), err)
				}
				time.Sleep(40 * time.Millisecond)
			}
			if !bytes.Equal(got.Bytes(), page) {
				t.Errorf("got %d bytes, want %d unchanged", got.Len(), len(page))
			}
			if d := time.Since(start); d < deadline*3/2 {
				t.Errorf("read in %v, too fast to show anything with a deadline of %v", d, deadline)
			}
		})
	}
}

// A destination may take far longer than the write deadline, which must start
// when the answer is written. Armed when the request came in, it would have
// passed by then: the answer is lost, and over HTTP/2 the stream is reset
// before there is one. The requests around the slow one share its connection.
func TestLongWaitForTheDestinationStillGetsItsAnswer(t *testing.T) {
	const deadline = 400 * time.Millisecond
	shortWriteTimeout(t, deadline)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(2 * deadline)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"payment_proof":"P-1"}`)
	}))
	t.Cleanup(up.Close)
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			var srv *Server
			ts := newAPI(t, func(s *Server) { srv = s })
			acct := mustCreate(t, ts, map[string]any{"id": "slow", "b": map[string]any{"target_url": up.URL},
				"map": []map[string]any{{"a": "payment_id", "b": "payment_proof"}}})
			secure := proto == "HTTP/2.0"
			rs := newRealServer(t, srv, secure)
			base := "http://" + rs.addr
			if secure {
				base = "https://" + rs.addr
			}
			hc := rs.client(t)
			send := func(method, path, body string) string {
				t.Helper()
				r, err := http.NewRequest(method, base+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+sideToken(acct, "a"))
				resp, err := hc.Do(r)
				if err != nil {
					t.Fatalf("%s %s: %v", method, path, err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != 200 || resp.Proto != proto {
					t.Fatalf("%s %s: %s %d %q (%v)", method, path, resp.Proto, resp.StatusCode, b, err)
				}
				return strings.TrimSpace(string(b))
			}
			send("GET", "/healthz", "")
			for i := 0; i < 2; i++ {
				if got := send("POST", "/t/slow/a2b", `{"payment_id":"P-1"}`); got != `{"payment_id":"P-1"}` {
					t.Errorf("got %s", got)
				}
				time.Sleep(deadline * 3 / 2) // idle for longer than the deadline as well
			}
			send("GET", "/healthz", "")
			if n := rs.opened.Load(); n != 1 {
				t.Errorf("%d connections for requests that should share one", n)
			}
		})
	}
}

// encoding/json refuses nesting past 10000 levels, so a body-cap-sized
// nest is rejected rather than overflowing the stack. Pinned because the
// decoder's depth guard is what the data plane relies on.
func TestHugeNestingIsRefusedNotFatal(t *testing.T) {
	ts := newAPI(t)
	acct := mustCreate(t, ts, map[string]any{"id": "nest", "enabled": true})

	const depth = 300000
	body := strings.Repeat(`{"a":`, depth) + `1` + strings.Repeat(`}`, depth)
	if len(body) > 2<<20 {
		t.Fatal("test body exceeds the default body cap; shrink depth")
	}
	r := call(t, ts, "POST", "/t/nest/a2b", sideToken(acct, "a"), body)
	if r.status < 400 || r.status >= 500 {
		t.Errorf("want a 4xx for an over-deep body, got %d: %s", r.status, r.body)
	}
	// The server must still answer afterwards.
	if h := call(t, ts, "GET", "/healthz", "", nil); h.status != http.StatusOK {
		t.Errorf("server unhealthy after the deep body: %d", h.status)
	}
}

// Review of the 0.5.0 candidate.

// The tripwire holds the account as the request loaded it. In freeze mode
// it must write only the flag: writing that copy back used to undo a
// rotation or edit made in between, and so re-activate a retired token.
func TestTripwireFreezeKeepsLaterAdminChanges(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) {
		srv = s
		s.trip = NewTripwire(5, time.Minute, time.Hour, "freeze")
	})
	acct := mustCreate(t, ts, map[string]any{
		"id": "frz", "name": "before", "enabled": true,
		"map": []map[string]any{{"a": "x", "b": "y"}},
		"b":   map[string]any{"target_url": "http://127.0.0.1:1/never"},
	})
	retired := sideToken(acct, "a")

	// What a request that began before the admin's changes would still hold.
	if _, ok := srv.store.Get("frz"); !ok {
		t.Fatal("account missing")
	}

	doc := admin(t, ts, "GET", "/api/admin/accounts/frz", nil).json(t)
	doc["name"] = "after"
	if r := admin(t, ts, "PUT", "/api/admin/accounts/frz", doc); r.status != http.StatusOK {
		t.Fatalf("put: %d %s", r.status, r.body)
	}
	rot := admin(t, ts, "POST", "/api/admin/accounts/frz/rotate", map[string]any{"side": "a", "kind": "inbound"})
	if rot.status != http.StatusOK {
		t.Fatalf("rotate: %d %s", rot.status, rot.body)
	}
	fresh := rot.json(t)["token"].(string)

	now := time.Now()
	srv.onTrip(&TripInfo{Account: "frz", Count: 6, FirstAt: now, LastAt: now})

	got := admin(t, ts, "GET", "/api/admin/accounts/frz", nil).json(t)
	if got["enabled"] != false {
		t.Errorf("freeze should disable the account, enabled=%v", got["enabled"])
	}
	if got["name"] != "after" {
		t.Errorf("freeze reverted the name to %v", got["name"])
	}
	if tok := sideToken(got, "a"); tok != fresh {
		t.Errorf("freeze changed the inbound token (retired one live again: %v)", tok == retired)
	}
}

func TestSetEnabled(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("nope", false); !errors.Is(err, errAccountNotFound) {
		t.Errorf("unknown account: want errAccountNotFound, got %v", err)
	}
	created, err := store.Create(&accountInput{Account: Account{ID: "acc"}})
	if err != nil {
		t.Fatal(err)
	}
	before := created.UpdatedAt
	if changed, err := store.SetEnabled("acc", false); err != nil || !changed {
		t.Fatal(changed, err)
	}
	got, _ := store.Get("acc")
	if got.Enabled || !got.UpdatedAt.After(before) {
		t.Errorf("want disabled and a newer UpdatedAt, got enabled=%v updated=%v (was %v)", got.Enabled, got.UpdatedAt, before)
	}
	// Setting the value it already has writes nothing.
	stamp := got.UpdatedAt
	if changed, err := store.SetEnabled("acc", false); err != nil || changed {
		t.Fatal(changed, err)
	}
	if again, _ := store.Get("acc"); !again.UpdatedAt.Equal(stamp) {
		t.Error("a no-op SetEnabled should not touch UpdatedAt")
	}
	// The change survives a reopen.
	reopened, err := OpenStore(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if back, _ := reopened.Get("acc"); back.Enabled {
		t.Error("disabled flag was not persisted")
	}
}
