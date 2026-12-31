package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	wire "encoding/binary" // the end-to-end suite has a binary of its own
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The forward and what comes back: how often a destination gets a message, what
// a broken or a hostile answer may cause, and how much work is done at once.

// rawDest answers every request on a connection with the bytes it is given,
// good HTTP or not, and keeps the connection open.
func rawDest(t *testing.T, answer string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				rd := bufio.NewReader(c)
				for {
					r, err := http.ReadRequest(rd)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, r.Body)
					if _, err := io.WriteString(c, answer); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// secureDest is a destination over HTTPS that speaks HTTP/2, and makes srv trust
// its certificate.
func secureDest(t *testing.T, srv *Server, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	up := httptest.NewUnstartedServer(h)
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	srv.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	return up
}

func answerJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

// waitFor polls, because what it waits for happens in another goroutine.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited 20s for %s", what)
		}
	}
}

// ---------------------------------------------------------------------------
// One message, one delivery

// net/http sends a request that has an Idempotency-Key again by itself when a
// connection breaks that it has used before, once for each idle one it holds. A
// destination that read a payment, booked it and then lost the connection booked
// it nine times, and there was one record of it.
func TestAWriteReachesTheDestinationOnce(t *testing.T) {
	const idle = 8
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			var waiting, delivered atomic.Int32
			var dropping atomic.Bool
			full := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if dropping.Load() {
					if r.Header.Get("Idempotency-Key") == "order-1" {
						delivered.Add(1)
					}
					c, _, _ := w.(http.Hijacker).Hijack()
					_ = c.Close()
					return
				}
				// Nobody gets an answer before all are here, so that each of
				// them has a connection of its own.
				if waiting.Add(1) == idle {
					close(full)
				}
				<-full
				answerJSON(w, `{}`)
			}))
			defer up.Close()
			var srv *Server
			ts := newAPI(t, func(s *Server) { srv = s })
			mustCreate(t, ts, mtDoc("once", newMtPartner(t), &mtPartner{Server: up}, mtAllMethods, nil))
			send := func() int {
				path, body := "/t/once/a2b", any(`{"payment_id":"p"}`)
				if method == "DELETE" {
					path, body = path+"?payment_id=p", nil
				}
				return call(t, ts, method, path, mtAIn, body, map[string]string{"Idempotency-Key": "order-1"}).status
			}
			var wg sync.WaitGroup
			for range idle {
				wg.Go(func() {
					if st := send(); st != 200 {
						t.Errorf("setup: got %d", st)
					}
				})
			}
			wg.Wait()
			dropping.Store(true)
			if st := send(); st != 502 {
				t.Errorf("want 502 for a lost answer, got %d", st)
			}
			if n := delivered.Load(); n != 1 {
				t.Errorf("one %s reached the destination %d times", method, n)
			}
			if n := len(mtTrail(t, srv, "ingest.error")); n != 1 {
				t.Errorf("%d records of the lost answer, want 1", n)
			}
		})
	}
}

// A request of which nothing has left yet may go out on another connection: the
// destination has seen none of it. Idle connections die all the time, so without
// this many a forward would fail for nothing.
func TestAForwardThatNeverLeftIsSentOnAnotherConnection(t *testing.T) {
	up := newMtPartner(t)
	var conns []*mutableConn
	ts := newAPI(t, func(s *Server) {
		s.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			conns = append(conns, &mutableConn{Conn: c})
			return conns[len(conns)-1], err
		}
	})
	mustCreate(t, ts, mtDoc("again", newMtPartner(t), up, nil, nil))
	send := func() int {
		return call(t, ts, "POST", "/t/again/a2b", mtAIn, `{"payment_id":"p"}`, map[string]string{"Idempotency-Key": "k"}).status
	}
	if st := send(); st != 200 {
		t.Fatalf("setup: %d", st)
	}
	conns[0].dead.Store(true)
	if st := send(); st != 200 || up.hits() != 2 || len(conns) != 2 {
		t.Errorf("got %d, %d deliveries over %d connections; want 200, 2, 2", st, up.hits(), len(conns))
	}
}

// mutableConn is a connection that can stop taking data.
type mutableConn struct {
	net.Conn
	dead atomic.Bool
}

func (c *mutableConn) Write(b []byte) (int, error) {
	if c.dead.Load() {
		return 0, errors.New("the other side is gone")
	}
	return c.Conn.Write(b)
}

func TestCorrelationHeadersArriveOverHTTP2(t *testing.T) {
	var got atomic.Value
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	up := secureDest(t, srv, func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Proto + " " + r.Header.Get("Idempotency-Key") + " " + r.Header.Get("X-Request-Id"))
		answerJSON(w, `{}`)
	})
	mustCreate(t, ts, mtDoc("h2", newMtPartner(t), &mtPartner{Server: up}, nil, nil))
	call(t, ts, "POST", "/t/h2/a2b", mtAIn, `{}`, map[string]string{"Idempotency-Key": "order-1", "X-Request-Id": "rid-1"})
	if got.Load() != "HTTP/2.0 order-1 rid-1" {
		t.Errorf("the destination saw %q", got.Load())
	}
}

// ---------------------------------------------------------------------------
// A destination that is gone without a word

// blackhole passes connections on to a server. The ones open when drop is called
// stay open and carry nothing any more, as after a failover or in a firewall
// that has forgotten them. New ones work.
// resetting is a destination that speaks HTTP/2, takes each request to its end
// and then resets the stream with the code it is given, instead of answering.
func resetting(t *testing.T, srv *Server, code uint32, delivered *atomic.Int32) string {
	t.Helper()
	donor := secureDest(t, srv, nil) // for its certificate
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: donor.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	const data, headers, rst, settings = 0, 1, 3, 4
	serve := func(c net.Conn) {
		defer c.Close()
		frame := func(kind, flags byte, stream uint32, payload []byte) {
			b := []byte{0, 0, byte(len(payload)), kind, flags}
			_, _ = c.Write(append(wire.BigEndian.AppendUint32(b, stream), payload...))
		}
		if _, err := io.CopyN(io.Discard, c, int64(len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))); err != nil {
			return
		}
		frame(settings, 0, 0, nil)
		for head := make([]byte, 9); ; {
			if _, err := io.ReadFull(c, head); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, c, int64(head[0])<<16|int64(head[1])<<8|int64(head[2])); err != nil {
				return
			}
			kind, last := head[3], head[4]&1 != 0
			switch {
			case kind == settings && !last:
				frame(settings, 1, 0, nil)
			case (kind == data || kind == headers) && last:
				delivered.Add(1)
				frame(rst, 0, wire.BigEndian.Uint32(head[5:]), wire.BigEndian.AppendUint32(nil, code))
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return "https://" + ln.Addr().String()
}

// Up to Go 1.26 the HTTP/2 client took a stream reset with PROTOCOL_ERROR for a
// request that may be sent again, on a new connection, without a pause and
// without an end: 2,000 deliveries of one POST in three seconds.
func TestAResetStreamIsNotSentAgain(t *testing.T) {
	const protocolError = 1
	for _, method := range []string{"POST", "DELETE"} {
		var srv *Server
		var delivered atomic.Int32
		ts := newAPI(t, func(s *Server) { srv = s })
		doc := mtDoc("reset", newMtPartner(t), newMtPartner(t), mtAllMethods, nil)
		doc["b"].(map[string]any)["target_url"] = resetting(t, srv, protocolError, &delivered)
		doc["timeout_sec"] = 2
		mustCreate(t, ts, doc)
		path, body := "/t/reset/a2b", any(`{"payment_id":"p"}`)
		if method == "DELETE" {
			path, body = path+"?payment_id=p", nil
		}
		if r := call(t, ts, method, path, mtAIn, body); r.status != 502 || r.json(t)["code"] != "upstream_failed" {
			t.Errorf("%s: got %d %s", method, r.status, r.body)
		}
		if n := delivered.Load(); n != 1 {
			t.Errorf("%s: the destination got it %d times", method, n)
		}
	}
}

type blackhole struct {
	ln     net.Listener
	drops  atomic.Int32
	opened atomic.Int32
}

func newBlackhole(t *testing.T, to string) *blackhole {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &blackhole{ln: ln}
	t.Cleanup(func() { ln.Close() })
	pass := func(dst, src net.Conn, born int32) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if b.drops.Load() == born && n > 0 {
				_, _ = dst.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.opened.Add(1)
			u, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			born := b.drops.Load()
			go pass(c, u, born)
			go pass(u, c, born)
		}
	}()
	return b
}

func (b *blackhole) drop() { b.drops.Add(1) }

// HTTP/2 puts all requests to a destination on one connection. When its other
// end vanished, every one of them failed until the system gave up on it, after
// about 15 minutes, while a new connection would have worked at once.
func TestADeadHTTP2ConnectionIsReplaced(t *testing.T) {
	was := upstreamPing
	upstreamPing = 300 * time.Millisecond
	t.Cleanup(func() { upstreamPing = was })
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	var proto atomic.Value
	up := secureDest(t, srv, func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		answerJSON(w, `{}`)
	})
	hole := newBlackhole(t, up.Listener.Addr().String())
	doc := mtDoc("dead", newMtPartner(t), &mtPartner{Server: up}, nil, nil)
	doc["b"].(map[string]any)["target_url"] = "https://" + hole.ln.Addr().String()
	doc["timeout_sec"] = 1
	mustCreate(t, ts, doc)
	send := func() int { return call(t, ts, "POST", "/t/dead/a2b", mtAIn, `{}`).status }
	if st := send(); st != 200 || proto.Load() != "HTTP/2.0" || hole.opened.Load() != 1 {
		t.Fatalf("setup: %d over %v, %d connections", st, proto.Load(), hole.opened.Load())
	}
	hole.drop()
	// The first may well be lost. Without the check they all are, for as long as
	// the connection stays: here for good.
	for tries := 1; send() != 200; tries++ {
		if tries == 15 {
			t.Fatalf("%d requests in a row failed, %d connections were opened", tries, hole.opened.Load())
		}
	}
}

// ---------------------------------------------------------------------------
// What a destination sent stays out of the logs

const leakMark = "DE00-REVIEW-0001"

// brokenAnswers are answers that are wrong in ways net/http talks about, each
// with something in it that nobody may write down.
var brokenAnswers = map[string]string{
	"a 204 with a body":        "HTTP/1.1 204 No Content\r\n\r\n{\"iban\":\"" + leakMark + "\"}",
	"a 304 with a body":        "HTTP/1.1 304 Not Modified\r\n\r\n{\"iban\":\"" + leakMark + "\"}",
	"a length that is short":   "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}" + leakMark,
	"no header at all":         "{\"iban\": \"" + leakMark + "\"}\r\n\r\n",
	"a broken status":          "HTTP/1.1 " + leakMark + " OK\r\n\r\n",
	"a broken header":          "HTTP/1.1 200 OK\r\nX-Card " + leakMark + "\r\nContent-Length: 2\r\n\r\n{}",
	"a broken length":          "HTTP/1.1 200 OK\r\nContent-Length: " + leakMark + "\r\n\r\n{}",
	"two lengths":              "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: " + leakMark + "\r\n\r\n{}",
	"an unknown encoding":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + leakMark + "\r\n\r\n{}",
	"a redirect to nowhere":    "HTTP/1.1 302 Found\r\nLocation: https://b.example/%zz?iban=" + leakMark + "\r\nContent-Length: 0\r\n\r\n",
	"a chunk that is not one":  "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + leakMark + "\r\n",
	"a status line too short":  leakMark + "\r\n\r\n",
	"a version nobody has":     "HTTP/" + leakMark + " 200 OK\r\n\r\n",
	"informational, then junk": "HTTP/1.1 103 Early Hints\r\nX: y\r\n\r\n" + leakMark + "\r\n\r\n",
}

func TestBrokenAnswersLeaveNoPayloadInAnyLog(t *testing.T) {
	logs := captureLog(t)
	log.SetOutput(quietLog{logs}) // as main does; captureLog puts the old one back
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	spoke := 0
	for name, answer := range brokenAnswers {
		id := strings.NewReplacer(" ", "-", ",", "").Replace(name)
		// Some never end, by the rules of HTTP, so nobody should wait long.
		mustCreate(t, ts, map[string]any{"id": id, "timeout_sec": 1, "a": map[string]any{"inbound_token": mtAIn}, "b": map[string]any{"target_url": rawDest(t, answer)}})
		before := len(logs.String())
		call(t, ts, "POST", "/t/"+id+"/a2b", mtAIn, `{"x":1}`)
		row := srv.logs.List(id, 1)[0]
		if strings.Contains(row.Err, leakMark) {
			t.Errorf("%s: in the activity log: %s", name, row.Err)
		}
		if row.Err != "" && !strings.Contains(row.Err, "http://127.0.0.1") && row.Upstream == 0 {
			t.Errorf("%s: the activity log no longer says which host: %s", name, row.Err)
		}
		if strings.HasPrefix(name, "a 204") || strings.HasPrefix(name, "a length") {
			// net/http notices the rest when it next looks at the connection.
			waitFor(t, "net/http to report the bytes that were left over", func() bool {
				return strings.Contains(logs.String()[before:], "idle HTTP channel")
			})
			spoke++
		}
	}
	if spoke != 2 {
		t.Errorf("%d of the answers that net/http logs were tried, want 2", spoke)
	}
	if out := logs.String(); strings.Contains(out, "REVIEW") {
		t.Errorf("payload in the process log:\n%s", out)
	}
	if trail := strictTrail(t, srv); strings.Contains(trail, "REVIEW") {
		t.Errorf("payload on the audit trail:\n%s", trail)
	}
}

func TestQuietLogCutsOnlyWhatItMust(t *testing.T) {
	var out strings.Builder
	l := log.New(quietLog{&out}, "", 0)
	l.Print("admin auth denied (ip 192.0.2.1)")
	l.Printf("Unsolicited response received on idle HTTP channel starting with %q; err=%v", "secret", nil)
	want := "admin auth denied (ip 192.0.2.1)\n" +
		"Unsolicited response received on idle HTTP channel (its content is not logged)\n"
	if out.String() != want {
		t.Errorf("got  %q\nwant %q", out.String(), want)
	}
	if err := log.New(quietLog{failingWriter{}}, "", 0).Output(1, "received on idle HTTP channel"); err == nil {
		t.Error("a failed write was reported as done")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("full") }

// ---------------------------------------------------------------------------
// Redirects

// A server that redirects for a trailing slash or to https repeats the query it
// was called with. The target's own query is where an operator may have put a
// credential, and the redirect went to the other party with it.
func TestARedirectDoesNotHandOverTheTargetsQuery(t *testing.T) {
	const secret = "review-operator-secret"
	ts := newAPI(t)
	var style, code atomic.Value
	code.Store(http.StatusTemporaryRedirect)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.RawQuery
		loc := map[string]string{
			"slash":      r.URL.Path + "/?" + q,
			"https":      "https://" + r.Host + r.URL.Path + "?" + q,
			"sign-in":    "https://sso.example/login?next=" + strings.NewReplacer("?", "%3F", "=", "%3D", "&", "%26").Replace(r.URL.Path+"?"+q),
			"lower":      "/login?next=%2fapi%3fkey%3d" + secret,
			"lower path": "/login/%2fapi%3fkey%3d" + secret,
			"in a path":  "/login/then/" + strings.NewReplacer("/", "%2F", "?", "%3F", "=", "%3D").Replace(r.URL.Path+"?"+q) + "/",
			"only":       "?page=2&" + q,
			"fragment":   "/app#/start?" + q,
			"json":       "/elsewhere/?" + q,
		}[style.Load().(string)]
		w.Header().Set("Location", loc)
		if style.Load() == "json" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(code.Load().(int))
		fmt.Fprintf(w, `{"moved":%q}`, loc)
	}))
	defer up.Close()
	doc := mtDoc("fixed", newMtPartner(t), &mtPartner{Server: up}, mtAllMethods, nil)
	doc["b"].(map[string]any)["target_url"] = up.URL + "/api?key=" + secret
	mustCreate(t, ts, doc)
	plain := mtDoc("plain", newMtPartner(t), &mtPartner{Server: up}, mtAllMethods, nil)
	plain["b"].(map[string]any)["target_url"] = up.URL + "/api"
	mustCreate(t, ts, plain)

	for name, want := range map[string]string{
		"slash": "/api/", "https": "https://" + up.Listener.Addr().String() + "/api", "sign-in": "https://sso.example/login",
		"in a path": "/login/then/%2Fapi", "only": "", "fragment": "/app#/start", "json": "/elsewhere/",
		"lower": "/login", "lower path": "/login/%2fapi",
	} {
		style.Store(name)
		for _, method := range []string{"POST", "GET"} {
			path, body := "/t/fixed/a2b", any(`{"payment_id":"p"}`)
			if method == "GET" {
				path, body = path+"?payment_id=p", nil
			}
			r := call(t, ts, method, path, mtAIn, body)
			if r.status != http.StatusTemporaryRedirect || r.hdr.Get("Location") != want {
				t.Errorf("%s, %s: got %d to %q, want 307 to %q", name, method, r.status, r.hdr.Get("Location"), want)
			}
			if all := fmt.Sprint(r.hdr, string(r.body)); strings.Contains(all, secret) || strings.Contains(all, "payment_proof") {
				t.Errorf("%s, %s: the caller got %s", name, method, all)
			}
		}
	}

	style.Store("slash")
	for _, c := range []int{300, 301, 302, 303, 308} {
		code.Store(c)
		r := call(t, ts, "POST", "/t/fixed/a2b", mtAIn, `{"payment_id":"p"}`)
		if all := fmt.Sprint(r.hdr, string(r.body)); r.status != c || strings.Contains(all, secret) {
			t.Errorf("a %d reached the caller as %d %s", c, r.status, all)
		}
	}

	// Without a query of the operator's there is nothing to protect, and the
	// redirect crosses as it always has.
	style.Store("slash")
	if r := call(t, ts, "POST", "/t/plain/a2b", mtAIn, `{}`); r.hdr.Get("Location") != "/api/?" || !strings.Contains(string(r.body), "moved") {
		t.Errorf("a redirect from a target without a query changed: %v %s", r.hdr, r.body)
	}
}

// ---------------------------------------------------------------------------
// How much is worked on at once

func TestWorkSlots(t *testing.T) {
	ws := newWorkSlots()
	take := func(ctx context.Context, size int) (func(), bool) {
		t.Helper()
		var free func()
		ok, done := false, make(chan struct{})
		go func() {
			free, ok = ws.take(ctx, size)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("still waiting for a place after 10s")
		}
		return free, ok
	}
	ctx := context.Background()
	var frees []func()
	for range largeSlots {
		free, ok := take(ctx, largeBody)
		if !ok {
			t.Fatal("no place for a large message although there are some")
		}
		frees = append(frees, free)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, ok := take(gone, largeBody); ok {
		t.Fatalf("more than %d large messages at once", largeSlots)
	}
	if free, ok := take(ctx, largeBody-1); !ok {
		t.Error("a small message found no place because of large ones")
	} else {
		free()
	}
	time.AfterFunc(50*time.Millisecond, func() {
		frees[0]()
		frees[0]() // a second call must not give back a place that is not its own
	})
	if _, ok := take(ctx, largeBody); !ok {
		t.Error("the one that waited did not get the place")
	}
	if _, ok := take(gone, largeBody); ok {
		t.Error("giving one place back twice made two")
	}
}

// post sends a message that is given up with ctx, so that a test about waiting
// fails instead of waiting itself.
func post(ctx context.Context, url, token, body string) (status, size int, err error) {
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, len(b), err
}

// bulk is a message of the given size that the test map leaves alone.
func bulk(size int) string { return `{"pad":"` + strings.Repeat("x", size) + `"}` }

// A place is for work, not for waiting: far more messages than places can be on
// their way to a slow destination.
func TestAWaitingForwardHoldsNoPlace(t *testing.T) {
	const n = 3 * largeSlots
	arrived, release := make(chan struct{}, n), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		<-release
		answerJSON(w, bulk(largeBody))
	}))
	defer up.Close()
	ts := newAPI(t)
	mustCreate(t, ts, mtDoc("many", newMtPartner(t), &mtPartner{Server: up}, nil, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if st, size, err := post(ctx, ts.URL+"/t/many/a2b", mtAIn, bulk(2*largeBody)); st != 200 || size < largeBody {
				t.Errorf("got %d with %d bytes: %v", st, size, err)
			}
		})
	}
	defer wg.Wait()
	defer close(release)
	for i := range n {
		select {
		case <-arrived:
		case <-time.After(20 * time.Second):
			t.Fatalf("%d of %d messages reached the destination; the others wait for a place that a waiting one holds", i, n)
		}
	}
}

func TestOnlySoManyLargeMessagesAreInWork(t *testing.T) {
	up := newMtPartner(t)
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	mustCreate(t, ts, mtDoc("busy", newMtPartner(t), up, nil, nil))
	var frees []func()
	for range largeSlots {
		free, _ := srv.work.take(context.Background(), largeBody)
		frees = append(frees, free)
	}
	limit, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	send := func(ctx context.Context, body string) (int, error) {
		st, _, err := post(ctx, ts.URL+"/t/busy/a2b", mtAIn, body)
		return st, err
	}

	// Small ones pass.
	if st, err := send(limit, `{"payment_id":"p"}`); st != 200 {
		t.Fatalf("a small message while the large places are taken: %d %v", st, err)
	}
	up.take(t)

	// A large one waits, and stops waiting when its caller goes away.
	ctx, hangUp := context.WithCancel(limit)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if st, err := send(ctx, bulk(largeBody)); err == nil {
			t.Errorf("answered %d although nothing could be worked on", st)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	hangUp()
	<-done
	waitFor(t, "the row of the caller that hung up", func() bool { return srv.logs.List("busy", 1)[0].Status == statusHungUp })
	if up.hits() != 0 {
		t.Error("a message was forwarded without a place to work on it")
	}

	// The answer needs a place as well.
	up.answer(200, "application/json", bulk(largeBody))
	got := make(chan int, 1)
	go func() {
		defer close(got)
		st, _ := send(limit, `{"payment_id":"p"}`)
		got <- st
	}()
	waitFor(t, "the forward", func() bool { return up.hits() == 1 })
	select {
	case st := <-got:
		t.Errorf("a large answer was worked on without a place: %d", st)
	case <-time.After(200 * time.Millisecond):
	}
	frees[0]()
	if st := <-got; st != 200 {
		t.Errorf("after a place was free: %d", st)
	}
}

// Whoever is told no must be able to read it slowly without holding the others
// up: the place is given back when the answer begins.
func TestAnAnswerHoldsNoPlace(t *testing.T) {
	ws := newWorkSlots()
	free, _ := ws.take(context.Background(), largeBody)
	rec := httptest.NewRecorder()
	w := freeing{rec, free}
	writeJSON(w, 400, "no")
	if rec.Code != 400 || len(ws.large) != 0 {
		t.Errorf("status %d, %d places still taken", rec.Code, len(ws.large))
	}
	if w.Unwrap() != http.ResponseWriter(rec) {
		t.Error("the write deadline can no longer be set through it")
	}
}

// ---------------------------------------------------------------------------
// Answers that cannot be read, and answers that say no

func TestAnswersThatCannotBeRead(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	a, b := newMtPartner(t), newMtPartner(t)
	mustCreate(t, ts, mtDoc("lax", a, b, nil, nil))
	strict := mtDoc("strict", a, b, nil, nil)
	strict["strict_transforms"] = true
	mustCreate(t, ts, strict)
	nomap := mtDoc("nomap", a, b, nil, nil)
	nomap["map"], nomap["strict_transforms"] = []map[string]any{}, true
	mustCreate(t, ts, nomap)

	for name, tc := range map[string]struct {
		body   string
		unread bool
	}{
		"a byte of Latin-1": {"{\"payment_proof\":\"P\",\"created_epoch\":\"never\",\"name\":\"Jos\xe9\"}", true},
		"two documents":     {`{"payment_proof":"P"}{"payment_proof":"Q"}`, true},
		"cut short":         {`{"payment_proof":"P"`, true},
		"a page":            {"<html>Jos\xe9 payment_proof</html>", false},
		"text":              {"payment_proof", false},
		"a bare list":       {`[{"payment_proof":"P"}]`, false},
		"nothing":           {"", false},
	} {
		b.answer(200, "application/json", tc.body)
		warned := ""
		if tc.unread {
			warned = "1"
		}
		if r := call(t, ts, "POST", "/t/lax/a2b", mtAIn, `{}`); r.status != 200 || string(r.body) != tc.body || r.hdr.Get("X-Xlate-Warnings") != warned {
			t.Errorf("%s: got %d, warnings %q, %q", name, r.status, r.hdr.Get("X-Xlate-Warnings"), r.body)
		}
		r := call(t, ts, "POST", "/t/strict/a2b", mtAIn, `{}`)
		if tc.unread {
			if r.status != 502 || r.json(t)["code"] != "upstream_invalid" || strings.Contains(string(r.body), "payment_proof") {
				t.Errorf("%s, strict: got %d %q", name, r.status, r.body)
			}
		} else if r.status != 200 || string(r.body) != tc.body {
			t.Errorf("%s, strict: got %d %q", name, r.status, r.body)
		}
		// With no map there are no names to keep apart.
		if r := call(t, ts, "POST", "/t/nomap/a2b", mtAIn, `{}`); r.status != 200 || r.hdr.Get("X-Xlate-Warnings") != "" {
			t.Errorf("%s, no map: got %d, warnings %q", name, r.status, r.hdr.Get("X-Xlate-Warnings"))
		}
	}
	// An error page is no different: under strict it is not shown, and the status
	// says what the destination thought.
	b.answer(400, "application/json", `{"payment_proof":"P"`)
	if r := call(t, ts, "POST", "/t/lax/a2b", mtAIn, `{}`); r.status != 400 || r.hdr.Get("X-Xlate-Warnings") != "1" {
		t.Errorf("a 400 cut short: got %d, warnings %q", r.status, r.hdr.Get("X-Xlate-Warnings"))
	}
	if r := call(t, ts, "POST", "/t/strict/a2b", mtAIn, `{}`); r.status != 400 || r.json(t)["code"] != "upstream_invalid" {
		t.Errorf("a 400 cut short, strict: got %d %s", r.status, r.body)
	}
	found := false
	for _, rec := range mtTrail(t, srv, "ingest.rejected") {
		found = found || rec["reason"] == "response_unreadable"
	}
	if !found || strings.Contains(strictTrail(t, srv), "Jos") {
		t.Errorf("the refusal is not on the trail as it should be:\n%s", strictTrail(t, srv))
	}
}

// net/http undoes gzip, which it asks for. Anything else a destination sends on
// its own account is passed on with its label, or nobody could undo it.
func TestAnAnswerInAnotherEncodingKeepsItsLabel(t *testing.T) {
	ts := newAPI(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte("\x0b\x02\x80{}\x03"))
	}))
	defer up.Close()
	a := newMtPartner(t)
	mustCreate(t, ts, mtDoc("lax", a, &mtPartner{Server: up}, nil, nil))
	strict := mtDoc("strict", a, &mtPartner{Server: up}, nil, nil)
	strict["strict_transforms"] = true
	mustCreate(t, ts, strict)
	r := call(t, ts, "POST", "/t/lax/a2b", mtAIn, `{}`)
	if r.status != 200 || r.hdr.Get("Content-Encoding") != "br" || r.hdr.Get("X-Xlate-Warnings") != "1" || string(r.body) != "\x0b\x02\x80{}\x03" {
		t.Errorf("got %d %v %q", r.status, r.hdr, r.body)
	}
	r = call(t, ts, "POST", "/t/strict/a2b", mtAIn, `{}`)
	if r.status != 502 || r.json(t)["code"] != "upstream_invalid" || r.hdr.Get("Content-Encoding") != "" {
		t.Errorf("strict: got %d %v %q", r.status, r.hdr, r.body)
	}
}

// A document is told by how it opens, and three things hid that: several marks or
// a line end before one, UTF-16, and brotli that stores a short text as it is. It
// crossed in the destination's names without a word, under strict too.
func TestADocumentBehindMarksOrInAnotherEncodingIsNotMissed(t *testing.T) {
	utf16 := func(s string, mark string, big bool) string {
		b := []byte(mark)
		for _, c := range []byte(s) {
			if big {
				b = append(b, 0, c)
			} else {
				b = append(b, c, 0)
			}
		}
		return string(b)
	}
	label, sent := "", ""
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if label != "" {
			w.Header().Set("Content-Encoding", label)
		}
		answerJSON(w, sent)
	}))
	defer up.Close()
	ts := newAPI(t)
	for _, id := range []string{"lax", "strict"} {
		doc := mtDoc(id, newMtPartner(t), &mtPartner{Server: up}, nil, nil)
		doc["strict_transforms"] = id == "strict"
		mustCreate(t, ts, doc)
	}
	const doc, mark = `{"payment_proof":"P-1"}`, "\ufeff"
	const stored = "\x60\x01\x10" + doc + "\x03" // brotli, window 16
	for _, tc := range []struct {
		name, label, body, want string // want "" is an answer that cannot be read
	}{
		{"two marks", "", mark + mark + doc, `{"payment_id":"P-1"}`},
		{"a line end and a mark", "", "\r\n" + mark + " " + doc, `{"payment_id":"P-1"}`},
		{"marks and a label that is wrong", "utf-8", mark + mark + doc, `{"payment_id":"P-1"}`},
		{"an escaped control character", "utf-8", `{"payment_proof":"\u0001"}`, `{"payment_id":"\u0001"}`},
		{"a raw DEL, which JSON allows", "utf-8", "{\"payment_proof\":\"\x7f\"}", "{\"payment_id\":\"\x7f\"}"},
		{"UTF-16 LE", "", utf16(doc, "\xff\xfe", false), ""},
		{"UTF-16 BE", "", utf16(doc, "\xfe\xff", true), ""},
		{"UTF-16 LE without a mark", "", utf16(doc, "", false), ""},
		{"UTF-16 BE without a mark", "", utf16("\n "+doc, "", true), ""},
		{"brotli that is valid UTF-8", "br", stored, ""},
		{"a page in UTF-16", "", utf16("<html>", "\xff\xfe", false), utf16("<html>", "\xff\xfe", false)},
		{"a mark and text", "", mark + mark + "OK", mark + mark + "OK"},
		{"text with a form feed", "", "a\fb", "a\fb"},
		{"text under a wrong label", "utf-8", "one\ttwo\r\n", "one\ttwo\r\n"},
		{"only marks", "", mark + "\n" + mark, mark + "\n" + mark},
	} {
		label, sent = tc.label, tc.body
		lax, strict := call(t, ts, "POST", "/t/lax/a2b", mtAIn, `{}`), call(t, ts, "POST", "/t/strict/a2b", mtAIn, `{}`)
		if tc.want != "" {
			for _, r := range []apiResp{lax, strict} {
				if r.status != 200 || string(r.body) != tc.want || r.hdr.Get("X-Xlate-Warnings") != "" || r.hdr.Get("Content-Encoding") != "" {
					t.Errorf("%s: got %d %v %q", tc.name, r.status, r.hdr, r.body)
				}
			}
			continue
		}
		if lax.status != 200 || string(lax.body) != tc.body || lax.hdr.Get("X-Xlate-Warnings") != "1" || lax.hdr.Get("Content-Encoding") != tc.label {
			t.Errorf("%s: got %d %v %q", tc.name, lax.status, lax.hdr, lax.body)
		}
		if strict.status != 502 || strict.json(t)["code"] != "upstream_invalid" || strict.hdr.Get("Content-Encoding") != "" {
			t.Errorf("%s, strict: got %d %v %q", tc.name, strict.status, strict.hdr, strict.body)
		}
	}
}

// What is not UTF-8 is not JSON. The decoder puts U+FFFD in its place without a
// word, so a name in Latin-1 arrived altered.
// Some servers write the character set into Content-Encoding, or "none". The
// document is plain all the same, and is translated. A text is relayed.
func TestAWrongEncodingLabelDoesNotStopTheTranslation(t *testing.T) {
	ts := newAPI(t)
	label, sent := "", ""
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", label)
		answerJSON(w, sent)
	}))
	defer up.Close()
	doc := mtDoc("strict", newMtPartner(t), &mtPartner{Server: up}, nil, nil)
	doc["strict_transforms"] = true
	mustCreate(t, ts, doc)
	for _, label = range []string{"utf-8", "none", "binary", "identity, identity", "Identity", "gzip, identity"} {
		for body, want := range map[string]string{
			`{"payment_proof":"P"}`:           `{"payment_id":"P"}`,
			"\ufeff{\"payment_proof\":\"P\"}": `{"payment_id":"P"}`,
			"OK":                              "OK",
			"":                                "",
		} {
			sent = body
			r := call(t, ts, "POST", "/t/strict/a2b", mtAIn, `{}`)
			if r.status != 200 || string(r.body) != want || r.hdr.Get("X-Xlate-Warnings") != "" || r.hdr.Get("Content-Encoding") != "" {
				t.Errorf("%q, %q: got %d %v %s", label, body, r.status, r.hdr, r.body)
			}
		}
	}
}

func TestARequestThatIsNotUTF8IsRefused(t *testing.T) {
	ts := newAPI(t)
	a, b := newMtPartner(t), newMtPartner(t)
	mustCreate(t, ts, mtDoc("latin", a, b, nil, nil))
	for _, body := range []string{"{\"payment_id\":\"Jos\xe9\"}", "{\"Jos\xe9\":1}", "\xff\xfe{\x00}\x00"} {
		r := call(t, ts, "POST", "/t/latin/a2b", mtAIn, body)
		if r.status != 400 || r.json(t)["code"] != "bad_json" || !strings.Contains(string(r.body), "UTF-8") {
			t.Errorf("%q: got %d %s", body, r.status, r.body)
		}
	}
	if b.hits() != 0 {
		t.Error("an altered message was forwarded")
	}
	// The dry run says the same.
	r := admin(t, ts, "POST", "/api/admin/accounts/latin/test", "{\"direction\":\"a2b\",\"payload\":{\"payment_id\":\"Jos\xe9\"}}")
	if r.status != 400 || !strings.Contains(string(r.body), "UTF-8") {
		t.Errorf("dry run: got %d %s", r.status, r.body)
	}
}

// A destination that refuses a request in a shape the map cannot take used to
// be reported as a failed gateway: a mistake that needs correcting looked like
// one that needs repeating.
func TestADestinationsRefusalKeepsItsStatus(t *testing.T) {
	var srv *Server
	ts := newAPI(t, func(s *Server) { srv = s })
	status, retry, body := http.StatusOK, "", ""
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer up.Close()
	a, b := newMtPartner(t), &mtPartner{Server: up}
	rows := []map[string]any{
		{"a": "lines[].sku", "b": "items[].product_code"},
		{"a": "created_at", "b": "created_epoch", "transform": rootDate},
	}
	mustCreate(t, ts, rootDoc("lax", a, b, rows, nil))
	mustCreate(t, ts, rootDoc("strict", a, b, rows, map[string]any{"strict_transforms": true}))
	mustCreate(t, ts, rootDoc("wrap", a, b, rootWrapRows, nil))

	failures := func() uint64 { return srv.stats.Snapshot().ServerErr }
	for name, tc := range map[string]struct {
		id, body, retry string
		sent, want      int
	}{
		"a list field that is missing": {"lax", `{"items":["This field is required."]}`, "", 400, 400},
		"a date that is refused":       {"strict", `{"created_epoch":["must be later"]}`, "", 422, 422},
		"an envelope without data":     {"wrap", `{"success":false,"message":"slow down","data":null}`, "30", 429, 429},
		"an answer that is no refusal": {"lax", `{"items":["x"]}`, "", 200, 502},
		"a destination that is down":   {"lax", `{"items":["x"]}`, "60", 503, 503},
	} {
		status, retry, body = tc.sent, tc.retry, tc.body
		before := failures()
		msg := `{"created_at":"2024-03-01T09:00:00Z"}`
		if tc.id == "wrap" {
			msg = `[{"sku":"s"}]`
		}
		r := call(t, ts, "POST", "/t/"+tc.id+"/a2b", mtAIn, msg)
		if r.status != tc.want || r.json(t)["code"] != "upstream_invalid" || r.hdr.Get("Retry-After") != tc.retry {
			t.Errorf("%s: want %d upstream_invalid, Retry-After %q; got %d %q %s", name, tc.want, tc.retry, r.status, r.hdr.Get("Retry-After"), r.body)
		}
		for _, leak := range []string{"items", "created_epoch", "required", "later", "success", "slow down"} {
			if strings.Contains(string(r.body), leak) {
				t.Errorf("%s: %q reached the caller: %s", name, leak, r.body)
			}
		}
		if failed := failures() - before; failed != 0 && tc.want < 500 {
			t.Errorf("%s: counted as a failure of the destination", name)
		}
	}
	if n := len(mtTrail(t, srv, "ingest.rejected")); n != 5 {
		t.Errorf("%d records of a withheld answer, want 5", n)
	}
}

// ---------------------------------------------------------------------------
// Giving up

func TestAccountTimeoutIsHonoured(t *testing.T) {
	stop := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	defer close(stop)
	ts, trail := newAPIWithTrail(t)
	acct := mustCreate(t, ts, map[string]any{"id": "x", "timeout_sec": 1, "b": map[string]any{"target_url": up.URL}})
	done := make(chan apiResp, 1)
	go func() { done <- call(t, ts, "POST", "/t/x/a2b", sideToken(acct, "a"), `{}`) }()
	select {
	case r := <-done:
		if r.status != 502 || !strings.Contains(readTrail(t, trail), `"kind":"timeout"`) {
			t.Errorf("got %d %s", r.status, r.body)
		}
	case <-time.After(20 * time.Second):
		t.Error("still waiting after 20s with a timeout of 1s")
	}
}

// A caller that hangs up ends the forward, before the answer or in the middle of
// it. That is no failure of the destination and must not look like one.
func TestACallerThatHangsUpEndsTheForward(t *testing.T) {
	for _, half := range []bool{false, true} {
		t.Run(fmt.Sprintf("answer begun=%v", half), func(t *testing.T) {
			arrived, ended := make(chan struct{}), make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if half {
					w.Header().Set("Content-Length", "100")
					_, _ = io.WriteString(w, "{")
					_ = http.NewResponseController(w).Flush()
				}
				close(arrived)
				<-r.Context().Done()
				close(ended)
			}))
			defer up.Close()
			var srv *Server
			ts := newAPI(t, func(s *Server) { srv = s })
			mustCreate(t, ts, mtDoc("gone", newMtPartner(t), &mtPartner{Server: up}, nil, nil))
			ctx, hangUp := context.WithCancel(context.Background())
			req, err := http.NewRequestWithContext(ctx, "POST", ts.URL+"/t/gone/a2b", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+mtAIn)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, err := http.DefaultClient.Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			<-arrived
			hangUp()
			<-done
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the destination is still asked for an answer nobody waits for")
			}
			waitFor(t, "the row", func() bool { return len(srv.logs.List("gone", 1)) == 1 })
			if row := srv.logs.List("gone", 1)[0]; row.Status != statusHungUp || row.Err != "the caller hung up" {
				t.Errorf("activity row: %+v", row)
			}
			if recs := mtTrail(t, srv, "ingest.error"); len(recs) != 1 || recs[0]["kind"] != "caller_gone" {
				t.Errorf("trail: %v", recs)
			}
			if s := srv.stats.Snapshot(); s.ServerErr != 0 || s.Upstream != 0 || s.Total != 1 {
				t.Errorf("counted as a failure of the destination: %+v", s)
			}
		})
	}
}
