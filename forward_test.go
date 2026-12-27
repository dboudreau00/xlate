package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	wire "encoding/binary"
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
