// xlate is a bidirectional REST field-translation gateway.
//
// Each account pairs two systems (A and B) that speak different field
// vocabularies. xlate accepts a request from either side (a POST unless the
// account grants that side more methods), renames fields according to the
// account's map, forwards the same method to the opposite side's target URL
// with that side's credentials, and reverse-maps the JSON response — so
// both parties only ever see their own field names.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "0.5.4"

// maxBodyCeiling is the most -max-body may be. A message is held in memory, so
// a larger cap is a mistake, and near the top of int64 the limit on an answer
// (one byte more) overflowed and every answer was relayed empty.
const maxBodyCeiling = 1 << 30

//go:embed web/admin.html
var adminHTML []byte

// quietLog keeps payloads out of the process log. net/http finds bytes on an
// idle connection when a destination sends a body with a 204, or more of one
// than its Content-Length announced, and writes up to 4 KB of them to the
// standard logger. It has no setting for that, so the line is cut here. (No
// other line it writes by default quotes a body or a header, checked in the
// pinned version.)
type quietLog struct{ w io.Writer }

func (q quietLog) Write(line []byte) (int, error) {
	const until = "received on idle HTTP channel"
	if i := bytes.Index(line, []byte(until)); i >= 0 {
		if _, err := fmt.Fprintf(q.w, "%s (its content is not logged)\n", line[:i+len(until)]); err != nil {
			return 0, err
		}
		return len(line), nil
	}
	return q.w.Write(line)
}

func main() {
	log.SetOutput(quietLog{os.Stderr})
	var (
		listen     = flag.String("listen", ":8080", "listen address")
		statePath  = flag.String("state", "xlate.state.json", "path to state file")
		adminToken = flag.String("admin-token", "", "admin API token (or env XLATE_ADMIN_TOKEN; generated per-run if unset)")
		logSize    = flag.Int("log-size", 500, "activity ring buffer size")
		maxBody    = flag.Int64("max-body", 2<<20, "max request/response body bytes")
		tlsCert    = flag.String("tls-cert", "", "TLS certificate file (serve HTTPS when set with -tls-key)")
		tlsKey     = flag.String("tls-key", "", "TLS key file")

		auditPath   = flag.String("audit", "xlate.audit.jsonl", "hash-chained audit trail path (empty disables — not recommended)")
		verifyAudit = flag.String("verify-audit", "", "verify an audit trail's hash chain and exit")

		alertWebhook = flag.String("alert-webhook", "", "URL to POST tripwire alerts to (JSON)")
		alertSecret  = flag.String("alert-secret", "", "HMAC-SHA256 secret for X-Xlate-Signature on alerts (or env XLATE_ALERT_SECRET)")

		tripThreshold = flag.Int("trip-threshold", 5, "refused attempts tolerated per account; the tripwire fires when exceeded")
		tripWindow    = flag.Duration("trip-window", 5*time.Minute, "sliding window for counting refused attempts")
		tripLock      = flag.Duration("trip-lock", defaultTripLock, "lockout duration in mode=lock, and in mode=freeze if an account cannot be saved as disabled")
		tripMode      = flag.String("trip-mode", "lock", "tripwire action: lock | freeze | alert")

		trustProxy  = flag.Bool("trust-proxy", false, "trust the first X-Forwarded-For hop for client IPs (only behind a proxy that replaces the header)")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if err := checkArgs(flag.CommandLine); err != nil {
		log.Fatal(err)
	}

	if *showVersion {
		fmt.Println("xlate " + version)
		return
	}

	if *verifyAudit != "" {
		if err := VerifyAudit(*verifyAudit, os.Stdout); err != nil {
			log.Fatalf("audit verification FAILED: %v", err)
		}
		return
	}
	// Flags are validated up front so a typo fails at start rather than
	// producing a server that is quietly misconfigured.
	switch *tripMode {
	case "lock", "freeze", "alert":
	default:
		log.Fatalf("-trip-mode must be lock, freeze, or alert (got %q)", *tripMode)
	}
	if *tripThreshold < 0 || *tripThreshold > maxTripThreshold {
		log.Fatalf("-trip-threshold must be between 0 and %d (got %d)", maxTripThreshold, *tripThreshold)
	}
	if *tripWindow <= 0 {
		log.Fatalf("-trip-window must be positive (got %s)", *tripWindow)
	}
	if *tripMode == "lock" && *tripLock <= 0 {
		log.Fatalf("-trip-lock must be positive in mode lock (got %s)", *tripLock)
	}
	if *maxBody < 1024 || *maxBody > maxBodyCeiling {
		log.Fatalf("-max-body must be between 1024 and %d bytes (got %d)", int64(maxBodyCeiling), *maxBody)
	}
	if *logSize < 1 {
		log.Fatalf("-log-size must be at least 1 (got %d)", *logSize)
	}
	if *listen == "" {
		log.Fatal("-listen must not be empty")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("-tls-cert and -tls-key must be set together")
	}
	if *statePath == "" {
		log.Fatal("-state must not be empty")
	}
	if err := checkAuditPath(*auditPath); err != nil {
		log.Fatal(err)
	}

	token := *adminToken
	if token == "" {
		token = os.Getenv("XLATE_ADMIN_TOKEN")
	}
	generated := false
	if token == "" {
		token = newAdminToken()
		generated = true
	} else if err := checkAdminToken(token); err != nil {
		log.Fatalf("%v (use e.g. `openssl rand -hex 32`)", err)
	}

	secret := *alertSecret
	if secret == "" {
		secret = os.Getenv("XLATE_ALERT_SECRET")
	}
	if *alertWebhook != "" {
		if err := checkWebhook(*alertWebhook, secret); err != nil {
			log.Fatal(err)
		}
	}

	// Loaded here rather than by ServeTLS, which would find a wrong path only
	// after server.start was on the trail: one more record on every restart a
	// supervisor tries.
	var certs []tls.Certificate
	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("tls: %v", err)
		}
		certs = append(certs, cert)
	}

	// The port is taken before either file is opened. A second copy started
	// by mistake then stops here; opening the trail first let it write its own
	// server.start over the end of the running instance's file, which breaks
	// the hash chain for good.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	// On another port the same mistake gets this far, and stops here.
	if err := claimFiles(*statePath, *auditPath); err != nil {
		log.Fatal(err)
	}

	store, err := OpenStore(*statePath)
	if err != nil {
		log.Fatalf("state: %v", err)
	}

	var audit *AuditLog
	if *auditPath != "" {
		audit, err = OpenAudit(*auditPath)
		if err != nil {
			log.Fatalf("audit: %v", err)
		}
	} else {
		log.Print("WARNING: audit trail disabled (-audit \"\")")
	}

	if *alertWebhook != "" && secret == "" {
		log.Print("WARNING: alert webhook is unsigned (-alert-secret unset); receivers cannot authenticate alerts")
	}

	srv := NewServer(store, NewRing(*logSize), token, *maxBody, adminHTML)
	srv.audit = audit
	srv.trip = NewTripwire(*tripThreshold, *tripWindow, *tripLock, *tripMode)
	srv.alerter = NewAlerter(*alertWebhook, secret, audit)
	srv.trustProxy = *trustProxy
	hs := newHTTPServer(*listen, srv.routes())
	hs.TLSConfig.Certificates = certs
	cut := cuttable(hs)

	scheme := "http"
	if *tlsCert != "" && *tlsKey != "" {
		scheme = "https"
	}
	log.Printf("xlate %s listening on %s", version, *listen)
	log.Printf("admin ui: %s://%s/admin/", scheme, displayAddr(*listen))
	log.Printf("state: %s (%d accounts)", *statePath, store.Count())
	if audit != nil {
		log.Printf("audit: %s (verify anytime: xlate -verify-audit %s)", *auditPath, *auditPath)
	}
	log.Printf("tripwire: >%d refused in %s -> %s", *tripThreshold, *tripWindow, *tripMode)
	if generated {
		log.Printf("admin token (generated for this run — pin it with -admin-token or XLATE_ADMIN_TOKEN):")
		log.Printf("  %s", token)
	}
	srv.auditEmit("system", "server.start", map[string]any{
		"version": version, "listen": *listen, "accounts": store.Count(),
		"trip_mode": *tripMode, "trip_threshold": *tripThreshold,
	})

	done := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		window := drainWindow(store)
		log.Printf("shutting down (draining up to %s)", window)
		finish(hs, cut, window)
		if !srv.alerter.Wait(alertDrain) {
			log.Printf("shutdown: an alert is still on its way after %s; what becomes of it is not on the trail", alertDrain)
		}
		srv.settleDenied(time.Now().Add(adminDeniedWindow))
		srv.auditEmit("system", "server.stop", map[string]any{"version": version})
		if err := audit.Close(); err != nil {
			log.Printf("audit: %v", err)
		}
		close(done)
	}()

	if scheme == "https" {
		err = hs.ServeTLS(ln, "", "")
	} else {
		err = hs.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
	<-done
}

// checkArgs refuses what flag.Parse lets through. It stops at the first word that
// is no flag, and every flag after that one, the state file and the trail among
// them, would be dropped without a word. The word may be half of a secret with a
// space in it, so only its place is named.
//
// An empty -verify-audit is what a script passes when its variable is not set. It
// would start a gateway in place of the check.
func checkArgs(fs *flag.FlagSet) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("argument %d is not a flag, and nothing after it would be read; put a value that has spaces in quotes, and write a yes/no flag on its own or with =, as in -trust-proxy=true", len(os.Args)-fs.NArg())
	}
	var err error
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "verify-audit" && f.Value.String() == "" {
			err = errors.New("-verify-audit needs the path of a trail")
		}
	})
	return err
}

// drainWindow is how long a stop lets requests finish by themselves: as long as
// the slowest upstream call may take, plus a margin.
func drainWindow(store *Store) time.Duration { return store.MaxTimeout() + 5*time.Second }

// cutGrace is how long requests that were cut have to write their record and
// their answer. With the longest window and alertDrain it has to stay under the
// 330 seconds that deploy/xlate.service gives.
const cutGrace = 5 * time.Second

// errStopping is why the context of a request ended that a stop has cut.
var errStopping = errors.New("xlate is stopping")

// cuttable gives the requests of hs a context that cut ends.
func cuttable(hs *http.Server) (cut func()) {
	base, cancel := context.WithCancelCause(context.Background())
	hs.BaseContext = func(net.Listener) context.Context { return base }
	return func() { cancel(errStopping) }
}

// finish takes no new requests and lets those in flight end within window. A
// request can take longer: its body has 30 seconds to arrive before the account's
// timeout begins, and it may have started under a longer timeout than any account
// has now. The process used to end under it, with the destination perhaps done
// and nothing on the trail. So what is left is cut, and each handler writes down
// that the outcome is not known. One that is stuck does not hold up the stop.
func finish(hs *http.Server, cut func(), window time.Duration) {
	wait := func(limit time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		return hs.Shutdown(ctx)
	}
	if wait(window) == nil {
		return
	}
	log.Print("shutdown: drain window expired with requests still in flight; cutting them")
	cut()
	if err := wait(cutGrace); err != nil {
		log.Printf("shutdown: requests are still in flight %s after they were cut: %v", cutGrace, err)
	}
}

// alertDrain is how long a stop waits for alerts that are being delivered. Two
// attempts at five seconds and the pause between them fit.
const alertDrain = 15 * time.Second

// checkAuditPath refuses, at startup, a trail that is there and is not a file. A
// trail has to be read back and synced: a pipe hung the start for ever, and
// /dev/null logged a failed write for every refused request.
func checkAuditPath(path string) error {
	if path == "" {
		return nil
	}
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("-audit %s is not a regular file; to run without a trail, give -audit \"\"", path)
	}
	return nil
}

// checkWebhook refuses, at startup, an alert webhook that could never deliver
// and a signing secret everyone can read in the example file. Alerts only fire
// during an attack, so without this the mistake shows up in the one moment the
// alert was for. The URL is not echoed: it often carries a credential.
func checkWebhook(raw, secret string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("-alert-webhook must be an absolute http(s) URL")
	}
	if isPlaceholder(secret) {
		return errors.New("the alert secret is still the placeholder from the example file; set your own")
	}
	return nil
}

func displayAddr(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "localhost" + listen
	}
	return listen
}

// newHTTPServer is the listener configuration, separate from main so a
// test can run the real timeouts against the real handler chain.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// Bounds the whole request read. Without it a client that sends
		// headers declaring a body and then stalls holds the connection
		// (net/http drains the unread body before it will even write a
		// 401), bypassing both ReadHeaderTimeout and IdleTimeout. It does
		// not cancel a running handler, so slow upstreams are unaffected.
		ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second,
		// The default is 1 MiB, and the request line counts towards it. The
		// longest query taken is 8 KiB and the longest token 512 bytes.
		MaxHeaderBytes: 64 << 10,
		// No WriteTimeout: it would run while the handler waits on the
		// upstream call. Writes have a deadline of their own, see armWrite.
		//
		// The HTTP/2 half of armWrite. The deadline there resets one stream,
		// and the reset has to be written as well: a client that has stopped
		// reading the connection itself never lets it out, and the handler
		// would wait for ever. This closes such a connection.
		HTTP2: &http.HTTP2Config{WriteByteTimeout: responseWriteTimeout},
		// Pinned rather than inherited: this carries bearer credentials,
		// and a future change to Go's default must not quietly lower it.
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
}
