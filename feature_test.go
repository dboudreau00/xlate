package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// --- date transforms ---------------------------------------------------

func TestDateTransformBothDirections(t *testing.T) {
	pairs := []FieldPair{{
		A:         "created_at",
		B:         "created_epoch",
		Transform: &Transform{Kind: "date", AFormat: "rfc3339", BFormat: "unix"},
	}}

	// a2b: RFC3339 string -> unix seconds as a JSON number.
	in := map[string]any{"created_at": "2026-08-06T12:00:00Z"}
	res := Translate(in, pairs, AtoB, TranslateOptions{})
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
	got, ok := res.Out["created_epoch"].(json.Number)
	if !ok {
		t.Fatalf("created_epoch is %T, want json.Number", res.Out["created_epoch"])
	}
	if got.String() != "1786017600" {
		t.Fatalf("epoch = %s, want 1786017600", got)
	}

	// b2a: the same pair un-converts on the return leg.
	back := map[string]any{"created_epoch": json.Number("1786017600")}
	res2 := Translate(back, pairs, BtoA, TranslateOptions{})
	if res2.Out["created_at"] != "2026-08-06T12:00:00Z" {
		t.Fatalf("round trip = %v", res2.Out["created_at"])
	}
}

func TestDateTransformLayoutsAndEpochShapes(t *testing.T) {
	tr := &Transform{Kind: "date", AFormat: "date", BFormat: "unix_ms"}
	v, err := tr.apply("2026-01-02", AtoB)
	if err != nil {
		t.Fatal(err)
	}
	if v.(json.Number).String() != "1767312000000" {
		t.Fatalf("unix_ms = %v", v)
	}
	// Epochs may arrive as string, float64, or json.Number.
	for _, in := range []any{json.Number("1767312000000"), "1767312000000", float64(1767312000000)} {
		out, err := tr.apply(in, BtoA)
		if err != nil {
			t.Fatalf("%T: %v", in, err)
		}
		if out != "2026-01-02" {
			t.Fatalf("%T -> %v, want 2026-01-02", in, out)
		}
	}
	// Custom Go layout passes through untouched by the named table.
	tr2 := &Transform{Kind: "date", AFormat: "02/01/2006", BFormat: "rfc3339"}
	out, err := tr2.apply("06/08/2026", AtoB)
	if err != nil {
		t.Fatal(err)
	}
	if out != "2026-08-06T00:00:00Z" {
		t.Fatalf("custom layout -> %v", out)
	}
}

func TestDateTransformFailOpen(t *testing.T) {
	pairs := []FieldPair{{
		A: "d", B: "d2",
		Transform: &Transform{Kind: "date", AFormat: "rfc3339", BFormat: "unix"},
	}}
	in := map[string]any{"d": "not-a-date"}
	res := Translate(in, pairs, AtoB, TranslateOptions{})
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "transform") {
		t.Fatalf("want one transform warning, got %v", res.Warnings)
	}
	// Renamed but untransformed: fail-open forwards the original value.
	if res.Out["d2"] != "not-a-date" {
		t.Fatalf("fail-open value = %v", res.Out["d2"])
	}
}

func TestTransformValidation(t *testing.T) {
	if err := (&Transform{Kind: "enum"}).validate(); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if err := (&Transform{Kind: "date", AFormat: "rfc3339"}).validate(); err == nil {
		t.Fatal("missing b_format accepted")
	}
	var none *Transform
	if err := none.validate(); err != nil {
		t.Fatal("nil transform must validate")
	}
}

// A time written without an offset means UTC here, so UTC is what has to be
// written. The sender's clock was copied and its offset dropped: 23:30 in New
// York went out as 23:30 UTC, five hours early, and came back like that.
func TestDatesKeepTheirInstant(t *testing.T) {
	const sent = "2026-08-06T23:30:00-05:00"
	instant, err := time.Parse(time.RFC3339, sent)
	if err != nil {
		t.Fatal(err)
	}
	for format, want := range map[string]string{
		"datetime":                    "2026-08-07 04:30:00",
		"2006-01-02T15:04:05.000Z":    "2026-08-07T04:30:00.000Z",
		"rfc1123":                     "Fri, 07 Aug 2026 04:30:00 UTC",
		"02/01/2006 15:04":            "07/08/2026 04:30",
		"Jan 2, 2006 at 3:04pm (MST)": "Aug 7, 2026 at 4:30am (UTC)",
		"2006-01-02 03:04 PM":         "2026-08-07 04:30 AM",
		// These say what the offset is, so the sender's clock can stay.
		"rfc3339":                "2026-08-06T23:30:00-05:00",
		"2006-01-02 15:04 -0700": "2026-08-06 23:30 -0500",
		"20060102T150405Z0700":   "20260806T233000-0500",
		"unix":                   fmt.Sprint(instant.Unix()),
		"unix_ms":                fmt.Sprint(instant.UnixMilli()),
	} {
		tr := &Transform{Kind: "date", AFormat: "rfc3339", BFormat: format}
		out, err := tr.apply(sent, AtoB)
		if err != nil || fmt.Sprint(out) != want {
			t.Errorf("%s: got %v (%v), want %s", format, out, err, want)
			continue
		}
		back, err := tr.apply(out, BtoA)
		if err != nil {
			t.Errorf("%s: %v cannot be read back: %v", format, out, err)
		} else if got, err := time.Parse(time.RFC3339, back.(string)); err != nil || !got.Equal(instant) {
			t.Errorf("%s: %s came back as %v", format, sent, back)
		}
	}
	// A date alone is a day in the sender's calendar, not a moment.
	tr := &Transform{Kind: "date", AFormat: "rfc3339", BFormat: "date"}
	if out, err := tr.apply(sent, AtoB); err != nil || out != "2026-08-06" {
		t.Errorf("date: got %v (%v), want the sender's day", out, err)
	}
	// With a zone's name beside it, it is UTC's: no other name says anything.
	tr.BFormat = "2006-01-02 MST"
	if out, err := tr.apply(sent, AtoB); err != nil || out != "2026-08-07 UTC" {
		t.Errorf("date and zone: got %v (%v)", out, err)
	}
}

// A layout with room for whole hours only, or with a zone's name beside the
// offset, wrote +05:30 as +05 and -05:00 as "-0500 -0500". The first came back
// half an hour off, and nothing could read the second.
func TestAnOffsetTheLayoutCannotHoldIsWrittenInUTC(t *testing.T) {
	for _, tc := range [][3]string{
		{"2006-01-02 15:04:05-07", "2026-08-06T10:00:00+05:30", "2026-08-06 04:30:00+00"},
		{"2006-01-02 15:04:05-07", "2026-08-06T10:00:00-03:30", "2026-08-06 13:30:00+00"},
		{"2006-01-02 15:04:05-07", "2026-08-06T10:00:00-05:00", "2026-08-06 10:00:00-05"}, // this one fits
		{"2006-01-02T15:04:05Z07", "2026-08-06T10:00:00+05:45", "2026-08-06T04:15:00Z"},
		{"2006-01-02T15:04:05Z07:00", "2026-08-06T10:00:00+05:45", "2026-08-06T10:00:00+05:45"},
		{"2006-01-02 15:04:05 -0700 MST", "2026-08-06T10:00:00-05:00", "2026-08-06 15:00:00 +0000 UTC"},
		{"2006-01-02 15:04:05 MST-07:00", "2026-08-06T23:00:00-05:00", "2026-08-07 04:00:00 UTC+00:00"},
	} {
		tr := &Transform{Kind: "date", AFormat: "rfc3339", BFormat: tc[0]}
		out, err := tr.apply(tc[1], AtoB)
		if err != nil || out != tc[2] {
			t.Errorf("%s: %s went out as %v (%v), want %s", tc[0], tc[1], out, err, tc[2])
			continue
		}
		back, err := tr.apply(out, BtoA)
		if err != nil {
			t.Errorf("%s: %v cannot be read back: %v", tc[0], out, err)
			continue
		}
		was, _ := time.Parse(time.RFC3339, tc[1])
		if is, err := time.Parse(time.RFC3339, back.(string)); err != nil || !is.Equal(was) {
			t.Errorf("%s: %s came back as %v", tc[0], tc[1], back)
		}
	}
	// Seconds in an offset are rarer still, and the same.
	tr := &Transform{Kind: "date", AFormat: "2006-01-02T15:04:05-07:00:00", BFormat: "rfc3339"}
	if out, err := tr.apply("1900-01-01T00:19:32+00:19:32", AtoB); err != nil || out != "1900-01-01T00:00:00Z" {
		t.Errorf("an offset with seconds: got %v (%v)", out, err)
	}
	// Without a time of day it is the sender's day that has to survive.
	tr = &Transform{Kind: "date", AFormat: "rfc3339", BFormat: "2006-01-02 -07"}
	if out, err := tr.apply("2026-08-06T01:00:00+05:30", AtoB); err != nil || out != "2026-08-06 +05" {
		t.Errorf("a date alone: got %v (%v)", out, err)
	}
	// A bank's birth dates: read back as 1969 to 2068, which the README says.
	tr = &Transform{Kind: "date", AFormat: "date", BFormat: "060102"}
	if out, err := tr.apply("1950-03-02", AtoB); err != nil || out != "500302" {
		t.Errorf("a year of two digits: got %v (%v)", out, err)
	}
}

// EST is an hour of the day only to those who know which EST. Go reads a name
// it does not know as UTC, or as whatever the zone of this host calls so.
func TestAZoneNameThatSaysNothingFails(t *testing.T) {
	tr := &Transform{Kind: "date", AFormat: "rfc1123", BFormat: "rfc3339"}
	for zone, want := range map[string]any{
		"UTC": "2026-08-06T23:30:00Z", "GMT": "2026-08-06T23:30:00Z",
		"EST": nil, "CET": nil, "IST": nil, "+03": nil, "GMT+3": nil, "UT": nil,
	} {
		out, err := tr.apply("Thu, 06 Aug 2026 23:30:00 "+zone, AtoB)
		if out != want || (want == nil) != (err != nil) {
			t.Errorf("%s: got %v (%v), want %v", zone, out, err, want)
		}
	}
	// With the offset beside it the name is only a name.
	tr.AFormat = "2006-01-02 15:04 -0700 MST"
	if out, err := tr.apply("2026-08-06 23:30 -0500 EST", AtoB); err != nil || out != "2026-08-07T04:30:00Z" && out != "2026-08-06T23:30:00-05:00" {
		t.Errorf("offset and name: got %v (%v)", out, err)
	}
}

// The same message has to mean the same thing wherever xlate runs.
func TestDatesDoNotDependOnTheHost(t *testing.T) {
	was := time.Local
	t.Cleanup(func() { time.Local = was })
	convert := func() (out []string) {
		for _, c := range [][3]string{
			{"rfc1123", "unix", "Thu, 06 Aug 2026 23:30:00 EST"},
			{"rfc1123", "unix", "Thu, 06 Aug 2026 23:30:00 GMT"},
			{"rfc3339", "2006-01-02 15:04 -0700 MST", "2026-08-06T23:30:00-05:00"},
			{"datetime", "rfc3339", "2026-08-06 23:30:00"},
			{"date", "unix", "2026-08-06"},
			{"unix", "rfc1123", "1786077000"},
		} {
			v, err := (&Transform{Kind: "date", AFormat: c[0], BFormat: c[1]}).apply(c[2], AtoB)
			out = append(out, fmt.Sprint(c, " -> ", v, " ", err != nil))
		}
		return out
	}
	time.Local = time.UTC
	want := convert()
	for _, host := range []*time.Location{time.FixedZone("EST", -5*3600), time.FixedZone("GMT", 3600)} {
		time.Local = host
		if got := convert(); !slices.Equal(got, want) {
			t.Errorf("on a host in %s:\n got %q\nwant %q", host, got, want)
		}
	}
}

// Milliseconds where the map says seconds are the usual way to get there.
func TestAYearNobodyMeansFails(t *testing.T) {
	for _, c := range []struct {
		from, to string
		in       any
		ok       bool
	}{
		{"unix", "rfc3339", json.Number("1709283600000"), false},
		{"unix", "unix_ms", json.Number("9223372036854775807"), false},
		{"unix_ms", "unix", json.Number("-9223372036854775808"), false},
		{"unix", "date", json.Number("253402300800"), false},
		{"unix", "date", json.Number("253402300799"), true},
		{"unix", "date", json.Number("-62135596800"), true},
		{"unix", "date", json.Number("-62135596801"), false},
		{"date", "unix", "0000-02-01", false},
		{"rfc3339", "datetime", "0001-01-01T00:00:00+05:00", false},
	} {
		out, err := (&Transform{Kind: "date", AFormat: c.from, BFormat: c.to}).apply(c.in, AtoB)
		if (err == nil) != c.ok {
			t.Errorf("%s %v -> %s: got %v (%v)", c.from, c.in, c.to, out, err)
		}
	}
}

// --- audit trail --------------------------------------------------------

func TestAuditChainAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trail.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := a.Emit("test", "ingest.ok", map[string]any{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	a.Close()

	// Chain must survive a reopen: restart extends, not restarts.
	a2, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a2.Emit("test", "account.create", map[string]any{"account": "x"}); err != nil {
		t.Fatal(err)
	}
	a2.Close()

	if err := VerifyAudit(path, discardWriter{}); err != nil {
		t.Fatalf("intact chain failed verification: %v", err)
	}

	// Tamper with one byte of a middle record: verification must fail.
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("want 4 records, got %d", len(lines))
	}
	lines[1] = strings.Replace(lines[1], `"n":1`, `"n":9`, 1)
	os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if err := VerifyAudit(path, discardWriter{}); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Fatalf("tampered chain verified clean: %v", err)
	}

	// Deleting a record breaks linkage.
	rest := append([]string{lines[0]}, lines[2:]...)
	os.WriteFile(path, []byte(strings.Join(rest, "\n")+"\n"), 0o600)
	if err := VerifyAudit(path, discardWriter{}); err == nil || !strings.Contains(err.Error(), "chain break") {
		t.Fatalf("truncated chain verified clean: %v", err)
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// Regression: the writer holds Go structs in Detail (field order), the
// verifier re-reads them as maps (sorted keys). Before canonicalization
// this false-alarmed as tampering on every tripwire.trip record.
func TestAuditChainWithStructuredDetail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trail.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Emit("system", "tripwire.trip", map[string]any{
		"account": "acme",
		"top_ips": []IPCount{{IP: "10.0.0.1", Count: 5}, {IP: "10.0.0.2", Count: 1}},
		"count":   6,
		"big":     json.Number("9007199254740993"), // > 2^53: must survive verbatim
		"nested":  map[string]any{"zeta": 1, "alpha": "x"},
	}); err != nil {
		t.Fatal(err)
	}
	a.Close()
	if err := VerifyAudit(path, discardWriter{}); err != nil {
		t.Fatalf("struct-bearing detail failed verification: %v", err)
	}
}

// --- tripwire -----------------------------------------------------------

// age makes everything the tripwire knows about an account d older, which is
// what waiting for d would do, whatever else the machine is busy with.
func age(tw *Tripwire, account string, d time.Duration) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	st := tw.m[account]
	for i := range st.refused {
		st.refused[i].at = st.refused[i].at.Add(-d)
	}
	if !st.lockedUntil.IsZero() {
		st.lockedUntil = st.lockedUntil.Add(-d)
	}
}

func TestTripwireTripLockRearmReset(t *testing.T) {
	tw := NewTripwire(5, time.Minute, time.Hour, "lock")

	// Attempts 1..5 stay quiet; the 6th trips, exactly once.
	for i := 0; i < 5; i++ {
		if info := tw.RecordDenied("acme", "10.0.0.1"); info != nil {
			t.Fatalf("tripped early at attempt %d", i+1)
		}
	}
	info := tw.RecordDenied("acme", "10.0.0.2")
	if info == nil {
		t.Fatal("6th refused attempt did not trip")
	}
	if info.Count != 6 || info.Trips != 1 {
		t.Fatalf("info = %+v", info)
	}
	if len(info.TopIPs) == 0 || info.TopIPs[0].IP != "10.0.0.1" || info.TopIPs[0].Count != 5 {
		t.Fatalf("top ips = %v", info.TopIPs)
	}
	// No re-alarm while tripped.
	if again := tw.RecordDenied("acme", "10.0.0.3"); again != nil {
		t.Fatal("re-alarmed while tripped")
	}
	if locked, rem := tw.Gate("acme"); !locked || rem <= 0 {
		t.Fatal("gate not locked after trip")
	}
	// Other accounts are unaffected.
	if locked, _ := tw.Gate("other"); locked {
		t.Fatal("unrelated account locked")
	}
	// Lock expiry re-arms.
	age(tw, "acme", time.Hour)
	if locked, _ := tw.Gate("acme"); locked {
		t.Fatal("gate still locked after expiry")
	}
	if info := tw.RecordDenied("acme", "10.0.0.1"); info != nil {
		t.Fatal("single attempt after re-arm tripped")
	}
	// Manual reset clears everything but the number of trips.
	tw.Rearm("acme")
	st := tw.Status("acme")
	if st["state"] != "armed" || st["count"] != 0 || st["trips"] != 1 {
		t.Fatalf("status after reset = %v", st)
	}
}

func TestTripwireWindowSlides(t *testing.T) {
	tw := NewTripwire(2, time.Minute, time.Minute, "alert")
	tw.RecordDenied("a", "1.1.1.1")
	tw.RecordDenied("a", "1.1.1.1")
	age(tw, "a", time.Minute) // both leave the window
	if info := tw.RecordDenied("a", "1.1.1.1"); info != nil {
		t.Fatal("stale attempts counted toward threshold")
	}
}

// --- alert signing -------------------------------------------------------

// What a receiver computes from the body it got and the secret it shares has to
// be what the header says. DEPLOYMENT.md has the same few lines in Python.
func TestAlertSignature(t *testing.T) {
	type alert struct{ sig, body string }
	got := make(chan alert, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- alert{r.Header.Get("X-Xlate-Signature"), string(b)}
	}))
	defer hook.Close()
	for secret, signed := range map[string]bool{"review-shared-secret": true, "": false} {
		if err := NewAlerter(hook.URL, secret, nil).post([]byte(`{"event":"tripwire"}`)); err != nil {
			t.Fatal(err)
		}
		a := <-got
		want := ""
		if signed {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(a.body))
			want = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		if a.sig != want || a.body != `{"event":"tripwire"}` {
			t.Errorf("secret %q: signature %q over %s, want %q", secret, a.sig, a.body, want)
		}
	}
}
