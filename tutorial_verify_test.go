//go:build tutorial

// Replays TUTORIAL.md. The commands are read out of the document and sent to a
// real server, and each answer is held against the one the document shows. So
// this fails when a number is changed in the text, and also when the product
// changes and the text does not.
//
//	go test -tags tutorial -run TestTutorial -v .
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fence is one fenced block of the document.
type fence struct {
	lang, text string
	line       int
}

func fences(t *testing.T, path string) (out []fence) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var open *fence
	for i, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		switch {
		case open == nil && strings.HasPrefix(line, "```"):
			open = &fence{lang: line[3:], line: i + 1}
		case open != nil && line == "```":
			out = append(out, *open)
			open = nil
		case open != nil:
			open.text += line + "\n"
		}
	}
	if open != nil {
		t.Fatalf("%s:%d: a block that does not end", path, open.line)
	}
	return out
}

// shellWords splits the one kind of command line the tutorial uses: words, both
// sorts of quotes, $NAME outside single quotes, and a backslash at a line's end.
func shellWords(s string, env map[string]string) (words []string) {
	word, inWord, quote := "", false, byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote, inWord = c, true
		case quote != '\'' && c == '$':
			name := regexp.MustCompile(`^\w+`).FindString(s[i+1:])
			word, inWord, i = word+env[name], true, i+len(name)
		case quote == 0 && c == '\\' && i+1 < len(s) && s[i+1] == '\n':
			i++
		case quote == 0 && strings.IndexByte(" \n", c) >= 0:
			if inWord {
				words = append(words, word)
			}
			word, inWord = "", false
		default:
			word, inWord = word+s[i:i+1], true
		}
	}
	if inWord {
		words = append(words, word)
	}
	return words
}

// curl sends what the command line would.
func curl(t *testing.T, ts *httptest.Server, line string, env map[string]string) apiResp {
	t.Helper()
	method, path, body, hdr := "GET", "", any(nil), map[string]string{}
	for words := shellWords(line, env)[1:]; len(words) > 0; words = words[1:] {
		takes := func() string { words = words[1:]; return words[0] }
		switch w := words[0]; {
		case w == "-s", w == "-i":
		case w == "-X":
			method = takes()
		case w == "-d":
			body = takes()
		case w == "-H":
			k, v, _ := strings.Cut(takes(), ": ")
			hdr[k] = v
		case w == "-o", w == "-w", w == ">":
			takes()
		case strings.HasPrefix(w, ts.URL):
			path = strings.TrimPrefix(w, ts.URL)
		default:
			t.Fatalf("the replay does not know %q in %s", w, line)
		}
	}
	return call(t, ts, method, path, "", body, hdr)
}

// matches reports where got is not what the document shows. An object with an
// ellipsis in it is an excerpt: what it shows has to be there. Any other is the
// whole answer. Seconds that pass are only compared as numbers.
func matches(want, got any, excerpt bool, at string) error {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok || !excerpt && len(g) != len(w) {
			return fmt.Errorf("%s: the document shows %v, the server sent %v", at, want, got)
		}
		for k, v := range w {
			if _, there := g[k]; !there {
				return fmt.Errorf("%s.%s: not in the server's answer", at, k)
			}
			if err := matches(v, g[k], excerpt, at+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return fmt.Errorf("%s: the document shows %v, the server sent %v", at, want, got)
		}
		for i := range w {
			if err := matches(w[i], g[i], excerpt, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
		return nil
	case string:
		if head, _, cut := strings.Cut(w, "…"); cut {
			g := fmt.Sprint(got)
			if strings.HasPrefix(head, "xk_") {
				head = "xk_" // tokens are random
			}
			if strings.HasPrefix(g, head) && g != "" {
				return nil
			}
		}
	case json.Number:
		if _, num := got.(json.Number); num && (strings.HasSuffix(at, ".uptime_sec") || strings.HasSuffix(at, ".unlock_in_sec")) {
			return nil
		}
	}
	if !reflect.DeepEqual(want, got) {
		return fmt.Errorf("%s: the document shows %v, the server sent %v", at, want, got)
	}
	return nil
}

func sameAnswer(text string, r apiResp) error {
	excerpt := strings.Contains(text, "…")
	var want, got any
	for _, d := range []struct {
		from string
		to   *any
	}{{strings.ReplaceAll(text, "[ … ]", `"…"`), &want}, {string(r.body), &got}} {
		dec := json.NewDecoder(strings.NewReader(d.from))
		dec.UseNumber()
		if err := dec.Decode(d.to); err != nil {
			return fmt.Errorf("not JSON: %v: %s", err, d.from)
		}
	}
	return matches(want, got, excerpt, "")
}

func TestTutorialTranscript(t *testing.T) {
	var seen []string // what the fake PSP prints
	var keys []string
	psp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, "PSP received: "+string(b), "PSP saw auth: "+r.Header.Get("Authorization"))
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		answerJSON(w, `{"payment_proof":"P-777","status":"settled"}`)
	}))
	defer psp.Close()
	var srv *Server
	ts := newAPI(t, func(s *Server) {
		srv, s.trip = s, NewTripwire(5, 5*time.Minute, 15*time.Minute, "lock")
	})
	srv.auditEmit("system", "server.start", nil) // main writes this one
	trail := srv.audit.f.Name()

	env := map[string]string{"TOK": testAdminToken, "XL": ts.URL}
	var last apiResp // the answer nothing has been compared with yet
	var cmd string   // and what it is the answer to
	var out string   // what a command that is not curl printed
	var put string   // the last document that was stored
	settled := true
	settle := func() {
		t.Helper()
		if !settled && last.status/100 != 2 {
			t.Errorf("%s\ngot %d %s, and the document shows no answer", cmd, last.status, last.body)
		}
		settled = true
	}
	run := func(line string) {
		t.Helper()
		settle()
		cmd, settled = line, false
		last = curl(t, ts, line, env)
		t.Logf("%s\n-> %d %s", line, last.status, last.body)
	}
	compared := 0
	for _, f := range fences(t, "TUTORIAL.md") {
		text := strings.ReplaceAll(strings.TrimSpace(f.text), "http://127.0.0.1:9090", psp.URL)
		check := func(ok bool, got any) {
			t.Helper()
			compared++
			if !ok {
				t.Errorf("TUTORIAL.md:%d shows\n%s\nwhat happened is\n%v", f.line, text, got)
			}
		}
		if f.lang != "sh" {
			settled = true
		}
		switch {
		// Commands.
		case f.lang == "sh" && strings.HasPrefix(text, "curl "):
			run(text)
		case strings.HasPrefix(text, "export ATOK=$("):
			env["ATOK"] = sideToken(admin(t, ts, "GET", "/api/admin/accounts/acme", nil).json(t), "a")
		case strings.HasPrefix(text, "for i in $(seq 1 6); do\n"):
			line, _, _ := strings.Cut(strings.TrimPrefix(text, "for i in $(seq 1 6); do\n"), "\ndone")
			out = ""
			for range 6 {
				run(strings.TrimSpace(line))
				out, settled = out+itoa(last.status)+" ", true
			}
		case strings.HasPrefix(text, "./xlate -verify-audit"):
			var b bytes.Buffer
			if err := VerifyAudit(trail, &b); err != nil {
				t.Error(err)
			}
			out = b.String()
		case strings.HasPrefix(text, "grep -c"):
			b, _ := os.ReadFile(trail)
			for _, m := range regexp.MustCompile(`(?m)^grep -c '([^']+)' \S+ +# (\d+)$`).FindAllStringSubmatch(text, -1) {
				check(itoa(strings.Count(string(b), m[1])) == m[2], m[1])
			}
		case f.lang == "sh" && regexp.MustCompile(`^(go build|mkdir|export TOK=|curl|python3|grep -o|kill) ?`).MatchString(text):

		// What they answer.
		case strings.HasPrefix(text, `{"a": "[].sku"`):
			// Rows to append to the map of the last document.
			var doc map[string]any
			if err := json.Unmarshal([]byte(regexp.MustCompile(`(?s)-d '(.*)'`).FindStringSubmatch(put)[1]), &doc); err != nil {
				t.Fatal(err)
			}
			var rows []any
			if err := json.Unmarshal([]byte("["+text+"]"), &rows); err != nil {
				t.Fatal(err)
			}
			doc["map"] = append(doc["map"].([]any), rows...)
			if r := admin(t, ts, "PUT", "/api/admin/accounts/acme", doc); r.status != 200 {
				t.Errorf("TUTORIAL.md:%d: with these rows the document is refused: %s", f.line, r.body)
			}
		case strings.Contains(text, `"target_uri: unknown field`):
			last = admin(t, ts, "POST", "/api/admin/accounts", `{"id":"x","target_uri":"http://x/"}`)
			err := sameAnswer(text, last)
			check(err == nil && last.status == 400, err)
		case f.lang == "json":
			err := sameAnswer(text, last)
			check(err == nil && strings.Contains(text, `"code"`) == (last.status >= 400), fmt.Sprint(last.status, " ", err))
		case strings.HasPrefix(text, "HTTP/1.1 "):
			head, body, _ := strings.Cut(text, "\n\n")
			lines := strings.Split(head, "\n")
			check(lines[0] == "HTTP/1.1 "+itoa(last.status)+" "+http.StatusText(last.status), last.status)
			for _, h := range lines[1:] {
				k, v, _ := strings.Cut(h, ": ")
				check(last.hdr.Get(k) == v, k+": "+last.hdr.Get(k))
			}
			err := sameAnswer(body, last)
			check(err == nil, err)
		case strings.HasPrefix(text, "PSP received:"):
			check(text == strings.Join(seen, "\n"), strings.Join(seen, "\n"))
		case strings.HasPrefix(text, "audit chain OK: "):
			count := regexp.MustCompile(`^audit chain OK: \d+ records, tail `)
			check(count.FindString(text) == count.FindString(out), out)
		case strings.HasPrefix(text, "audit verification FAILED: line 7 "):
			b, _ := os.ReadFile(trail)
			lines := strings.SplitAfter(string(b), "\n")
			lines[6] = strings.Replace(lines[6], "acme", "acne", 1)
			edited := filepath.Join(t.TempDir(), "edited.jsonl")
			if err := os.WriteFile(edited, []byte(strings.Join(lines, "")), 0o600); err != nil {
				t.Fatal(err)
			}
			err := VerifyAudit(edited, io.Discard)
			check(err != nil && text == "audit verification FAILED: "+err.Error(), err)
		case strings.HasPrefix(text, "401 "):
			check(text == strings.TrimSpace(out), out)
		default:
			t.Errorf("TUTORIAL.md:%d: the replay does not know what to do with\n%s", f.line, text)
		}
		if strings.Contains(text, "-X PUT") && last.status == 200 {
			put = text
		}
	}
	settle()
	if compared < 20 {
		t.Errorf("only %d comparisons were made", compared)
	}

	// What the text around the blocks says.
	if len(keys) != 1 || keys[0] != "order-777" {
		t.Errorf("Idempotency-Key at the PSP: %q", keys)
	}
}
