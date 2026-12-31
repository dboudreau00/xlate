package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A write that fails must leave memory exactly as it was. Otherwise the
// API reports an error while the change stays live: the account serves
// traffic, shows up in listings, and then disappears on restart.
//
// The failure is induced by making the state path unwritable — a
// directory sitting where the temp file needs to be.
func blockWrites(t *testing.T, s *Store) {
	t.Helper()
	tmp := s.path + ".tmp"
	if err := os.RemoveAll(tmp); err != nil {
		t.Fatal(err)
	}
	// A directory at the temp path makes OpenFile fail on every platform. It
	// has something in it, because a save removes what it can remove there.
	if err := os.MkdirAll(filepath.Join(tmp, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPersistFailureRollsBackCreate(t *testing.T) {
	s := newStore(t)
	blockWrites(t, s)

	if _, err := s.Create(asInput(Account{ID: "ghost"})); err == nil {
		t.Fatal("create should have failed with an unwritable state file")
	}
	if n := s.Count(); n != 0 {
		t.Errorf("failed create left %d account(s) live in memory", n)
	}
	if _, ok := s.Get("ghost"); ok {
		t.Error("failed create is still reachable through Get")
	}
}

func TestPersistFailureRollsBackUpdate(t *testing.T) {
	s := newStore(t)
	created, err := s.Create(asInput(Account{ID: "acct", Name: "original", Enabled: true}))
	if err != nil {
		t.Fatal(err)
	}
	blockWrites(t, s)

	upd := created.clone()
	upd.Name = "rewritten"
	upd.Enabled = false
	if _, _, err := s.Update(asInput(*upd)); err == nil {
		t.Fatal("update should have failed")
	}
	got, ok := s.Get("acct")
	if !ok {
		t.Fatal("account vanished after a failed update")
	}
	if got.Name != "original" || !got.Enabled {
		t.Errorf("failed update was not rolled back: %+v", got)
	}
}

func TestPersistFailureRollsBackDelete(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(asInput(Account{ID: "keeper"})); err != nil {
		t.Fatal(err)
	}
	blockWrites(t, s)

	if err := s.Delete("keeper"); err == nil {
		t.Fatal("delete should have failed")
	}
	if _, ok := s.Get("keeper"); !ok {
		t.Error("failed delete removed the account from memory anyway")
	}
	if n := s.Count(); n != 1 {
		t.Errorf("count: want 1, got %d", n)
	}
}

// Rotate edits the account in place, so it needs its own rollback: a
// half-applied rotation kills the old token without persisting the new
// one, locking the partner out with no way back.
func TestPersistFailureRollsBackRotate(t *testing.T) {
	s := newStore(t)
	created, err := s.Create(asInput(Account{ID: "rot"}))
	if err != nil {
		t.Fatal(err)
	}
	original := created.A.InboundToken
	blockWrites(t, s)

	if _, err := s.Rotate("rot", "a", "inbound"); err == nil {
		t.Fatal("rotate should have failed")
	}
	got, ok := s.Get("rot")
	if !ok {
		t.Fatal("account vanished")
	}
	if got.A.InboundToken != original {
		t.Errorf("failed rotate left the token changed in memory: partner is locked out\n want %q\n got  %q",
			original, got.A.InboundToken)
	}
}

// The state file must never be observed partially written: the temp file
// is fsynced before the rename, so any reader sees old or new, never half.
func TestPersistWritesAreAtomicAndComplete(t *testing.T) {
	s := newStore(t)
	for i := 0; i < 25; i++ {
		if _, err := s.Create(asInput(Account{ID: "acct" + itoa(i), Name: strings.Repeat("n", 100)})); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatalf("state unreadable after write %d: %v", i, err)
		}
		var st State
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatalf("state truncated or corrupt after write %d: %v", i, err)
		}
		if len(st.Accounts) != i+1 {
			t.Fatalf("write %d: want %d accounts on disk, got %d", i, i+1, len(st.Accounts))
		}
	}
	// No temp file left behind.
	if _, err := os.Stat(s.path + ".tmp"); err == nil {
		t.Error("a .tmp file survived a successful write")
	}
}

// Without both syncs a power cut can leave the new name on a file that never
// reached the disk, or the old name after the change was confirmed. Nothing
// else shows that one is missing.
func TestASaveIsSyncedBeforeAndAfterTheRename(t *testing.T) {
	s := newStore(t)
	accountsIn := func(path string) int {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0
		}
		var st State
		if err := json.Unmarshal(b, &st); err != nil {
			t.Errorf("%s is not whole: %v", filepath.Base(path), err)
		}
		return len(st.Accounts)
	}
	var steps []string
	s.syncFn = func(f *os.File) error {
		steps = append(steps, f.Name())
		switch f.Name() {
		case s.path + ".tmp":
			if accountsIn(f.Name()) != 1 || accountsIn(s.path) != 0 {
				t.Error("the file has to be synced when it is written and before it is in place")
			}
		case filepath.Dir(s.path):
			if accountsIn(s.path) != 1 {
				t.Error("the directory was synced before the rename")
			}
		}
		return nil
	}
	if _, err := s.Create(asInput(Account{ID: "acme"})); err != nil {
		t.Fatal(err)
	}
	if want := []string{s.path + ".tmp", filepath.Dir(s.path)}; !slices.Equal(steps, want) {
		t.Errorf("synced %q, want %q", steps, want)
	}
	// Contents that did not reach the disk are not put in place of the old ones.
	s.syncFn = func(*os.File) error { return io.ErrShortWrite }
	if _, err := s.Create(asInput(Account{ID: "ghost"})); err == nil {
		t.Error("a failed sync was taken for a save")
	}
	if n := accountsIn(s.path); n != 1 || s.Count() != 1 {
		t.Errorf("after a failed sync: %d accounts on disk, %d in memory, want 1", n, s.Count())
	}
}

func TestPersistLeavesNoTempFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "sub", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(asInput(Account{ID: "nested"})); err != nil {
		t.Fatalf("creating under a new directory should work: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

// Owner-only permissions matter: the file holds every credential.
func TestStateFileIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not modelled on windows")
	}
	s := newStore(t)
	if _, err := s.Create(asInput(Account{ID: "perms"})); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("state file perms: want 0600, got %o", perm)
	}
}

// The trail names accounts, addresses and every change, so it is kept from
// other users as the state file is.
func TestAuditTrailIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not modelled on windows")
	}
	p := filepath.Join(t.TempDir(), "trail.jsonl")
	logs := captureLog(t)
	a, err := OpenAudit(p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	// Created that way, not created looser and then tightened.
	if out := logs.String(); out != "" {
		t.Errorf("a new trail needed its mode changed: %s", out)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("audit trail perms: want 0600, got %o", perm)
	}
}

// A file put back from a backup has the copy's mode, and stayed readable by
// other users: the state file until the next save, the trail for good.
func TestLooseFileModesAreTightenedOnOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not modelled on windows")
	}
	dir := t.TempDir()
	state, trail := filepath.Join(dir, "state.json"), filepath.Join(dir, "trail.jsonl")
	open := func() string {
		t.Helper()
		logs := captureLog(t)
		if _, err := OpenStore(state); err != nil {
			t.Fatal(err)
		}
		a, err := OpenAudit(trail)
		if err != nil {
			t.Fatal(err)
		}
		_ = a.Close()
		return logs.String()
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o602} {
		for p, body := range map[string]string{state: `{"version":1,"accounts":[]}`, trail: ""} {
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
		}
		out := open()
		for _, p := range []string{state, trail} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s restored as %o: want 0600 after opening, got %o", filepath.Base(p), mode, perm)
			}
			if n := strings.Count(out, p); n != 1 {
				t.Errorf("%s restored as %o: want one log line about it, got %d:\n%s", filepath.Base(p), mode, n, out)
			}
		}
	}
	if out := open(); out != "" {
		t.Errorf("files that are 0600 already need no line, got:\n%s", out)
	}
	// Only files of its own: a device named as the trail is left as it is.
	before, err := os.Stat(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	ownerOnly(os.DevNull)
	if after, err := os.Stat(os.DevNull); err != nil || after.Mode() != before.Mode() {
		t.Errorf("the mode of %s changed from %v to %v", os.DevNull, before.Mode(), after.Mode())
	}
}

// symlink makes one, or skips where the system does not let it.
func symlink(t *testing.T, to, at string) {
	t.Helper()
	if err := os.Symlink(to, at); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// Release tools keep releases/N, a link "current" to one of them, and in it
// relative links to what all of them share. The ".." in those was taken off the
// name "current" and not off the directory it leads to, so a start looked in a
// place where nothing was and came up without accounts.
func TestALinkBehindALinkedDirectory(t *testing.T) {
	for name, c := range map[string]struct {
		links  [][2]string // where, and what it says; the first one is given to xlate
		shared string      // where that leads to
	}{
		"one link":            {[][2]string{{"releases/1/f", "../../shared/f"}}, "shared"},
		"a chain":             {[][2]string{{"releases/1/f", "../middle/f"}, {"releases/middle/f", "../../shared/g"}, {"shared/g", "f"}}, "shared"},
		"through a directory": {[][2]string{{"releases/1/f", "../../also/f"}}, "shared"},
		"no such place yet":   {[][2]string{{"releases/1/f", "../../new/place/f"}}, "new/place"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(releaseLocks) // before the directory goes, or Windows keeps it
			root := filepath.Join(t.TempDir(), "srv", "xlate")
			for _, d := range []string{"releases/1", "releases/middle", "shared"} {
				if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			symlink(t, filepath.FromSlash("releases/1"), filepath.Join(root, "current"))
			symlink(t, "shared", filepath.Join(root, "also"))
			for _, l := range c.links {
				symlink(t, filepath.FromSlash(l[1]), filepath.Join(root, l[0]))
			}
			link, real := filepath.Join(root, "current", "f"), filepath.Join(root, c.shared, "f")

			if err := claimFiles(link, ""); err != nil {
				t.Fatal(err)
			}
			if err := claimFiles(real, ""); !errors.Is(err, errLockHeld) {
				t.Errorf("a second instance came in by the real name: %v", err)
			}
			s, err := OpenStore(link)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Create(asInput(Account{ID: "kept"})); err != nil {
				t.Fatal(err)
			}
			// The system is the judge of where the link leads.
			byLink, err := os.ReadFile(link)
			if err != nil {
				t.Fatalf("not where the link leads: %v", err)
			}
			if byName, err := os.ReadFile(real); err != nil || !bytes.Equal(byLink, byName) {
				t.Errorf("not in the shared directory: %v", err)
			}
			if again, err := OpenStore(link); err != nil || again.Count() != 1 {
				t.Errorf("the next start does not see the account: %v", err)
			}
			if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("the save replaced the link: %v", err)
			}
		})
	}
}

// Relative to the working directory, which is how the default is given.
func TestALinkFromTheWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"releases/1", "shared"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	real := filepath.Join(root, "shared", "f")
	if err := os.WriteFile(real, []byte(`{"version":1,"accounts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.FromSlash("releases/1"), filepath.Join(root, "current"))
	symlink(t, filepath.FromSlash("../../shared/f"), filepath.Join(root, "releases", "1", "f"))
	want, err := os.Stat(real)
	if err != nil {
		t.Fatal(err)
	}
	for wd, name := range map[string]string{".": "current/f", "current": "f", "shared": "../current/f"} {
		t.Chdir(filepath.Join(root, wd))
		if got, err := os.Stat(followLinks(filepath.FromSlash(name))); err != nil || !os.SameFile(got, want) {
			t.Errorf("%s in %s: %s, %v", name, wd, followLinks(name), err)
		}
	}
}

// A save puts a new file in place of the old one. In place of a link to it, that
// left the file the link leads to as it was, credentials included, and whoever
// backs that file up went on backing up yesterday's.
func TestASaveKeepsALinkedStateFile(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	link, real := filepath.Join(dir, "state.json"), filepath.Join(data, "real.json")
	symlink(t, filepath.Join("data", "middle.json"), link)
	symlink(t, real, filepath.Join(data, "middle.json"))
	for i, id := range []string{"before-there-is-a-file", "after"} {
		s, err := OpenStore(link)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Create(asInput(Account{ID: id})); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s: the save replaced the link: %v %v", id, fi, err)
		}
		if again, err := OpenStore(real); err != nil || again.Count() != i+1 {
			t.Errorf("%s: the file behind the link has not got the change: %v", id, err)
		}
	}
	// One that leads back to itself ends.
	loop := filepath.Join(dir, "loop.json")
	symlink(t, "loop.json", loop)
	if _, err := OpenStore(loop); err == nil {
		t.Error("a link to itself was opened")
	}
	symlink(t, "two.json", filepath.Join(dir, "one.json"))
	symlink(t, "one.json", filepath.Join(dir, "two.json"))
	if _, err := OpenStore(filepath.Join(dir, "one.json")); err == nil {
		t.Error("two links to each other were opened")
	}
}

// A temp file left by a crash can have any mode, and a save written over it gave
// that mode to the state file.
func TestASaveDoesNotTakeOverAStaleTempFile(t *testing.T) {
	s := newStore(t)
	if err := os.WriteFile(s.path+".tmp", []byte("left behind"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(asInput(Account{ID: "x"})); err != nil {
		t.Fatalf("a stale temp file stops every save: %v", err)
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the state file is now %04o", fi.Mode().Perm())
	}
}

// Documents that parse and that xlate cannot have written. Each used to be
// taken: as no accounts at all, as an account that panics, or as two accounts
// under one id of which a delete removed the first and let the second in.
func TestOpenStoreRefusesWhatIsNoStateFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	for doc, want := range map[string]string{
		`null`:                        "no list of accounts",
		`{}`:                          "no list of accounts",
		`{"version":1}`:               "no list of accounts",
		`{"id":"acme","name":"one"}`:  "no list of accounts",
		`[]`:                          "cannot unmarshal",
		`{"version":2,"accounts":[]}`: "version 2",
		`{"version":1,"accounts":[{"id":"a"},null]}`:                  "accounts[1] is null",
		`{"version":1,"accounts":[{"id":"a"},{"id":"b"},{"id":"a"}]}`: `id "a"`,
	} {
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(p); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "parse state "+p) {
			t.Errorf("%s: want it refused for %q, got %v", doc, want, err)
		}
		if b, _ := os.ReadFile(p); string(b) != doc {
			t.Errorf("%s: the refused file was changed", doc)
		}
	}
}

// What versions 0.4.0 to 0.5.2 write.
func TestFilesOfEarlierVersionsLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	for name, tc := range map[string]struct {
		doc string
		n   int
	}{
		"the last account deleted": {"{\n  \"version\": 1,\n  \"accounts\": []\n}", 0},
		"0.4": {`{"version":1,"accounts":[{"id":"acme","name":"Acme","enabled":true,` +
			`"a":{"label":"A","target_url":"","inbound_token":"review-inbound-a-0001","outbound_token":""},` +
			`"b":{"label":"B","target_url":"https://b.example/x","inbound_token":"review-inbound-b-0001","outbound_token":"review-outbound-b-01"},` +
			`"map":[{"a":"at","b":"epoch","transform":{"kind":"date","a_format":"rfc3339","b_format":"unix"}}],` +
			`"drop_unmapped":false,"timeout_sec":15,"created_at":"2026-08-27T12:00:00Z","updated_at":"2026-08-27T12:00:00Z"}]}`, 1},
		"0.5": {`{"version":1,"accounts":[{"id":"acme","name":"Acme","enabled":false,` +
			`"a":{"label":"A","target_url":"","inbound_token":"review-inbound-a-0001","outbound_token":"","inbound_methods":["GET","POST"]},` +
			`"b":{"label":"B","target_url":"","inbound_token":"review-inbound-b-0001","outbound_token":""},"map":[{"a":"[].sku","b":"[].code"}],` +
			`"drop_unmapped":true,"timeout_sec":300,"strict_transforms":true,"rate_limit_per_min":60,"discover_until":"2026-12-24T12:00:00Z",` +
			`"created_at":"2026-11-02T12:00:00Z","updated_at":"2026-12-24T12:00:00Z"}]}`, 1},
	} {
		logs := captureLog(t)
		if err := os.WriteFile(p, []byte(tc.doc), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := OpenStore(p)
		if err != nil || s.Count() != tc.n {
			t.Errorf("%s: %v", name, err)
		}
		if logs.String() != "" {
			t.Errorf("%s: %s", name, logs.String())
		}
	}
}

// A rule that is younger than an account is no reason to stop serving it.
func TestAnAccountThatBreaksARuleIsServedWithAWarning(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	const doc = `{"version":1,"accounts":[{"id":"old","enabled":true,"a":{"inbound_token":"review-inbound-a-0001"},"b":{"inbound_token":"short-secret"},` +
		`"map":[{"a":"at","b":"when","transform":{"kind":"date","a_format":"rfc3339","b_format":"2006-01-02 03:04"}}]}]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	s, err := OpenStore(p)
	if err != nil {
		t.Fatalf("an account that has been working stops the start: %v", err)
	}
	a, ok := s.Get("old")
	if !ok || !a.Enabled || a.A.InboundToken != "review-inbound-a-0001" || len(a.Map) != 1 {
		t.Errorf("the account changed on the way in: %+v", a)
	}
	out := logs.String()
	if strings.Count(out, "WARNING") != 1 || !strings.Contains(out, `"old"`) || !strings.Contains(out, "map[0].transform.b_format") || !strings.Contains(out, "b.inbound_token") {
		t.Errorf("want one warning that names the account and what is wrong:\n%s", out)
	}
	if strings.Contains(out, "short-secret") {
		t.Errorf("a token is in the log:\n%s", out)
	}
	if _, _, err := s.Update(asInput(*a)); err == nil {
		t.Error("saving it again was accepted")
	}
}

// The same for a layout with the offset of an example, which could be saved up to
// 0.5.3: refused from now on, and served as before where it is already there.
func TestAStoredLayoutWithACopiedOffsetKeepsWorking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	const doc = `{"version":1,"accounts":[{"id":"old","enabled":true,"a":{"inbound_token":"review-inbound-a-0001"},"b":{"inbound_token":"review-inbound-b-0001"},` +
		`"map":[{"a":"at","b":"when","transform":{"kind":"date","a_format":"rfc3339","b_format":"2006-01-02T15:04:05-08:00"}}]}]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	s, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if out := logs.String(); strings.Count(out, "WARNING") != 1 || !strings.Contains(out, "[map[0].transform.b_format]") {
		t.Errorf("want one warning that names the format:\n%s", out)
	}
	a, _ := s.Get("old")
	res := Translate(map[string]any{"at": "2026-08-06T10:30:45Z"}, a.Map, AtoB, TranslateOptions{Strict: true})
	if res.Applied != 1 || res.Warned != 0 || res.Out["when"] != "2026-08-06T10:30:45-08:00" {
		t.Errorf("it no longer converts as it did: %+v", res)
	}
	if _, _, err := s.Update(asInput(*a)); err == nil || !strings.Contains(err.Error(), "-07:00") {
		t.Errorf("saving it again: %v", err)
	}
}

// A corrupt state file must stop the process rather than silently start
// with no accounts and begin refusing live traffic.
func TestOpenStoreRejectsCorruptState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"accounts":[{"id":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(p); err == nil {
		t.Fatal("a truncated state file should be an error, not an empty store")
	}
}

func TestOpenStoreRoundTripsDiscoveryWindow(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	s, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(asInput(Account{ID: "win"})); err != nil {
		t.Fatal(err)
	}
	// Absent discovery must survive a reload as absent, not as year 1.
	s2, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Get("win")
	if !ok {
		t.Fatal("account did not survive reload")
	}
	if got.DiscoverUntil != nil {
		t.Errorf("discovery window should be absent, got %v", got.DiscoverUntil)
	}
	if got.discovering() {
		t.Error("a reloaded account with no window should not be discovering")
	}
}

// The "none" sentinel is the only way to intentionally clear an outbound
// token (blank keeps the stored value, and rotation mints a new one).
func TestOutboundTokenNoneSentinelClears(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir + "/s.json")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(outA string) *accountInput {
		return &accountInput{Account: Account{
			ID: "clear-check",
			A:  Endpoint{InboundToken: "xk_aaaaaaaaaaaaaaaa", OutboundToken: outA},
			B:  Endpoint{InboundToken: "xk_bbbbbbbbbbbbbbbb", OutboundToken: "xk_bbbbbbbbbbbbbbbb"},
		}}
	}
	if _, err := st.Create(mk("xk_partner_issued_aaaa")); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Blank on update keeps the stored token.
	if acct, _, err := st.Update(mk("")); err != nil || acct.A.OutboundToken != "xk_partner_issued_aaaa" {
		t.Fatalf("blank should keep stored token: %v / %q", err, acct.A.OutboundToken)
	}
	// "none" clears it.
	acct, _, err := st.Update(mk("none"))
	if err != nil {
		t.Fatalf("update with none: %v", err)
	}
	if acct.A.OutboundToken != "" {
		t.Fatalf("sentinel did not clear: %q", acct.A.OutboundToken)
	}
	// And create with "none" stores empty from the start.
	if err := st.Delete("clear-check"); err != nil {
		t.Fatal(err)
	}
	if acct, err := st.Create(mk("none")); err != nil || acct.A.OutboundToken != "" {
		t.Fatalf("create with none: %v / %q", err, acct.A.OutboundToken)
	}
}
