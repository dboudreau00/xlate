package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeoutSec = 15
	maxTimeoutSec     = 300
)

var accountIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

const maxAccountIDLen = 63 // what accountIDRe allows

// errAccountNotFound lets handlers map a miss to 404 without matching on
// error prose.
var errAccountNotFound = errors.New("account not found")

// errAccountExists marks a create that collides with an existing id.
var errAccountExists = errors.New("account already exists")

// Endpoint describes one side of a translation pairing.
type Endpoint struct {
	Label     string `json:"label"`
	TargetURL string `json:"target_url"`
	// InboundToken is what this side must present when calling xlate.
	InboundToken string `json:"inbound_token"`
	// OutboundToken is what xlate presents (Bearer) when calling this
	// side's TargetURL.
	OutboundToken string `json:"outbound_token"`
	// InboundMethods lists the HTTP methods this side may send to xlate; the
	// same method is then replayed to the other side. Empty means POST only,
	// and it is left out of the document then, so existing documents are
	// unchanged.
	InboundMethods []string `json:"inbound_methods,omitempty"`
}

// Account binds two endpoints to a shared bidirectional field map.
type Account struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Enabled      bool        `json:"enabled"`
	A            Endpoint    `json:"a"`
	B            Endpoint    `json:"b"`
	Map          []FieldPair `json:"map"`
	DropUnmapped bool        `json:"drop_unmapped"`
	TimeoutSec   int         `json:"timeout_sec"`
	// StrictTransforms makes a failed value transform fatal: the request, or
	// the destination's response, is refused instead of travelling with the
	// value unconverted. Off keeps the fail-open rule. Left out of the
	// document when off, so existing documents are unchanged.
	StrictTransforms bool `json:"strict_transforms,omitempty"`
	// RateLimitPerMin caps how many requests each side may send per minute;
	// zero is no limit. Left out of the document when off.
	RateLimitPerMin int `json:"rate_limit_per_min,omitempty"`
	// Frozen says that it was the tripwire that disabled the account, which is
	// otherwise forgotten with a restart. Enabling the account clears it, and a
	// client cannot set it.
	Frozen bool `json:"frozen,omitempty"`
	// DiscoverUntil time-boxes field discovery. While it is in the
	// future, the shape of inbound payloads (paths and types, never
	// values) is recorded so an operator can wire a map from what a
	// partner actually sends.
	//
	// A pointer so "off" is absent rather than a zero timestamp:
	// omitempty does not apply to structs, so a time.Time here would put
	// a meaningless year-1 date in every response.
	DiscoverUntil *time.Time `json:"discover_until,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (a *Account) clone() *Account {
	c := *a
	// make+copy rather than append(nil, ...): appending zero elements to a
	// nil slice yields nil, which would turn an empty map back into JSON
	// null on the way out.
	c.Map = make([]FieldPair, len(a.Map))
	copy(c.Map, a.Map)
	// The struct copy shares these backing arrays; a clone is handed to
	// callers and must not alias the stored account.
	c.A.InboundMethods = slices.Clone(a.A.InboundMethods)
	c.B.InboundMethods = slices.Clone(a.B.InboundMethods)
	return &c
}

// accountInput is the wire shape for create and update. It shadows
// Enabled with a pointer so an omitted field can be told apart from an
// explicit false: omission must never silently flip a live account,
// which is the same rule blank token fields already follow.
type accountInput struct {
	Account
	Enabled *bool `json:"enabled"`
	// Pointers for the same reason: a PUT from a client that predates a
	// setting must not quietly turn a fail-closed account back into a
	// fail-open one, or lift a rate limit.
	StrictTransforms *bool `json:"strict_transforms"`
	RateLimitPerMin  *int  `json:"rate_limit_per_min"`
	// This one decides which fields reach the other party at all.
	DropUnmapped *bool `json:"drop_unmapped"`
}

// resolve folds the input onto the stored document. On create an
// unspecified account is enabled — you create one in order to use it,
// and it cannot forward anything until a target_url is set anyway. On
// update an unspecified value is retained.
func (in *accountInput) resolve(current *Account, creating bool) *Account {
	a := in.Account
	switch {
	case in.Enabled != nil:
		a.Enabled = *in.Enabled
	case creating:
		a.Enabled = true
	case current != nil:
		a.Enabled = current.Enabled
	}
	switch {
	case in.StrictTransforms != nil:
		a.StrictTransforms = *in.StrictTransforms
	case current != nil:
		a.StrictTransforms = current.StrictTransforms
	}
	switch {
	case in.RateLimitPerMin != nil:
		a.RateLimitPerMin = *in.RateLimitPerMin
	case current != nil:
		a.RateLimitPerMin = current.RateLimitPerMin
	}
	switch {
	case in.DropUnmapped != nil:
		a.DropUnmapped = *in.DropUnmapped
	case current != nil:
		a.DropUnmapped = current.DropUnmapped
	}
	return &a
}

func (a *Account) timeout() time.Duration {
	t := a.TimeoutSec
	if t <= 0 {
		t = defaultTimeoutSec
	}
	if t > maxTimeoutSec {
		t = maxTimeoutSec
	}
	return time.Duration(t) * time.Second
}

// stateVersion is the only version of the document there has been.
const stateVersion = 1

// State is the on-disk document. Versioned so future migrations have a
// hook to key off.
type State struct {
	Version  int        `json:"version"`
	Accounts []*Account `json:"accounts"`
}

// Store owns the state and its persistence. All mutations are
// serialized and flushed atomically (write temp + rename, 0600).
type Store struct {
	mu    sync.RWMutex
	path  string
	state State

	// retired is the hash of the inbound token each side had before its present
	// one, by retiredKey. In memory only, so a restart forgets it.
	retired map[string][sha256.Size]byte

	syncFn func(*os.File) error // (*os.File).Sync; a test swaps it
}

// OpenStore reads the state file. A document xlate cannot have written is an
// error: coming up without the accounts, or with one of two that share an id,
// refuses live traffic or serves it wrongly, and the next save makes it last.
func OpenStore(path string) (*Store, error) {
	// A save puts a new file in place of the old one. In place of a link, it
	// would leave the file the link leads to behind, credentials included.
	path = followLinks(path)
	s := &Store{path: path, state: State{Version: stateVersion}, retired: map[string][sha256.Size]byte{}, syncFn: (*os.File).Sync}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil // first run; file materializes on first write
	}
	if err != nil {
		return nil, err
	}
	ownerOnly(path)
	if err := json.Unmarshal(b, &s.state); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if err := s.state.check(); err != nil {
		return nil, fmt.Errorf("parse state %s: %w; restore a backup, or move the file away to start without accounts", path, err)
	}
	return s, nil
}

// check refuses a document that parsed but is not a state file. An account that
// breaks a rule is only warned about: the rule may be younger than the account,
// which has been serving traffic, and it is applied when the account is saved.
func (st *State) check() error {
	switch {
	case st.Accounts == nil:
		return errors.New("it has no list of accounts")
	case st.Version > stateVersion:
		return fmt.Errorf("it has version %d, from a newer xlate; this one knows version %d", st.Version, stateVersion)
	}
	seen := map[string]bool{}
	for i, a := range st.Accounts {
		if a == nil {
			return fmt.Errorf("accounts[%d] is null", i)
		}
		if seen[a.ID] {
			return fmt.Errorf("two accounts have the id %q", a.ID)
		}
		seen[a.ID] = true
		c := a.clone()
		applyDefaults(c)
		var ve ValidationErrors
		if errors.As(validateAccount(c), &ve) {
			log.Printf("WARNING: account %q would not be accepted today and has to be corrected when it is next saved: %v", safeLogValue(a.ID, maxAccountIDLen), ve.FieldNames())
		}
	}
	return nil
}

// followLinks returns the file that path leads to, whether it is there yet or
// not. A path that is no link stays as it is: a file is replaced inside its
// directory, however that is reached.
//
// The directories on the way to a link count. In a relative link, ".." is the
// directory above the one the link is really in, so each one is followed before
// the next part of the path is looked at. That is what filepath.EvalSymlinks
// does, but it wants the file to be there. A Windows junction is a directory like
// any other here, as it is there.
func followLinks(path string) string {
	if !isLink(path) {
		return path
	}
	name := path
	if runtime.GOOS == "windows" {
		// The working directory may itself be reached through a link.
		if abs, err := filepath.Abs(path); err == nil {
			name = abs
		}
	}
	// at has no links in it, so ".." can be taken off it by text.
	at, todo := splitRoot(name)
	for links := 0; len(todo) > 0; {
		next := filepath.Join(at, todo[0])
		todo = todo[1:]
		if !isLink(next) {
			at = next
			continue
		}
		to, err := os.Readlink(next)
		if links++; err != nil || links > 40 { // as many as Linux follows
			return path // a loop, and opening it says so
		}
		root, parts := splitRoot(to)
		if root != "" {
			if filepath.VolumeName(root) == "" {
				root = filepath.VolumeName(at) + root // on the same drive
			}
			at = root
		}
		todo = append(parts, todo...)
	}
	return at
}

func isLink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

// splitRoot takes a path apart: its root, which is empty for a relative path,
// and the names after it.
func splitRoot(path string) (root string, parts []string) {
	rest := path[len(filepath.VolumeName(path)):]
	if rest != "" && os.IsPathSeparator(rest[0]) {
		root = path[:len(path)-len(rest)+1]
	}
	return root, strings.FieldsFunc(rest, func(c rune) bool { return c == '/' || c == filepath.Separator })
}

// ownerOnly takes away the access that group and others have to a file xlate
// keeps. Both files are created 0600, but one put back from a backup has
// whatever mode the copy had, and nothing else would ever change the trail's.
// Only a regular file is changed, never a device. Windows has no such bits.
func ownerOnly(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 == 0 {
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		log.Printf("WARNING: %s has mode %04o and could not be set to 0600, so other users may be able to read it: %v", path, fi.Mode().Perm(), err)
		return
	}
	log.Printf("%s had mode %04o, now set to 0600", path, fi.Mode().Perm())
}

// persistLocked writes the state durably: temp file, fsync, rename,
// then fsync the directory.
//
// The rename is what makes the swap atomic, but rename alone is not
// durable — without the fsync a crash can leave the new name pointing at
// a file whose contents never reached the disk, and this file holds every
// account and every credential. Losing it is losing the deployment.
func (s *Store) persistLocked() error {
	b, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	// One left by a crash, or put there, may be readable by others. Written over
	// it would keep that mode, and the rename would give it to the state file.
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := s.syncFn(f); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		os.Remove(tmp)
		return err
	}
	// Fsync the directory so the rename itself survives a crash. Best
	// effort: Windows does not support syncing a directory handle.
	if dir == "" {
		dir = "."
	}
	if d, err := os.Open(dir); err == nil {
		_ = s.syncFn(d)
		_ = d.Close()
	}
	return nil
}

// snapshotLocked copies the account list so a failed write can be undone.
// Elements are pointers, so a caller that mutates an account in place
// must snapshot that account separately.
func (s *Store) snapshotLocked() []*Account {
	return append([]*Account(nil), s.state.Accounts...)
}

// persistOrRollbackLocked keeps memory and disk in step. Without it a
// failed write (full disk, read-only mount) returns an error to the
// caller while the change stays live in memory: the account would serve
// traffic, appear in the API, and then vanish on restart.
func (s *Store) persistOrRollbackLocked(prev []*Account) error {
	if err := s.persistLocked(); err != nil {
		s.state.Accounts = prev
		return err
	}
	return nil
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.state.Accounts)
}

// MaxTimeout reports the largest effective upstream timeout across all
// accounts, so shutdown can size its drain window to the slowest request
// it may actually be holding.
func (s *Store) MaxTimeout() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := time.Duration(defaultTimeoutSec) * time.Second
	for _, a := range s.state.Accounts {
		if t := a.timeout(); t > m {
			m = t
		}
	}
	return m
}

func (s *Store) List() []*Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Account, 0, len(s.state.Accounts))
	for _, a := range s.state.Accounts {
		out = append(out, a.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) Get(id string) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.Accounts {
		if a.ID == id {
			return a.clone(), true
		}
	}
	return nil, false
}

// Has reports whether the account exists, without copying it. A request in
// flight asks, so that what it notes at its end does not outlive a delete.
func (s *Store) Has(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, a := s.findLocked(id)
	return a != nil
}

func (s *Store) findLocked(id string) (int, *Account) {
	for i, a := range s.state.Accounts {
		if a.ID == id {
			return i, a
		}
	}
	return -1, nil
}

// Create validates and inserts a new account, filling defaults and
// generating any tokens the caller left blank.
func (s *Store) Create(input *accountInput) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	in := input.resolve(nil, true)
	// Normalise before the collision check: " acme" and "acme" are the
	// same account once trimmed, so checking first would let the second
	// one through and then fail on validation for the wrong reason.
	applyDefaults(in)
	if err := validateAccount(in); err != nil {
		return nil, err
	}
	in.Map = withoutBlankRows(in.Map)
	if _, existing := s.findLocked(in.ID); existing != nil {
		return nil, fmt.Errorf("%w: %q", errAccountExists, in.ID)
	}
	now := time.Now().UTC()
	in.CreatedAt, in.UpdatedAt = now, now
	in.DiscoverUntil = nil // opened only through SetDiscoverUntil
	in.Frozen = false      // set only by SetEnabled
	prev := s.snapshotLocked()
	s.state.Accounts = append(s.state.Accounts, in.clone())
	if err := s.persistOrRollbackLocked(prev); err != nil {
		return nil, err
	}
	return in.clone(), nil
}

// Update replaces an existing account. Blank token fields in the
// incoming document retain the stored value, so a client can never
// wipe credentials by omission.
//
// It also returns the names of the settings that are different now. That is
// found out here, under the lock, because a copy read before or after may
// already hold somebody else's change.
func (s *Store) Update(input *accountInput) (*Account, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	i, cur := s.findLocked(input.ID)
	if cur == nil {
		return nil, nil, fmt.Errorf("%w: %q", errAccountNotFound, input.ID)
	}
	in := input.resolve(cur, false)
	mergeTokens(&in.A, cur.A)
	mergeTokens(&in.B, cur.B)
	keepMethods(&in.A, cur.A)
	keepMethods(&in.B, cur.B)
	applyDefaults(in)
	if err := validateAccount(in); err != nil {
		return nil, nil, err
	}
	in.Map = withoutBlankRows(in.Map)
	in.CreatedAt = cur.CreatedAt
	in.UpdatedAt = time.Now().UTC()
	// The discovery window belongs to its own route, which audits it. A client
	// that saves the document it loaded earlier would otherwise close a window
	// opened since, or reopen one that was closed, with nothing on the trail.
	in.DiscoverUntil = cur.DiscoverUntil
	in.Frozen = cur.Frozen && !in.Enabled
	prev := s.snapshotLocked()
	s.state.Accounts[i] = in.clone()
	if err := s.persistOrRollbackLocked(prev); err != nil {
		return nil, nil, err
	}
	s.retireLocked(cur, in)
	return in.clone(), changedSettings(cur, in), nil
}

// changedSettings names what differs between two versions of an account, for the
// audit trail. Names only: some of the values are credentials.
func changedSettings(was, now *Account) []string {
	out := []string{}
	note := func(name string, same bool) {
		if !same {
			out = append(out, name)
		}
	}
	note("name", was.Name == now.Name)
	note("enabled", was.Enabled == now.Enabled)
	for _, side := range []struct {
		name     string
		was, now Endpoint
	}{{"a", was.A, now.A}, {"b", was.B, now.B}} {
		note(side.name+".label", side.was.Label == side.now.Label)
		note(side.name+".target_url", side.was.TargetURL == side.now.TargetURL)
		note(side.name+".inbound_token", side.was.InboundToken == side.now.InboundToken)
		note(side.name+".outbound_token", side.was.OutboundToken == side.now.OutboundToken)
		note(side.name+".inbound_methods", slices.Equal(side.was.methodList(), side.now.methodList()))
	}
	note("map", slices.EqualFunc(was.Map, now.Map, func(x, y FieldPair) bool { return reflect.DeepEqual(x, y) }))
	note("drop_unmapped", was.DropUnmapped == now.DropUnmapped)
	note("strict_transforms", was.StrictTransforms == now.StrictTransforms)
	note("rate_limit_per_min", was.RateLimitPerMin == now.RateLimitPerMin)
	note("timeout_sec", was.timeout() == now.timeout())
	return out
}

func retiredKey(id, side string) string { return id + "/" + side }

// retireLocked remembers the inbound tokens an account has just lost.
func (s *Store) retireLocked(was, now *Account) {
	for _, t := range []struct{ side, was, now string }{
		{"a", was.A.InboundToken, now.A.InboundToken},
		{"b", was.B.InboundToken, now.B.InboundToken},
	} {
		if t.was != "" && t.was != t.now {
			s.retired[retiredKey(now.ID, t.side)] = sha256.Sum256([]byte(t.was))
		}
	}
}

// Retired reports whether tok is the inbound token this side had until it was
// last replaced. Whoever still sends that has not been told yet or has not
// changed over: it is no guess, and it opens nothing.
func (s *Store) Retired(id, side, tok string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	was, ok := s.retired[retiredKey(id, side)]
	got := sha256.Sum256([]byte(tok))
	return ok && subtle.ConstantTimeCompare(was[:], got[:]) == 1
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, cur := s.findLocked(id)
	if cur == nil {
		return fmt.Errorf("%w: %q", errAccountNotFound, id)
	}
	prev := s.snapshotLocked()
	s.state.Accounts = append(s.state.Accounts[:i], s.state.Accounts[i+1:]...)
	if err := s.persistOrRollbackLocked(prev); err != nil {
		return err
	}
	delete(s.retired, retiredKey(id, "a"))
	delete(s.retired, retiredKey(id, "b"))
	return nil
}

// Rotate replaces one token (side "a"|"b", kind "inbound"|"outbound")
// and persists immediately.
func (s *Store) Rotate(id, side, kind string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, cur := s.findLocked(id)
	if cur == nil {
		return "", fmt.Errorf("%w: %q", errAccountNotFound, id)
	}
	before := cur.clone()
	ep := &cur.A
	if side == "b" {
		ep = &cur.B
	} else if side != "a" {
		return "", errors.New(`side must be "a" or "b"`)
	}
	tok := newToken()
	switch kind {
	case "inbound":
		ep.InboundToken = tok
	case "outbound":
		ep.OutboundToken = tok
	default:
		return "", errors.New(`kind must be "inbound" or "outbound"`)
	}
	cur.UpdatedAt = time.Now().UTC()
	// Rotate edits the stored account in place, so the slice snapshot is
	// not enough to undo it: a failed write would otherwise leave the old
	// token dead and the new one unpersisted, locking the partner out.
	if err := s.persistLocked(); err != nil {
		*cur = *before
		return "", err
	}
	s.retireLocked(before, cur)
	return tok, nil
}

// SetEnabled persists only the enabled flag of the stored account, and that it
// was not an admin who set it. The tripwire freeze uses it instead of Update
// because the account it holds
// was loaded when the request began: writing that copy back would undo any
// rotation or edit an admin made since, and restore a token that was just
// retired. It reports whether that changed anything: an account an admin has
// disabled was not frozen by the tripwire.
func (s *Store) SetEnabled(id string, enabled bool) (changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, cur := s.findLocked(id)
	if cur == nil {
		return false, fmt.Errorf("%w: %q", errAccountNotFound, id)
	}
	if cur.Enabled == enabled {
		return false, nil
	}
	before := cur.clone()
	cur.Enabled, cur.Frozen = enabled, !enabled
	cur.UpdatedAt = time.Now().UTC()
	// In place, like Rotate: the slice snapshot would not undo it.
	if err := s.persistLocked(); err != nil {
		*cur = *before
		return false, err
	}
	return true, nil
}

// SetDiscoverUntil persists only the discovery window; nil closes it. Like
// SetEnabled it never writes back a copy of the account loaded earlier, so a
// token rotated at the same moment stays rotated.
func (s *Store) SetDiscoverUntil(id string, until *time.Time) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, cur := s.findLocked(id)
	if cur == nil {
		return nil, fmt.Errorf("%w: %q", errAccountNotFound, id)
	}
	before := cur.clone()
	cur.DiscoverUntil = until
	cur.UpdatedAt = time.Now().UTC()
	if err := s.persistLocked(); err != nil {
		*cur = *before
		return nil, err
	}
	return cur.clone(), nil
}

func mergeTokens(in *Endpoint, cur Endpoint) {
	if strings.TrimSpace(in.InboundToken) == "" {
		in.InboundToken = cur.InboundToken
	}
	// Blank keeps the stored credential (omission must never wipe), which
	// left no way to intentionally remove an outbound token. The literal
	// "none" clears it — an explicit act, unambiguous because real tokens
	// have a 16-character minimum, and matching the UI's wording for the
	// cleared state ("none — sent without Authorization").
	switch strings.TrimSpace(in.OutboundToken) {
	case "":
		in.OutboundToken = cur.OutboundToken
	case outboundTokenNone:
		in.OutboundToken = ""
	}
}

// outboundTokenNone is the explicit-clear sentinel for outbound tokens.
const outboundTokenNone = "none"

func applyDefaults(a *Account) {
	a.ID = strings.TrimSpace(a.ID)
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" {
		a.Name = a.ID
	}
	if a.A.Label == "" {
		a.A.Label = "System A"
	}
	if a.B.Label == "" {
		a.B.Label = "System B"
	}
	a.A.InboundMethods = normMethods(a.A.InboundMethods)
	a.B.InboundMethods = normMethods(a.B.InboundMethods)
	if a.A.InboundToken == "" {
		a.A.InboundToken = newToken()
	}
	if a.B.InboundToken == "" {
		a.B.InboundToken = newToken()
	}
	// On create there is nothing to merge against, so map the explicit
	// "no outbound auth" sentinel to the empty stored form here.
	if strings.TrimSpace(a.A.OutboundToken) == outboundTokenNone {
		a.A.OutboundToken = ""
	}
	if strings.TrimSpace(a.B.OutboundToken) == outboundTokenNone {
		a.B.OutboundToken = ""
	}
	// Only an omitted timeout takes the default; an out-of-range one is
	// rejected by validation rather than silently clamped, so the stored
	// document always matches what the caller asked for.
	if a.TimeoutSec == 0 {
		a.TimeoutSec = defaultTimeoutSec
	}
	rows := make([]FieldPair, 0, len(a.Map))
	for _, p := range a.Map {
		p.A, p.B = strings.TrimSpace(p.A), strings.TrimSpace(p.B)
		// Transform formats are matched by exact string at runtime (named
		// layouts, epoch keywords) while validation checks the trimmed
		// value — so the stored value must BE the trimmed value, or
		// "unix " passes validation and then renders every date as the
		// literal string "unix ".
		if p.Transform != nil {
			t := *p.Transform
			t.Kind = strings.TrimSpace(t.Kind)
			t.AFormat = strings.TrimSpace(t.AFormat)
			t.BFormat = strings.TrimSpace(t.BFormat)
			p.Transform = &t
		}
		rows = append(rows, p)
	}
	// Never nil, because a list field must serialise as [], not null: an account
	// with no pairs is a normal state (you create one before you know the
	// partner's vocabulary) and every client would have to special-case it
	// otherwise.
	a.Map = rows
}

// blank reports a row with nothing on either side, as the console's grid sends
// for a pair that was added and not filled in.
func (p FieldPair) blank() bool { return p.A == "" && p.B == "" }

// withoutBlankRows is what is kept of a map. It comes after validation, which
// names a bad row by its place in the document the caller sent.
func withoutBlankRows(rows []FieldPair) []FieldPair {
	return slices.DeleteFunc(slices.Clone(rows), FieldPair.blank)
}

// validateAccount reports every structural problem with a normalised
// account document. See validate.go for the individual rules.
func validateAccount(a *Account) error {
	if ve := validateAccountDoc(a); len(ve) > 0 {
		return ve
	}
	return nil
}

// newToken returns a 192-bit random token, hex encoded, with a short
// prefix so leaked credentials are attributable in scans.
func newToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return "xk_" + hex.EncodeToString(b)
}

func newAdminToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return "xadm_" + hex.EncodeToString(b)
}
