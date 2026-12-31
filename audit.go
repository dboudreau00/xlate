package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// AuditRecord is one line of the append-only JSONL audit trail. Records
// are hash-chained: Hash = SHA-256 over the record serialized with Hash
// empty, and Prev carries the previous record's Hash (genesis: 64 zeros).
// An insertion, edit, reorder, or a deletion anywhere but at the end breaks
// the chain from that point forward, detectable with -verify-audit. Records
// cut off the end leave a shorter chain that verifies.
//
// The trail never contains payload bodies or token values — translated
// traffic routinely carries payment identifiers and PII, and credentials
// do not belong in logs under any circumstances.
type AuditRecord struct {
	Seq    uint64         `json:"seq"`
	Time   string         `json:"time"` // RFC3339Nano UTC
	Actor  string         `json:"actor"`
	Event  string         `json:"event"`
	Detail map[string]any `json:"detail,omitempty"`
	Prev   string         `json:"prev"`
	Hash   string         `json:"hash"`
}

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Event classes considered security-relevant are fsynced before Emit
// returns; routine traffic records are written but rely on the OS for
// durability.
func criticalEvent(event string) bool {
	switch {
	case strings.HasPrefix(event, "tripwire."),
		strings.HasPrefix(event, "account."),
		strings.HasPrefix(event, "alert."),
		strings.HasPrefix(event, "server."),
		event == "ingest.denied",
		event == "ingest.blocked",
		event == "admin.denied",
		event == "admin.access":
		return true
	}
	return false
}

type AuditLog struct {
	mu   sync.Mutex
	f    *os.File
	end  int64 // byte offset of the end of the last durable record
	seq  uint64
	prev string

	// Group commit. A security-relevant record is acknowledged only after an
	// fsync that began once it was written has returned, but one fsync makes
	// every record written before it started durable, so callers that arrive
	// together share it instead of each paying for their own. mu is not held
	// across the fsync, so routine records keep flowing while one runs.
	//
	// syncMu is held across an fsync and is always taken before mu. synced,
	// failed and syncErr are guarded by it.
	//
	// The fsync goes through syncF, a second handle on the same file. An
	// fsync flushes the file, not the handle, so it still covers everything
	// written through f; but on Windows I/O on one synchronous handle is
	// serialised, so an fsync on f itself would hold up every Write on it and
	// there would be nothing to share.
	syncMu  sync.Mutex
	syncF   *os.File
	synced  uint64       // highest sequence number known to be durable
	failed  uint64       // highest sequence number covered by a failed fsync
	syncErr error        // the error that fsync returned
	syncFn  func() error // syncF.Sync; a test swaps it
}

// maxAuditLine is far more than a record takes: everything a request can put
// into one is bounded before it gets here.
const maxAuditLine = 1 << 20

// readAuditLine returns the next line, newline included, and its length. For a
// line longer than any record it returns nil and the real length, without
// holding the line in memory: a trail that was truncated under a running xlate
// has a gap of zero bytes in one line, as long as the file once was. The error
// is io.EOF for the last piece, which has no newline and is usually empty.
func readAuditLine(rd *bufio.Reader) (line []byte, size int64, err error) {
	for {
		piece, err := rd.ReadSlice('\n')
		size += int64(len(piece))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if size > int64(len(piece)) {
			piece = nil
		}
		return piece, size, err
	}
}

// OpenAudit opens (or creates, 0600) the trail and resumes the chain from
// the last valid record so restarts extend rather than restart the chain.
//
// A crash can tear the final line: routine records are not fsynced, so
// power loss legitimately leaves a partial record at the tail. That torn
// line was never durably part of the chain, and left in place it would
// merge with the next appended record and poison verification forever.
// Standard WAL recovery applies: a last piece without a newline is removed,
// unless it is a whole record that lost only that.
//
// Every complete line stays, whatever it holds and however long it is. One that
// is not a record is evidence of tampering, or of a file truncated under a
// running xlate, and -verify-audit points at it. It is no reason not to start:
// a gateway that is down helps nobody read it.
func OpenAudit(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ownerOnly(path)
	a := &AuditLog{f: f, prev: genesisHash}
	if err := a.resume(); err != nil {
		f.Close()
		return nil, err
	}
	sf, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		f.Close()
		return nil, err
	}
	a.syncF, a.syncFn = sf, sf.Sync
	return a, nil
}

// resume reads the trail to its end, repairs the last line and leaves the file
// ready for the next record.
func (a *AuditLog) resume() error {
	rd := bufio.NewReaderSize(a.f, maxAuditLine)
	line, damaged := 0, 0
	for last := false; !last; {
		raw, size, err := readAuditLine(rd)
		if last = errors.Is(err, io.EOF); err != nil && !last {
			return err
		}
		line++
		var r AuditRecord
		record := json.Unmarshal(raw, &r) == nil && r.Hash != ""
		switch {
		case record:
			a.seq, a.prev = r.Seq, r.Hash
			a.end += size
			if last {
				// Appending after it as it stands would put two records on one
				// line, and the chain would never verify again.
				if _, err := a.f.WriteAt([]byte{'\n'}, a.end); err != nil {
					return fmt.Errorf("cannot finish the last line: %w", err)
				}
				a.end++
				log.Print("audit: the last record had lost its newline; added it back")
			}
		case !last:
			a.end += size
			// Blank lines are tolerated by verification.
			if damaged == 0 && (raw == nil || len(bytes.TrimSpace(raw)) > 0) {
				damaged = line
			}
		case size > 0:
			if err := a.f.Truncate(a.end); err != nil {
				return fmt.Errorf("cannot remove a torn last line of %d bytes: %w", size, err)
			}
			log.Printf("audit: removed a torn last line of %d bytes, a record cut short by a crash", size)
		}
	}
	if damaged > 0 {
		log.Printf("WARNING: audit: line %d of %s is not a record, so the trail does not verify. It is kept, and new records follow it. Keep a copy of the file, then start a new one", damaged, a.f.Name())
	}
	_, err := a.f.Seek(a.end, io.SeekStart)
	return err
}

// Emit appends one record. Failures are reported to the caller but must
// not take the data plane down; the server logs them loudly instead.
//
// A security-relevant record is on disk before Emit returns. Concurrent
// callers share fsyncs (see syncThrough), so a burst of refused requests
// costs a few fsyncs rather than one each.
func (a *AuditLog) Emit(actor, event string, detail map[string]any) error {
	if a == nil {
		return nil
	}
	seq, err := a.appendRecord(actor, event, detail)
	if err != nil || !criticalEvent(event) {
		return err
	}
	return a.syncThrough(seq)
}

// appendRecord writes one record and returns its sequence number.
//
// Records go to the file directly — with a flush per record a buffer adds
// nothing, and bufio's sticky error state would turn one transient write
// failure into a permanently dead trail. A failed append instead truncates
// back to the last good record, so the file stays parseable and the next
// Emit gets a clean retry.
func (a *AuditLog) appendRecord(actor, event string, detail map[string]any) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := AuditRecord{
		Seq:    a.seq + 1,
		Time:   time.Now().UTC().Format(time.RFC3339Nano),
		Actor:  actor,
		Event:  event,
		Detail: detail,
		Prev:   a.prev,
	}
	rec.Hash = hashRecord(&rec)
	line, err := json.Marshal(rec)
	if err != nil {
		return 0, err
	}
	if _, err := a.f.Write(append(line, '\n')); err != nil {
		// Undo any partial bytes; if even that fails, the next Emit will
		// land after a torn fragment, which reopen-recovery repairs.
		_ = a.f.Truncate(a.end)
		_, _ = a.f.Seek(a.end, io.SeekStart)
		return 0, err
	}
	a.seq, a.prev = rec.Seq, rec.Hash
	a.end += int64(len(line)) + 1
	return rec.Seq, nil
}

// syncThrough returns once the record numbered seq is on disk. A caller that
// finds no fsync in progress becomes the leader and syncs on behalf of every
// record written so far; the others queue on syncMu and, when their turn
// comes, usually find theirs already covered. One that is not (written after
// the leader looked) leads the next round, so nobody waits for more than the
// fsync in flight plus their own.
//
// A failed fsync fails every record it covered, and those are not retried:
// after a failed fsync the kernel may already have dropped the dirty pages, so
// a later success would say nothing about them.
func (a *AuditLog) syncThrough(seq uint64) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if seq <= a.failed {
		return a.syncErr
	}
	if seq <= a.synced {
		return nil
	}
	a.mu.Lock()
	upTo := a.seq
	a.mu.Unlock()
	if err := a.syncFn(); err != nil {
		a.failed, a.syncErr = upTo, err
		return err
	}
	a.synced = upTo
	return nil
}

func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	// Wait out an fsync in progress rather than closing the file under it.
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f.Sync() == nil {
		a.synced = a.seq
	}
	err := a.f.Close()
	if serr := a.syncF.Close(); err == nil {
		err = serr
	}
	return err
}

// hashRecord computes the chained hash over a canonical serialization:
// the record (Hash empty) is marshaled, round-tripped through generic
// values, and re-marshaled. The round trip matters — the writer holds Go
// structs in Detail (fields emit in declaration order) while the verifier
// re-reads them as maps (keys emit sorted); without canonicalization the
// two sides hash different bytes for identical content. UseNumber keeps
// numerics verbatim through the trip.
func hashRecord(r *AuditRecord) string {
	c := *r
	c.Hash = ""
	raw, _ := json.Marshal(c)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			raw = b
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// VerifyAudit walks a trail file and reports the first chain break.
func VerifyAudit(path string, out io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, maxAuditLine)
	prev, n, line := genesisHash, 0, 0
	for last := false; !last; {
		raw, size, err := readAuditLine(rd)
		if last = errors.Is(err, io.EOF); err != nil && !last {
			return err
		}
		line++
		if raw != nil && len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		r, err := parseRecord(raw, size)
		if err != nil {
			// A newline-less final fragment is crash damage, not
			// tampering — say so, or an operator reads a power cut as a
			// breach. The server repairs it on its next start.
			if last {
				return fmt.Errorf("line %d: final record is torn (it has no newline at its end, which is crash damage; the next server start repairs it): %w", line, err)
			}
			return fmt.Errorf("line %d: unparseable record: %w", line, err)
		}
		if r.Prev != prev {
			return fmt.Errorf("line %d (seq %d): chain break — prev is %.12s…, expected %.12s…", line, r.Seq, r.Prev, prev)
		}
		if got := hashRecord(r); got != r.Hash {
			return fmt.Errorf("line %d (seq %d): record tampered — hash mismatch", line, r.Seq)
		}
		prev = r.Hash
		n++
	}
	fmt.Fprintf(out, "audit chain OK: %d records, tail %.12s…\n", n, prev)
	return nil
}

// parseRecord is the verifier's strict reading of one line. The hash covers the
// fields a record has, so anything else on the line has to be refused here or
// it could be added without a trace.
func parseRecord(raw []byte, size int64) (*AuditRecord, error) {
	if raw == nil {
		return nil, fmt.Errorf("%d bytes, longer than any record", size)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	r := new(AuditRecord)
	if err := dec.Decode(r); err != nil {
		return nil, err
	}
	if err := ensureNoTrailingData(dec); err != nil {
		return nil, err
	}
	return r, checkNames(json.NewDecoder(bytes.NewReader(raw)), recordNames)
}

// recordNames are the fields of an AuditRecord as they are written.
var recordNames = []string{"seq", "time", "actor", "event", "detail", "prev", "hash"}

// checkNames refuses what the decoder takes for a field it knows: a name that is
// there twice, of which it keeps the last, and one of the known names in other
// letters ("EVENT"). Either would show a reader something the hash does not cover.
// It is for a document that has been decoded, which bounds how deep it goes.
func checkNames(dec *json.Decoder, known []string) error {
	tok, err := dec.Token()
	open, nested := tok.(json.Delim)
	if err != nil || !nested {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		if open == '{' {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := tok.(string)
			if seen[name] {
				return fmt.Errorf("field %q is there twice", safeLogValue(name, maxLoggedFieldName))
			}
			if known != nil && !slices.Contains(known, name) {
				return fmt.Errorf("unknown field %q", safeLogValue(name, maxLoggedFieldName))
			}
			seen[name] = true
		}
		if err := checkNames(dec, nil); err != nil {
			return err
		}
	}
	_, err = dec.Token() // the end of it
	return err
}
