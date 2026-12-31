package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// A body can be an object or, where the map says so, an array: rows whose
// paths start with [] ("[].sku") address its elements. The engine only knows
// objects, so a bare array travels through it wrapped as {rootKey: [...]} and
// is unwrapped again on the way out; see rootKey in translate.go.

// utf8BOM is the byte order mark some servers put in front of a JSON answer.
var utf8BOM = []byte("\xef\xbb\xbf")

// leadingByte returns the first byte of b that is not JSON whitespace, or 0.
func leadingByte(b []byte) byte {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return c
	}
	return 0
}

// trimMarks takes byte order marks and white space off the front of an answer. A
// program put together from several files that each begin with a mark sends more
// than one, or a line end before it.
func trimMarks(b []byte) []byte {
	for {
		t := bytes.TrimPrefix(bytes.TrimLeft(b, " \t\r\n"), utf8BOM)
		if len(t) == len(b) {
			return b
		}
		b = t
	}
}

// openingByte is the leadingByte of an answer, whatever it is encoded in: the
// marks of UTF-16 are stepped over, and the NUL beside each of its letters. An
// answer that opens like a document and is in UTF-16 is one, though not one that
// decodeBody reads.
func openingByte(b []byte) byte {
	for _, mark := range []string{"\xff\xfe", "\xfe\xff"} {
		b = bytes.TrimPrefix(b, []byte(mark))
	}
	return leadingByte(bytes.TrimLeft(b, " \t\r\n\x00"))
}

// notText reports whether b cannot be text: it is not UTF-8, or it has a control
// character no text needs. No JSON document has one of those either, they are
// escaped there. A short document that brotli stores as it is has only them to
// tell it apart.
func notText(b []byte) bool {
	return !utf8.Valid(b) || bytes.ContainsFunc(b, func(r rune) bool {
		return r < ' ' && r != '\t' && r != '\r' && r != '\n'
	})
}

var errNotUTF8 = errors.New("not UTF-8")

// decodeBody decodes a data-plane body that may be a top-level array. rooted
// says that some row addresses one on this side of the message; only then is a
// bare array decoded, and it comes back wrapped under rootKey. Anything else
// is decoded as an object, errors included, exactly as it always was.
//
// Bytes that are not UTF-8 are an error, as they are in JSON. The decoder would
// replace them with U+FFFD and say nothing, so a name with an accent in Latin-1
// would arrive altered.
func decodeBody(b []byte, rooted bool) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, errNotUTF8
	}
	if rooted && leadingByte(b) == '[' {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var arr []any
		if err := dec.Decode(&arr); err != nil {
			return nil, err
		}
		if err := ensureNoTrailingData(dec); err != nil {
			return nil, err
		}
		return map[string]any{rootKey: arr}, nil
	}
	return decodeObjectStrict(b)
}

// bodyOf is a translation result as JSON: the top-level array alone when that
// is all the engine left, as it is sent. When the array shares its object with
// other fields the message has been refused (see refuseStrays) and this is
// only for showing it, with the array under the [] it was written with.
func bodyOf(out map[string]any) any {
	arr, bare := out[rootKey]
	if !bare {
		return out
	}
	if len(out) == 1 {
		return arr
	}
	shown := make(map[string]any, len(out))
	for k, v := range out {
		if k == rootKey {
			k = "[]"
		}
		shown[k] = v
	}
	return shown
}
