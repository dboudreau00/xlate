package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// What a partner-controlled array may cost. Unlike the path rules in
// validate.go, an array's length belongs to the payload, so it cannot be
// checked when the account is saved: it is checked on every message, and a
// message over the limit is refused, never truncated or passed on.
const (
	maxArrayLen = 1000
	// maxNotes bounds the warnings and failed paths one Translate keeps. A row
	// outside an array yields at most three, so no ordinary map reaches it;
	// without it a hostile array would yield a few per element. Counts stay
	// exact.
	maxNotes = 3 * maxMapPairs
)

// rootKey is the name a top-level array goes by inside the engine. A body that
// is a bare array is wrapped as {rootKey: [...]} so that it is just an array
// like any other, and unwrapped on the way out. Nothing else can have this
// name: it is a single 0xFF byte, encoding/json turns invalid UTF-8 in an
// object key into U+FFFD, queryPayload refuses a parameter name that is not
// valid UTF-8, and a path must be valid UTF-8 to be saved. (NUL would not do,
// {"\u0000":1} is valid JSON.) It never reaches a log, a warning or a
// response: pathName and elemName show it as the [] it was written with.
const rootKey = "\xff"

// pathName is a path as a person should read it.
func pathName(p string) string {
	if p == rootKey {
		return "[]"
	}
	return p
}

// elemName names element i of the array at path p: lines[2], or [2] for the
// top-level array.
func elemName(p string, i int) string {
	if p == rootKey {
		return "[" + strconv.Itoa(i) + "]"
	}
	return p + "[" + strconv.Itoa(i) + "]"
}

// Direction selects which column of a FieldPair is the source.
type Direction int

const (
	AtoB Direction = iota
	BtoA
)

func (d Direction) Reverse() Direction {
	if d == AtoB {
		return BtoA
	}
	return AtoB
}

func (d Direction) String() string {
	if d == AtoB {
		return "a2b"
	}
	return "b2a"
}

// ParseDirection maps the wire form ("a2b"/"b2a") to a Direction.
func ParseDirection(s string) (Direction, bool) {
	switch s {
	case "a2b":
		return AtoB, true
	case "b2a":
		return BtoA, true
	}
	return AtoB, false
}

// FieldPair is one bidirectional vocabulary entry: field name on side A,
// field name on side B. Names are dot-paths ("customer.id"); plain names
// address top-level keys. A [] after a name addresses every element of the
// array there ("lines[].sku"), and a path that starts with [] addresses the
// elements of a body that is itself an array ("[].sku"); see Translate.
type FieldPair struct {
	A string `json:"a"`
	B string `json:"b"`
	// Transform, when set, converts the value in flight (not just the
	// name). "date" is the only supported kind.
	Transform *Transform `json:"transform,omitempty"`
}

type TranslateOptions struct {
	// DropUnmapped, when true, builds the output only from mapped fields.
	// When false (default) unmapped fields pass through untouched.
	DropUnmapped bool
	// Strict makes a failed value transform fatal. The warning is still
	// recorded, and the field's source path is added to Failed.
	Strict bool
}

type TranslateResult struct {
	Out     map[string]any
	Applied int
	// Warnings holds the first maxNotes warnings; Warned counts all of them.
	Warnings []string
	Warned   int
	// Failed lists the source paths whose transform failed under Strict.
	// When it is not empty Out must be refused, not forwarded: it carries
	// the unconverted values the caller asked to be kept out.
	Failed []string
	// Blocked lists the source paths whose value could not go where the map
	// says, because something that is not an object is in the way there. In a
	// body the value stays under its source name, with a warning; a query must
	// not travel like that, so its caller refuses it. (Those inside an array's
	// elements are only warned about: a query has none.)
	Blocked []string
	// Refused names the arrays a row addresses that cannot be translated as
	// mapped: too long, not an array, or holding something that is not an
	// object. Like Failed it means Out must be refused, not forwarded; unlike
	// Failed it holds whatever the mode, and Out is then the payload untouched.
	Refused []FieldError

	// beside names, as the sender wrote them, the fields that share the result
	// with a top-level array. Only filled in when there is such an array.
	beside []string
}

func (r *TranslateResult) warn(msg string) {
	r.Warned++
	if len(r.Warnings) < maxNotes {
		r.Warnings = append(r.Warnings, msg)
	}
}

func (r *TranslateResult) fail(path string) {
	if len(r.Failed) < maxNotes {
		r.Failed = append(r.Failed, path)
	}
}

func (r *TranslateResult) refuse(path, why string) {
	if len(r.Refused) < maxNotes {
		r.Refused = append(r.Refused, FieldError{Field: path, Message: why})
	}
}

// absorb folds in the result of translating one array element, naming the
// element in everything it reports.
func (r *TranslateResult) absorb(elem string, er TranslateResult) {
	r.Applied += er.Applied
	r.Warned += er.Warned
	for _, w := range er.Warnings {
		if len(r.Warnings) >= maxNotes {
			break
		}
		r.Warnings = append(r.Warnings, elem+": "+w)
	}
	for _, f := range er.Failed {
		r.fail(elem + "." + f)
	}
}

// arrayHit is every row under one array, and the array itself once read.
type arrayHit struct {
	src, dst string      // where the array is in the payload, and where it goes
	rows     []FieldPair // the rows under it, relative to one element; A and B as in the map
	val      any
	found    bool
}

// mentionsArray is the cheap test that keeps rows without brackets, which is
// nearly every row, out of the array code altogether.
func mentionsArray(a, b string) bool {
	return strings.IndexByte(a, '[') >= 0 && strings.IndexByte(b, '[') >= 0
}

// isArrayRow reports whether p addresses an array on both sides.
func isArrayRow(p FieldPair) bool {
	_, _, aok := splitArrayPath(p.A)
	_, _, bok := splitArrayPath(p.B)
	return aok && bok
}

// addArrayRow files p under its array. It reports false for a row that does
// not address an array on both sides, which the caller then treats as an
// ordinary row.
func addArrayRow(arrays *[]*arrayHit, p FieldPair, dir Direction) bool {
	aArr, aIn, aok := splitArrayPath(p.A)
	bArr, bIn, bok := splitArrayPath(p.B)
	if !aok || !bok {
		return false
	}
	src, dst := aArr, bArr
	if dir == BtoA {
		src, dst = bArr, aArr
	}
	var ah *arrayHit
	for _, c := range *arrays {
		if c.src == src && c.dst == dst {
			ah = c
			break
		}
	}
	if ah == nil {
		ah = &arrayHit{src: src, dst: dst}
		*arrays = append(*arrays, ah)
	}
	ah.rows = append(ah.rows, FieldPair{A: aIn, B: bIn, Transform: p.Transform})
	return true
}

// checkArray records why the value at an addressed array cannot be translated.
func (r *TranslateResult) checkArray(path string, v any) {
	switch t := v.(type) {
	case nil:
		// null is how a nil list is usually sent; it crosses as null.
	case []any:
		if len(t) > maxArrayLen {
			r.refuse(pathName(path), fmt.Sprintf("has %d elements; at most %d are accepted", len(t), maxArrayLen))
			return
		}
		for i, el := range t {
			if _, ok := el.(map[string]any); !ok {
				r.refuse(elemName(path, i), "must be an object, got "+jsonType(el))
			}
		}
	default:
		r.refuse(pathName(path), "must be an array or null, got "+jsonType(v))
	}
}

// refuseStrays is the last check on a message whose result is a top-level
// array: it can only be sent bare if it is all there is, and any other field
// of the object it came from would be lost. Those fields are refused by name
// rather than dropped. The name is the sender's: a mapped one already has the
// other side's in Out, and that is not for the sender to read.
func (r *TranslateResult) refuseStrays() {
	if _, bare := r.Out[rootKey]; !bare || len(r.Out) == 1 {
		return
	}
	sort.Strings(r.beside)
	for _, name := range r.beside {
		r.refuse(name, "cannot sit beside a top-level array")
	}
}

// jsonType names the JSON type of a decoded value, never the value.
func jsonType(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "bool"
	case nil:
		return "null"
	}
	return "number"
}

// Translate renames fields in payload according to pairs and direction.
//
// It runs in two phases: every source value is extracted (and removed)
// first, then every destination is assigned. This makes swapped pairs
// within one map (x->y and y->x) safe — a single-pass rename would
// clobber. payload is mutated in place unless DropUnmapped is set.
//
// Semantics:
//   - missing source: no-op for that pair
//   - destination already exists: overwritten, recorded as a warning unless it
//     was an object without a value in it
//   - destination path crosses a non-object value: the value stays at its
//     source path as it came, warning. Only when a mapped value has taken that
//     place is it lost, with a warning that says so
//   - intermediate objects on the destination path are created as needed
//   - transform fails: the value passes untransformed with a warning; under
//     Strict its source path is also recorded in Failed
//   - a [] in a path addresses every element of an array: the rows under
//     "lines[]" ("lines[].sku") are grouped by their array. The array moves
//     from one side's name to the other's as a unit, and each element is
//     translated by the rows under it as an object of its own, with the same
//     options, so an element's unmapped fields stay in it (or go, under
//     DropUnmapped, leaving {} so no element is ever removed). null crosses as
//     null and a missing array is a no-op. An array of more than maxArrayLen
//     elements, a value that is not an array, and an element that is not an
//     object cannot be translated as mapped: Refused names them, nothing is
//     changed, and Out is the payload as it came.
//   - a path that starts with [] ("[].sku") addresses the elements of a body
//     that is itself an array. The caller wraps such a body as {rootKey: [...]}
//     and, when Out holds rootKey, sends the array alone. An object whose array
//     moves to the top level can only go out bare if the array was its only
//     field; Refused names any others, which would otherwise be lost. The
//     objects around it that the move has emptied go with it.
func Translate(payload map[string]any, pairs []FieldPair, dir Direction, opt TranslateOptions) TranslateResult {
	res := translate(payload, pairs, dir, opt, true)
	res.refuseStrays()
	return res
}

// translate is Translate. Rows are searched for arrays only when addressable
// is set: the rows under an array have had their [] taken off already, and an
// element is not searched again, which keeps a long array of small elements
// down to the rows that apply to them.
func translate(payload map[string]any, pairs []FieldPair, dir Direction, opt TranslateOptions, addressable bool) TranslateResult {
	res := TranslateResult{}

	type hit struct {
		src string
		dst string
		val any
		tr  *Transform
	}
	// An element rarely holds every field the map knows; do not size for them all.
	size := len(pairs)
	if !addressable && size > len(payload) {
		size = len(payload)
	}
	hits := make([]hit, 0, size)

	// Arrays are read and checked before anything is changed, so a refusal
	// leaves the payload as the sender wrote it. A row with a bracket on both
	// sides addresses an array; one that does not parse as such is an
	// ordinary row, as it was before arrays existed.
	var arrays []*arrayHit
	if addressable {
		for _, p := range pairs {
			if mentionsArray(p.A, p.B) {
				addArrayRow(&arrays, p, dir)
			}
		}
		for _, ah := range arrays {
			if ah.val, ah.found = getPath(payload, ah.src); ah.found {
				res.checkArray(ah.src, ah.val)
			}
		}
		if len(res.Refused) > 0 {
			res.Out = payload
			return res
		}
	}

	// Phase 1: extract.
	for _, p := range pairs {
		src, dst := p.A, p.B
		if dir == BtoA {
			src, dst = p.B, p.A
		}
		if src == "" || dst == "" {
			continue
		}
		if addressable && mentionsArray(src, dst) && isArrayRow(p) {
			continue
		}
		if v, ok := getPath(payload, src); ok {
			delPath(payload, src)
			hits = append(hits, hit{src: src, dst: dst, val: v, tr: p.Transform})
		}
	}
	bare := false
	for _, ah := range arrays {
		if ah.found {
			delPath(payload, ah.src)
			if ah.dst == rootKey {
				bare = true
				delEmptied(payload, ah.src)
			}
		}
	}

	out := payload
	if opt.DropUnmapped {
		out = map[string]any{}
	}
	if bare {
		for k := range out {
			res.beside = append(res.beside, k)
		}
		for _, h := range hits {
			res.beside = append(res.beside, h.src)
		}
		for _, ah := range arrays {
			if ah.found && ah.dst != rootKey {
				res.beside = append(res.beside, pathName(ah.src))
			}
		}
	}

	// Phase 2: transform + assign. A value whose destination is out of reach
	// goes back where it came from, but only after every other one has found its
	// place: put back at once it could take the name another row is about to
	// write, or has just written.
	type stuck struct {
		src, dst string
		val      any
	}
	var blocked []stuck
	for _, h := range hits {
		val := h.val
		if h.tr != nil {
			v, err := h.tr.apply(h.val, dir)
			if err != nil {
				// Fail-open: the untransformed value is forwarded and the
				// failure surfaces as a warning (header + logs). Rejecting
				// the whole request over one bad date is the worse default
				// for a pass-through gateway, so strict mode is opt-in per
				// account: the caller refuses whatever carries a Failed path.
				res.warn("transform " + strconv.Quote(h.dst) + ": " + err.Error())
				if opt.Strict {
					res.fail(h.src)
				}
			} else {
				val = v
			}
		}
		ok, warn := setPath(out, h.dst, val)
		if warn != "" {
			res.warn(warn)
		}
		if ok {
			res.Applied++
		} else {
			// h.val, not val: what goes back is what the sender wrote.
			blocked = append(blocked, stuck{h.src, h.dst, h.val})
		}
	}

	// Arrays move like any other value; what differs is that the elements are
	// translated once the array has somewhere to go. A blocked destination
	// restores the array untouched, so nothing is half translated.
	for _, ah := range arrays {
		if !ah.found {
			continue
		}
		ok, warn := setPath(out, ah.dst, ah.val)
		if warn != "" {
			res.warn(warn)
		}
		if !ok {
			blocked = append(blocked, stuck{ah.src, ah.dst, ah.val})
			continue
		}
		elems, _ := ah.val.([]any)
		for i, el := range elems {
			// checkArray vouched for every element being an object.
			if em, isObj := el.(map[string]any); isObj {
				er := translate(em, ah.rows, dir, opt, false)
				elems[i] = er.Out
				res.absorb(elemName(ah.src, i), er)
			}
		}
	}

	// Dropping a blocked value would silently delete a field this gateway exists
	// to pass through, so it goes back to its source path, matching the
	// transform fail-open rule: on a per-field failure the original data still
	// flows. Anything at that path by now is a mapped value, which the map
	// promised to the other side, so it wins.
	for _, b := range blocked {
		src, dst := strconv.Quote(pathName(b.src)), strconv.Quote(pathName(b.dst))
		if len(res.Blocked) < maxNotes {
			res.Blocked = append(res.Blocked, pathName(b.src))
		}
		if _, taken := getPath(out, b.src); taken {
			res.warn("value for " + dst + " lost: another field took the place of its source " + src)
			continue
		}
		if ok, _ := setPath(out, b.src, b.val); !ok {
			// The source path is blocked too (its parent was consumed by
			// another pair). Last resort: park the value under its full source
			// path as a flat key so it survives the trip.
			out[b.src] = b.val
		}
		res.warn("value for " + dst + " left at source " + src)
	}

	res.Out = out
	return res
}

// splitArrayPath splits "order.lines[].sku" at its [] into the path of the
// array ("order.lines") and the path inside each of its elements ("sku").
// A path that starts with [] ("[].sku") addresses the top-level array, whose
// name inside the engine is rootKey. validateDotPath is the strict judge of
// what an array path may look like; this reads only what a validated path
// holds, and reports false for anything that is not of that shape.
func splitArrayPath(p string) (array, inner string, ok bool) {
	i := strings.Index(p, "[]")
	if i < 0 || len(p) < i+4 || p[i+2] != '.' {
		return "", "", false
	}
	if i == 0 {
		return rootKey, p[3:], true
	}
	return p[:i], p[i+3:], true
}

// addressesRoot reports whether some row addresses the top-level array on the
// side a message comes from, which is what lets a bare array body through. A
// bare array that no row addresses is not translated, as it never was.
func addressesRoot(pairs []FieldPair, dir Direction) bool {
	for _, p := range pairs {
		src := p.A
		if dir == BtoA {
			src = p.B
		}
		if strings.HasPrefix(src, "[].") && isArrayRow(p) {
			return true
		}
	}
	return false
}

// getPath resolves a dot-path against nested map[string]any values.
func getPath(m map[string]any, path string) (any, bool) {
	// A single name is by far the commonest path and needs no splitting. It
	// matters most for a field missing from every element of a long array.
	if strings.IndexByte(path, '.') < 0 {
		v, ok := m[path]
		return v, ok
	}
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		v, ok := cur[p]
		if !ok {
			return nil, false
		}
		if i == len(parts)-1 {
			return v, true
		}
		next, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// delPath removes the value at a dot-path. Empty parent objects left
// behind are preserved deliberately: silently pruning containers the
// caller may rely on is more surprising than an empty object.
func delPath(m map[string]any, path string) {
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		if i == len(parts)-1 {
			delete(cur, p)
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
}

// delEmptied removes the objects around path that hold nothing now that the
// value at path is gone. It is for an array that moves to the top level, which
// has no room for the {} that every other move leaves behind.
func delEmptied(m map[string]any, path string) {
	for i := strings.LastIndexByte(path, '.'); i > 0; i = strings.LastIndexByte(path, '.') {
		path = path[:i]
		if v, _ := getPath(m, path); !hollow(v, false) {
			return
		}
		delPath(m, path)
	}
}

// hollow reports whether v is an object that holds nothing or, if deep is set,
// nothing but other such objects.
func hollow(v any, deep bool) bool {
	obj, isMap := v.(map[string]any)
	if !isMap {
		return false
	}
	for _, c := range obj {
		if !deep || !hollow(c, true) {
			return false
		}
	}
	return true
}

// setPath assigns val at a dot-path, creating intermediate objects.
// Returns ok=false when an intermediate segment exists but is not an
// object. A non-empty warn is returned both for that case and for a
// successful overwrite of an existing destination. An object with no value
// anywhere in it is not worth one: moving the last field out leaves it behind.
func setPath(m map[string]any, path string, val any) (ok bool, warn string) {
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		if i == len(parts)-1 {
			if was, exists := cur[p]; exists {
				if !hollow(was, true) {
					warn = "overwrote existing field " + strconv.Quote(path)
				}
			}
			cur[p] = val
			return true, warn
		}
		v, exists := cur[p]
		if !exists {
			next := map[string]any{}
			cur[p] = next
			cur = next
			continue
		}
		next, isMap := v.(map[string]any)
		if !isMap {
			return false, "cannot set " + strconv.Quote(path) + ": segment " + strconv.Quote(p) + " is not an object"
		}
		cur = next
	}
	return false, ""
}
