package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Transform converts a field's value in flight. Direction-aware: for a2b
// the value is parsed with AFormat and rendered with BFormat; b2a mirrors.
// The same transform therefore also un-converts reverse-mapped responses,
// keeping each side's vocabulary AND representation intact.
type Transform struct {
	Kind    string `json:"kind"`     // "date" is the only supported kind
	AFormat string `json:"a_format"` // representation on side A
	BFormat string `json:"b_format"` // representation on side B
}

// Named formats accepted in addition to raw Go reference layouts.
var namedLayouts = map[string]string{
	"rfc3339":     time.RFC3339,
	"rfc3339nano": time.RFC3339Nano,
	"date":        "2006-01-02",
	"datetime":    "2006-01-02 15:04:05",
	"rfc1123":     time.RFC1123,
}

// epoch formats are numeric, not layout-based.
const (
	epochSec = "unix"
	epochMS  = "unix_ms"
)

// validate reports whether the transform is usable. The rules live in
// validate.go so config-time checking and the REST layer cannot drift.
func (t *Transform) validate() error {
	if t == nil {
		return nil
	}
	var ve ValidationErrors
	validateTransform(t, "transform", &ve)
	if len(ve) > 0 {
		return ve
	}
	return nil
}

func (t *Transform) apply(v any, dir Direction) (any, error) {
	if v == nil {
		return nil, nil // no date is no date in every format
	}
	src, dst := t.AFormat, t.BFormat
	if dir == BtoA {
		src, dst = dst, src
	}
	tm, err := parseDate(v, src)
	if err != nil {
		return nil, err
	}
	return renderDate(tm, dst)
}

// layoutOf is a format as a Go layout, for all but the epochs.
func layoutOf(format string) string {
	if l, known := namedLayouts[format]; known {
		return l
	}
	return format
}

// hasOffset reports whether a layout writes the zone as an offset. The two
// fragments are in every form Go knows, from Z07 to -07:00:00. A zone written by
// name (MST) does not count: a name does not say what its offset is.
func hasOffset(layout string) bool {
	return strings.Contains(layout, "-07") || strings.Contains(layout, "Z07")
}

// hasClock reports whether a layout writes a time of day. In a Go layout these
// digits stand for nothing else: 15 or 3 is the hour, 4 the minute, 5 the second.
func hasClock(layout string) bool {
	return strings.ContainsAny(layout, "345")
}

// offsetFits reports whether layout, which has an offset, can hold the one of tm.
// Whole hours fit in every form.
func offsetFits(tm time.Time, layout string) bool {
	_, want := tm.Zone()
	if want%3600 == 0 {
		return true
	}
	back, err := time.ParseInLocation(layout, tm.Format(layout), time.UTC)
	if err != nil {
		return false
	}
	_, got := back.Zone()
	return got == want
}

func parseDate(v any, format string) (time.Time, error) {
	switch format {
	case epochSec, epochMS:
		n, err := toInt64(v)
		if err != nil {
			return time.Time{}, fmt.Errorf("cannot read %v as %s epoch: %w", v, format, err)
		}
		if format == epochMS {
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	s, ok := v.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("expected string for layout %q, got %T", format, v)
	}
	layout := layoutOf(format)
	// time.Parse would look a zone's name up in the zone of this host, and the
	// same message would mean one thing here and another there.
	tm, err := time.ParseInLocation(layout, s, time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("cannot parse %q as %q", s, format)
	}
	// Go takes the time beside any other name for UTC, be it EST or GMT+3.
	if zone, _ := tm.Zone(); !hasOffset(layout) && zone != "UTC" && zone != "GMT" {
		return time.Time{}, fmt.Errorf("cannot tell the offset of the zone %q in %q; of names, only UTC and GMT are read", zone, s)
	}
	return tm, nil
}

func renderDate(tm time.Time, format string) (any, error) {
	layout := layoutOf(format)
	epoch := format == epochSec || format == epochMS
	// Whoever reads a time without an offset has to assume one, and here that is
	// UTC: parseDate does it too, so what goes out this way comes back as the
	// same instant. UTC is also the one zone whose name parseDate believes. A
	// date alone is a calendar day, and stays the sender's.
	//
	// A time read with an offset has no zone name, and Go would write the offset
	// in its place, which nothing reads back. And an offset the layout has no room
	// for (+05:30 as -07) would arrive as another one. UTC fits everywhere.
	if !epoch && (strings.Contains(layout, "MST") || hasClock(layout) && (!hasOffset(layout) || !offsetFits(tm, layout))) {
		tm = tm.UTC()
	}
	// Milliseconds sent as seconds land in the year 56000. No layout can write
	// such a year so that it can be read back, and nobody means it.
	if y := tm.Year(); y < 1 || y > 9999 {
		return nil, fmt.Errorf("the year %d is not between 1 and 9999; is the unit right (seconds or milliseconds)?", y)
	}
	switch format {
	case epochSec:
		return json.Number(strconv.FormatInt(tm.Unix(), 10)), nil
	case epochMS:
		return json.Number(strconv.FormatInt(tm.UnixMilli(), 10)), nil
	}
	return tm.Format(layout), nil
}

// toInt64 accepts the shapes an epoch can arrive in over JSON.
func toInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return n.Int64()
	case string:
		return strconv.ParseInt(strings.TrimSpace(n), 10, 64)
	case float64:
		return int64(n), nil
	case int64:
		return n, nil
	}
	return 0, fmt.Errorf("unsupported type %T", v)
}
