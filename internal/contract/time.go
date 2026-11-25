package contract

import (
	"errors"
	"time"
)

// ErrBadTime is returned by ParseTime for anything but the one time form.
// It never holds the input.
var ErrBadTime = errors.New("homelab/1: bad-time")

// Time bounds: 1970-01-01T00:00:00Z to 9999-12-31T23:59:59Z, so a time is a
// non-negative Unix second that fits the four-digit year of the one form.
const (
	minUnix = 0
	maxUnix = 253402300799
)

// Time is a second-precision UTC instant, written exactly as
// YYYY-MM-DDTHH:MM:SSZ (design 1.1, checklist 12). The zero value is no time
// (an absent member); 1970-01-01T00:00:00Z is a real time distinct from it.
type Time struct {
	sec int64
	set bool
}

// UnixTime returns the time sec seconds after 1970-01-01T00:00:00Z, or the
// zero Time when sec is outside the range the one form can write.
func UnixTime(sec int64) Time {
	if sec < minUnix || sec > maxUnix {
		return Time{}
	}
	return Time{sec: sec, set: true}
}

// TimeOf returns t in UTC, truncated to the whole second, or the zero Time
// when it is outside the range.
func TimeOf(t time.Time) Time { return UnixTime(t.Unix()) }

// ParseTime reads exactly YYYY-MM-DDTHH:MM:SSZ: upper-case T and Z, whole
// seconds, a real calendar date, no leap second, year 1970 or later. It
// accepts nothing else (time.Parse would also take a fraction).
func ParseTime(s string) (Time, error) {
	if len(s) != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return Time{}, ErrBadTime
	}
	num := func(i, n int) (int, bool) {
		v := 0
		for j := i; j < i+n; j++ {
			c := s[j]
			if c < '0' || c > '9' {
				return 0, false
			}
			v = v*10 + int(c-'0')
		}
		return v, true
	}
	year, ok1 := num(0, 4)
	month, ok2 := num(5, 2)
	day, ok3 := num(8, 2)
	hour, ok4 := num(11, 2)
	minute, ok5 := num(14, 2)
	sec, ok6 := num(17, 2)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return Time{}, ErrBadTime
	}
	if year < 1970 || month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		hour > 23 || minute > 59 || sec > 59 {
		return Time{}, ErrBadTime
	}
	t := time.Date(year, time.Month(month), day, hour, minute, sec, 0, time.UTC)
	return UnixTime(t.Unix()), nil
}

func daysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// MaxAheadSeconds is the most a paired provider's clock can lead the
// reader's: pairing spec 6.2 check 5 refuses a request timestamp more than
// 60 s ahead or 300 s behind, so a provider time later than the reader's
// fetch start plus 300 s cannot be right.
const MaxAheadSeconds = 300

// ClampAhead returns the time a reader uses in its decisions for a provider
// time t (`seen`, `since`, `time`, `stale_since`) read in a fetch that
// started at start on the reader's clock: t itself, or start plus
// MaxAheadSeconds when t is later than that, in which case counted is true
// (the reader's `time-ahead` diagnostic, never a drop). The reader shows t
// as received. A zero t or start is returned unchanged and never counted.
// Pin: time/ahead.json.
func ClampAhead(start, t Time) (used Time, counted bool) {
	if t.IsZero() || start.IsZero() {
		return t, false
	}
	bound := start.Add(MaxAheadSeconds)
	if bound.IsZero() || !t.After(bound) {
		return t, false
	}
	return bound, true
}

// IsZero reports whether t is no time.
func (t Time) IsZero() bool { return !t.set }

// Unix returns the Unix seconds, or 0 for the zero Time.
func (t Time) Unix() int64 { return t.sec }

// Time returns t as a time.Time in UTC (the zero time.Time for no time).
func (t Time) Time() time.Time {
	if !t.set {
		return time.Time{}
	}
	return time.Unix(t.sec, 0).UTC()
}

// Add returns t moved by sec seconds, or the zero Time when t is zero or
// the result is out of range.
func (t Time) Add(sec int64) Time {
	if !t.set {
		return Time{}
	}
	return UnixTime(t.sec + sec)
}

// Before reports whether t is earlier than u.
func (t Time) Before(u Time) bool { return t.sec < u.sec }

// After reports whether t is later than u.
func (t Time) After(u Time) bool { return t.sec > u.sec }

// String returns the one form, or "" for no time.
func (t Time) String() string {
	if !t.set {
		return ""
	}
	return t.Time().Format("2006-01-02T15:04:05Z")
}

// MarshalJSON writes the one form as a JSON string, or null for no time (so
// Canonical omits the member: absent equals null).
func (t Time) MarshalJSON() ([]byte, error) {
	if !t.set {
		return []byte("null"), nil
	}
	return []byte(`"` + t.String() + `"`), nil
}
