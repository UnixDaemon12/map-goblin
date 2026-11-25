package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Refusal is the error for a refused document. It carries the code only and
// never input bytes.
type Refusal struct {
	Code RefusalCode
}

// Error returns "homelab/1: <code>".
func (r *Refusal) Error() string { return "homelab/1: " + string(r.Code) }

// refusals holds one shared error value per code.
var refusals = func() map[RefusalCode]*Refusal {
	m := make(map[RefusalCode]*Refusal)
	for _, c := range RefusalCodes() {
		m[c] = &Refusal{Code: c}
	}
	return m
}()

func refuse(c RefusalCode) error { return refusals[c] }

// RefusalOf returns the refusal code inside err, if it holds one.
func RefusalOf(err error) (RefusalCode, bool) {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code, true
	}
	return "", false
}

// vkind is the JSON type of a value the parser read.
type vkind uint8

const (
	vAbsent  vkind = iota // the member was not in the object
	vNull                 // null: read as absent
	vString               // s holds it
	vNumber               // n holds it (always 0 to 2^53-1)
	vBool                 // b holds it
	vObject               // an object was opened; its members are unread
	vArray                // an array was opened; its elements are unread
	vSkipped              // an object or array was read and thrown away
)

// value is one JSON value as the parser read it.
type value struct {
	k vkind
	s string
	n int64
	b bool
}

// present reports whether the member was there and not null.
func (v value) present() bool { return v.k != vAbsent && v.k != vNull }

// parser walks a document token by token over encoding/json's Decoder,
// adding the homelab/1 rules: depth cap, duplicate member refusal, integers
// only, U+FFFD refusal. The caller checks UTF-8 on the raw bytes first.
type parser struct {
	dec      *json.Decoder
	depth    int
	maxDepth int
}

func newParser(b []byte, maxDepth int) *parser {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return &parser{dec: dec, maxDepth: maxDepth}
}

// skipJSONSpace returns the index of the first byte of b that is not JSON
// white space (space, tab, line feed, carriage return), or len(b).
func skipJSONSpace(b []byte) int {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// token reads one token and applies the per-token rules.
func (p *parser) token() (json.Token, error) {
	t, err := p.dec.Token()
	if err != nil {
		return nil, refuse(RefuseNotJSON)
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{', '[':
			p.depth++
			if p.depth > p.maxDepth {
				return nil, refuse(RefuseTooDeep)
			}
		default:
			p.depth--
		}
	case string:
		if strings.ContainsRune(v, utf8.RuneError) {
			return nil, refuse(RefuseBadString)
		}
	case json.Number:
		if _, ok := parseUint53(string(v)); !ok {
			return nil, refuse(RefuseBadNumber)
		}
	}
	return t, nil
}

// open reads the next value. An object or array is left open: the caller
// reads its members or elements, or calls skipRest.
func (p *parser) open() (value, error) {
	t, err := p.token()
	if err != nil {
		return value{}, err
	}
	switch v := t.(type) {
	case json.Delim:
		if v == '{' {
			return value{k: vObject}, nil
		}
		if v == '[' {
			return value{k: vArray}, nil
		}
		return value{}, refuse(RefuseNotJSON)
	case string:
		return value{k: vString, s: v}, nil
	case json.Number:
		n, _ := parseUint53(string(v))
		return value{k: vNumber, n: n}, nil
	case bool:
		return value{k: vBool, b: v}, nil
	case nil:
		return value{k: vNull}, nil
	}
	return value{}, refuse(RefuseNotJSON)
}

// scalar reads the next value; an object or array is read through, checked
// and reported as vSkipped.
func (p *parser) scalar() (value, error) {
	v, err := p.open()
	if err != nil {
		return v, err
	}
	if v.k == vObject || v.k == vArray {
		if err := p.skipRest(v); err != nil {
			return v, err
		}
		return value{k: vSkipped}, nil
	}
	return v, nil
}

// skipValue reads and discards the next value, still applying every rule.
func (p *parser) skipValue() error {
	v, err := p.open()
	if err != nil {
		return err
	}
	return p.skipRest(v)
}

// skipUnknown reads and discards an unknown member's value and returns 1
// when it counts as unknown, 0 for null: a null member is absent, never read
// or counted (A1P-1, "Absent equals null").
func (p *parser) skipUnknown() (int, error) {
	v, err := p.open()
	if err != nil {
		return 0, err
	}
	if v.k == vNull {
		return 0, nil
	}
	return 1, p.skipRest(v)
}

// skipRest discards the rest of an opened object or array.
func (p *parser) skipRest(v value) error {
	switch v.k {
	case vObject:
		return p.members(func(string) error { return p.skipValue() })
	case vArray:
		return p.elements(p.skipValue)
	}
	return nil
}

// members reads the members of an opened object, refusing a duplicate name,
// and calls fn for each; fn must read the member's value exactly once.
func (p *parser) members(fn func(name string) error) error {
	var small [8]string
	names := small[:0]
	var seen map[string]struct{}
	for p.dec.More() {
		t, err := p.token()
		if err != nil {
			return err
		}
		name, ok := t.(string)
		if !ok {
			return refuse(RefuseNotJSON)
		}
		if seen != nil {
			if _, dup := seen[name]; dup {
				return refuse(RefuseDuplicateMember)
			}
			seen[name] = struct{}{}
		} else {
			for _, n := range names {
				if n == name {
					return refuse(RefuseDuplicateMember)
				}
			}
			if len(names) < cap(names) {
				names = append(names, name)
			} else {
				seen = make(map[string]struct{}, 2*len(names))
				for _, n := range names {
					seen[n] = struct{}{}
				}
				seen[name] = struct{}{}
			}
		}
		if err := fn(name); err != nil {
			return err
		}
	}
	return p.close('}')
}

// elements reads the elements of an opened array; fn must read one value.
func (p *parser) elements(fn func() error) error {
	for p.dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	return p.close(']')
}

func (p *parser) close(want json.Delim) error {
	t, err := p.token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return refuse(RefuseNotJSON)
	}
	return nil
}

// end checks that nothing but white space follows the top-level value.
func (p *parser) end() error {
	if _, err := p.dec.Token(); err != io.EOF {
		return refuse(RefuseNotJSON)
	}
	return nil
}

// parseUint53 reads a JSON integer with no sign, fraction, exponent or
// leading zero, from 0 to 2^53-1.
func parseUint53(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 16 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	if n > MaxInt {
		return 0, false
	}
	return n, true
}

// ErrWrongType is returned by Reader when a value has another JSON type
// than the call asked for (null included).
var ErrWrongType = errors.New("homelab/1: wrong type")

// Reader reads one JSON document under the homelab/1 encoding rules (raw
// UTF-8, exact member names, duplicate members refused, integers 0 to
// 2^53-1 only, U+FFFD refused, depth and size caps) for callers that decode
// their own shapes, such as Atlas's private files. Each call reads exactly
// one value. Errors are *Refusal or ErrWrongType and never hold input.
type Reader struct {
	p *parser
}

// NewReader checks b's size and UTF-8 and returns a Reader before the
// top-level value.
func NewReader(b []byte, maxBytes, maxDepth int) (*Reader, error) {
	if len(b) > maxBytes {
		return nil, refuse(RefuseTooLarge)
	}
	if !utf8.Valid(b) {
		return nil, refuse(RefuseNotUTF8)
	}
	return &Reader{p: newParser(b, maxDepth)}, nil
}

// Object reads an object, calling fn with each member name; fn must read
// that member's value with exactly one Reader call.
func (r *Reader) Object(fn func(name string) error) error {
	v, err := r.p.open()
	if err != nil {
		return err
	}
	if v.k != vObject {
		if err := r.p.skipRest(v); err != nil {
			return err
		}
		return ErrWrongType
	}
	return r.p.members(fn)
}

// Array reads an array, calling fn once per element; fn must read the
// element with exactly one Reader call.
func (r *Reader) Array(fn func() error) error {
	v, err := r.p.open()
	if err != nil {
		return err
	}
	if v.k != vArray {
		if err := r.p.skipRest(v); err != nil {
			return err
		}
		return ErrWrongType
	}
	return r.p.elements(fn)
}

func (r *Reader) scalar(k vkind) (value, error) {
	v, err := r.p.scalar()
	if err != nil {
		return v, err
	}
	if v.k != k {
		return v, ErrWrongType
	}
	return v, nil
}

// Str reads a string.
func (r *Reader) Str() (string, error) {
	v, err := r.scalar(vString)
	return v.s, err
}

// Int reads an integer from 0 to 2^53-1.
func (r *Reader) Int() (int64, error) {
	v, err := r.scalar(vNumber)
	return v.n, err
}

// Bool reads true or false.
func (r *Reader) Bool() (bool, error) {
	v, err := r.scalar(vBool)
	return v.b, err
}

// Time reads a time in the one form; another string is ErrBadTime.
func (r *Reader) Time() (Time, error) {
	s, err := r.Str()
	if err != nil {
		return Time{}, err
	}
	return ParseTime(s)
}

// Skip reads and discards one value of any type, still applying the rules.
func (r *Reader) Skip() error { return r.p.skipValue() }

// End checks that nothing but white space follows the top-level value.
func (r *Reader) End() error { return r.p.end() }
