package proxmox

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// Token is a Proxmox API token held as a value (A2 design 6.6): the
// `user@realm!tokenid=secret` line, never printable. Its String, GoString,
// Format, MarshalJSON, MarshalText and LogValue all give "[hidden]" and
// GobEncode fails, so a Token can't reach a log line, a page, an error or
// an export by accident. The line sits behind a pointer to an unexported
// type that hides itself too, so fmt printing a Token held in an unexported
// field (where it can't call Token's methods) shows an address, never the
// bytes. The zero Token is unset.
type Token struct{ v *tokenValue }

// tokenValue holds the line behind a second pointer: printing a tokenValue
// directly gives "[hidden]", and reaching it by reflection through an
// unexported field gives an address.
type tokenValue struct{ b *[]byte }

func (tokenValue) String() string             { return hidden }
func (tokenValue) GoString() string           { return hidden }
func (tokenValue) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

const hidden = "[hidden]"

// ErrTokenValue is a token value Atlas refuses. It never carries the value.
var ErrTokenValue = errors.New("proxmox: token value refused")

// minTokenSecret is the shortest secret accepted: the scrubber never masks
// values under 8 bytes, so every typed secret is at least 16 (design 7.1).
// A Proxmox token secret is a 36-character UUID.
const minTokenSecret = 16

// NewToken builds a Token from the token ID (`user@realm!tokenid`, the
// sealed source's User) and the secret (the sealed "token" secret). It
// refuses a malformed ID, a secret under 16 bytes, and any byte outside
// printable ASCII, without echoing either part.
func NewToken(tokenID string, secret []byte) (Token, error) {
	if len(secret) < minTokenSecret || len(tokenID)+1+len(secret) > maxTokenFile {
		return Token{}, ErrTokenValue
	}
	for _, c := range secret {
		if c <= ' ' || c > '~' {
			return Token{}, ErrTokenValue
		}
	}
	line := tokenID + "=" + string(secret)
	if !validTokenLine(line) || strings.Count(tokenID, "=") != 0 {
		return Token{}, ErrTokenValue
	}
	return newToken(line), nil
}

func newToken(line string) Token {
	if line == "" {
		return Token{}
	}
	b := []byte(line)
	return Token{&tokenValue{&b}}
}

// line returns the token line, for the request about to carry it.
func (t Token) line() string {
	if t.v == nil || t.v.b == nil {
		return ""
	}
	return string(*t.v.b)
}

// IsZero reports whether the token is unset.
func (t Token) IsZero() bool { return t.line() == "" }

func (Token) String() string                  { return hidden }
func (Token) GoString() string                { return hidden }
func (Token) Format(f fmt.State, _ rune)      { _, _ = io.WriteString(f, hidden) }
func (Token) MarshalJSON() ([]byte, error)    { return []byte(`"` + hidden + `"`), nil }
func (Token) MarshalText() ([]byte, error)    { return []byte(hidden), nil }
func (t *Token) UnmarshalJSON([]byte) error   { *t = Token{}; return ErrTokenValue }
func (t *Token) UnmarshalText([]byte) error   { *t = Token{}; return ErrTokenValue }
func (Token) LogValue() slog.Value            { return slog.StringValue(hidden) }
func (Token) GobEncode() ([]byte, error)      { return nil, ErrTokenValue }
func (t Token) authorization() string         { return "PVEAPIToken=" + t.line() }
func tokenFromLine(line string) (Token, bool) { return newToken(line), validTokenLine(line) }

// validTokenLine is loadToken's shape rule: user@realm!id=secret, printable
// ASCII with no space.
func validTokenLine(t string) bool {
	at, bang, eq := strings.IndexByte(t, '@'), strings.IndexByte(t, '!'), strings.IndexByte(t, '=')
	if at < 1 || bang < at+2 || eq < bang+2 || eq == len(t)-1 {
		return false
	}
	for i := range len(t) {
		if c := t[i]; c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}
