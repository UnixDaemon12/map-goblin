package docker

import "fmt"

// Secret holds a reader credential (a bearer token, a private key) so that
// fmt can never print it, in any shape: formatted directly, through a
// pointer, embedded, or reached by reflection as an unexported or nested
// field (where fmt cannot call Format). Its only field is a pointer to a
// string: reflection prints a pointer below the top level as an address,
// and a pointer to a string even at the top level (fmt's bad-verb path
// dereferences only pointers to arrays, slices, structs and maps). The
// zero Secret is unset. JSON encodes it as {} (no exported field).
type Secret struct{ p *string }

// NewSecret copies b into a Secret; an empty b gives the unset Secret.
func NewSecret(b []byte) Secret {
	if len(b) == 0 {
		return Secret{}
	}
	s := string(b)
	return Secret{p: &s}
}

// IsSet reports whether the Secret holds a value.
func (s Secret) IsSet() bool { return s.p != nil && *s.p != "" }

// Reveal returns the value for its one use (a header, a key parser); the
// caller never formats, logs or returns it.
func (s Secret) Reveal() string {
	if s.p == nil {
		return ""
	}
	return *s.p
}

// Format prints "set" or "not set", for every verb.
func (s Secret) Format(f fmt.State, _ rune) {
	if s.IsSet() {
		_, _ = f.Write([]byte("set"))
		return
	}
	_, _ = f.Write([]byte("not set"))
}
