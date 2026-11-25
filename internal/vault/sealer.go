package vault

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Sealer seals and opens records under one subkey of the master key with
// AES-256-GCM and a random 96-bit nonce. Key.Sealer gives the graph store's
// (it satisfies store.Sealer), Key.SourcesAEAD the source registry's. The
// additional data of every record is the framed purpose label, the key ID
// and the caller's ad, so a record sealed for one purpose or key never
// opens for another, whatever ad the caller passes.
//
// A Sealer never prints: String, GoString, Format, MarshalJSON and
// MarshalText give "[hidden]", as Key does. The nil Sealer seals and opens
// nothing.
type Sealer struct {
	purpose string
	id      string
	aead    cipher.AEAD
}

// Sealer errors; they carry no key material, ad or content.
var (
	// ErrNoKey: the master key is not loaded (the zero Key, or a nil
	// Sealer).
	ErrNoKey = errors.New("the master key is not loaded")
	// ErrOpen: a record that does not open under this key, purpose and ad.
	ErrOpen = errors.New("the sealed record does not open with this key")
)

// Sealer returns the graph store's sealer: the subkey derived with the HKDF
// info "atlas graph seal v1" (A2 design 6.1). KeyID is Key.ID. It takes no
// label at call time: the subkey was derived, and the raw key cleared, at
// load.
func (k Key) Sealer() (*Sealer, error) {
	if k.m == nil {
		return nil, ErrNoKey
	}
	return &Sealer{purpose: graphLabel, id: k.m.id, aead: k.m.graph}, nil
}

// SourcesAEAD returns the source registry's sealer: the subkey derived with
// the HKDF info "atlas vault sources key v1". internal/sourcecfg seals the
// sources document and each source secret with it.
func (k Key) SourcesAEAD() (*Sealer, error) {
	if k.m == nil {
		return nil, ErrNoKey
	}
	return &Sealer{purpose: sourcesLabel, id: k.m.id, aead: k.m.sources}, nil
}

// KeyID names the master key: 16 lowercase hex digits ("" for nil).
func (s *Sealer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.id
}

// Seal encrypts plain with a fresh random 96-bit nonce, binding ad, and
// returns the nonce and the ciphertext with its tag.
func (s *Sealer) Seal(ad, plain []byte) (nonce, ciphertext []byte, err error) {
	if s == nil || s.aead == nil {
		return nil, nil, ErrNoKey
	}
	nonce = make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // never fails: crypto/rand crashes the program instead
	return nonce, s.aead.Seal(nil, nonce, plain, s.ad(ad)), nil
}

// Open reverses Seal. Any change to ad, nonce or ciphertext, another key or
// another purpose gives ErrOpen.
func (s *Sealer) Open(ad, nonce, ciphertext []byte) ([]byte, error) {
	if s == nil || s.aead == nil {
		return nil, ErrNoKey
	}
	if len(nonce) != nonceSize || len(ciphertext) < s.aead.Overhead() {
		return nil, ErrOpen
	}
	plain, err := s.aead.Open(nil, nonce, ciphertext, s.ad(ad))
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// ad frames the purpose label, the key ID and the caller's ad, each as a
// 4-byte big-endian length and its bytes, so no field can run into the next.
func (s *Sealer) ad(ad []byte) []byte {
	out := make([]byte, 0, 12+len(s.purpose)+len(s.id)+len(ad))
	for _, f := range [][]byte{[]byte(s.purpose), []byte(s.id), ad} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// String gives "[hidden]".
func (*Sealer) String() string { return hidden }

// GoString gives "[hidden]".
func (*Sealer) GoString() string { return hidden }

// Format gives "[hidden]" for every verb and flag.
func (*Sealer) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// MarshalJSON gives the JSON string "[hidden]".
func (*Sealer) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden + `"`), nil }

// MarshalText gives "[hidden]".
func (*Sealer) MarshalText() ([]byte, error) { return []byte(hidden), nil }
