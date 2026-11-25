// Package leakcheck is a test helper for the Docker readers: it formats a
// value that holds a secret in every shape fmt can meet it (value, pointer,
// embedded, unexported field, pointer field, nested struct, slice, map,
// interface) with every verb, through fmt, errors and a log.Logger, and
// fails the test when any rendering of the secret appears. Only tests
// import it.
package leakcheck

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
)

// Verbs are the verbs every shape is formatted with: the general and
// string verbs, the pointer verb, and the numeric verbs whose bad-verb
// path (%!p(string=...)) prints the operand.
var Verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p", "%c", "%o", "%b", "%U", "%e", "%t"}

type field[T any] struct{ v T }
type ptrField[T any] struct{ p *T }
type nested[T any] struct {
	n  int
	in field[T]
}
type exported[T any] struct{ V T }
type iface struct{ i any }

// Shapes returns v in every generic shape, plus extra named shapes (an
// embedding, which a type parameter cannot express, is passed by the
// caller).
func Shapes[T any](v T, extra map[string]any) map[string]any {
	p := &v
	m := map[string]any{
		"value":              v,
		"pointer":            p,
		"unexported field":   field[T]{v},
		"&unexported field":  &field[T]{v},
		"unexported pointer": ptrField[T]{p},
		"nested":             nested[T]{1, field[T]{v}},
		"&nested":            &nested[T]{1, field[T]{v}},
		"exported field":     exported[T]{v},
		"slice":              []T{v},
		"pointer slice":      []*T{p},
		"map":                map[string]T{"k": v},
		"interface field":    iface{v},
		"interface pointer":  iface{p},
		"array":              [1]T{v},
	}
	for k, e := range extra {
		m[k] = e
	}
	return m
}

// renderings returns forms of secret that must never appear.
func renderings(secret []byte) []string {
	n := min(len(secret), 12)
	head := secret[:n]
	return []string{
		string(head),
		hex.EncodeToString(head),
		strings.ToUpper(hex.EncodeToString(head)),
		strings.Trim(fmt.Sprint(head[:min(n, 6)]), "[]"),
		fmt.Sprintf("%q", head)[1:n],
	}
}

// Check formats every shape with every verb, directly, inside an error
// (fmt.Errorf with %v and %w through errors.Join) and through a
// log.Logger, and fails t when a rendering of secret appears.
func Check(t testing.TB, secret []byte, shapes map[string]any) {
	t.Helper()
	if len(secret) < 8 {
		t.Fatal("leakcheck: secret too short to search for")
	}
	bad := renderings(secret)
	var lb bytes.Buffer
	lg := log.New(&lb, "", 0)
	for name, v := range shapes {
		for _, verb := range Verbs {
			outs := []string{
				fmt.Sprintf(verb, v),
				fmt.Errorf("wrapped: "+verb, v).Error(),
				errors.Join(fmt.Errorf("w: %w", fmt.Errorf(verb, v))).Error(),
			}
			lb.Reset()
			lg.Printf(verb, v)
			outs = append(outs, lb.String())
			for _, s := range outs {
				for _, b := range bad {
					if strings.Contains(s, b) {
						t.Errorf("%s with %s shows the secret: %s", name, verb, s)
					}
				}
			}
		}
		for _, s := range []string{fmt.Sprint(v), fmt.Sprintln(v)} {
			for _, b := range bad {
				if strings.Contains(s, b) {
					t.Errorf("%s with Sprint shows the secret: %s", name, s)
				}
			}
		}
	}
}
