package sourcecfg

// Decision is what TestPlan decides for a connection test (A2 design 6.5).
type Decision int

// Decisions.
const (
	// PlanRefused: the saved secrets would go to a new address or pin, and
	// neither a new secret nor the password was given.
	PlanRefused Decision = iota
	// PlanSaved: same address and pin, nothing typed: the saved secrets, to
	// the saved address.
	PlanSaved
	// PlanTyped: the typed secrets only (none saved are sent), bound to the
	// form's address. Also a new source, or a source with no saved secret
	// for this transport, with nothing typed: an empty set.
	PlanTyped
	// PlanRebind: a new address or pin, nothing typed, password verified:
	// the saved secrets, re-bound to the form's address, then used.
	PlanRebind
)

// String names the decision for tests and logs.
func (d Decision) String() string {
	switch d {
	case PlanSaved:
		return "saved"
	case PlanTyped:
		return "typed"
	case PlanRebind:
		return "rebind"
	}
	return "refused"
}

// RetypeMessage is the sentence a refused test or save shows.
const RetypeMessage = "Type the secret again, or confirm with your password, to send it to a new address."

// TestPlan decides which secrets a connection test may send, and where
// (A2 design 6.5). saved is the saved source (nil for a new one); form is
// the validated form; typed says whether any secret field was typed;
// passwordOK says whether the admin's password was verified in this
// request.
//
//	same address and pin, nothing typed      -> PlanSaved
//	same, typed                              -> PlanTyped (nothing saved is sent)
//	different or new, typed                  -> PlanTyped
//	different, nothing typed, no password    -> PlanRefused
//	different, nothing typed, password       -> PlanRebind
//
// "Same" is the same type, transport, canonical address (lower-case host,
// explicit port, no trailing dot) and pin. A new source, or a saved one
// holding no secret this transport takes, with nothing typed, has nothing
// to send: PlanTyped with an empty set.
func TestPlan(saved *Source, form Spec, typed, passwordOK bool) Decision {
	same := saved != nil && !saved.Removed && sameTarget(saved.Spec, form)
	switch {
	case typed:
		return PlanTyped
	case same:
		return PlanSaved
	case saved == nil || saved.Removed || !holdsAny(*saved, form):
		return PlanTyped
	case passwordOK:
		return PlanRebind
	}
	return PlanRefused
}

// sameTarget: same type, transport, canonical address and pin.
func sameTarget(a, b Spec) bool {
	return a.Type == b.Type && a.Transport == b.Transport && a.Addr.Same(b.Addr) && a.Pin == b.Pin
}

// holdsAny reports whether s holds a secret the form's transport takes.
func holdsAny(s Source, form Spec) bool {
	if s.Type != form.Type {
		return false
	}
	for _, n := range secretNames(form.Type, form.Transport) {
		if s.HasSecret(n) {
			return true
		}
	}
	return false
}
