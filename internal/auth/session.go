package auth

import (
	"net/netip"
	"sync"
	"time"
)

// Session is one signed-in browser.
type Session struct {
	CSRF    string
	Created time.Time
	Seen    time.Time
}

// Sessions is an in-memory store keyed by a digest of the cookie token.
type Sessions struct {
	mu       sync.Mutex
	byDigest map[string]*Session
	Idle     time.Duration
	Absolute time.Duration
	Max      int
	Now      func() time.Time
}

// NewSessions returns a store with Atlas's defaults: 7 days idle, 30 days
// absolute (wall displays should not have to sign in daily), at most 64.
func NewSessions() *Sessions {
	return &Sessions{byDigest: map[string]*Session{}, Idle: 7 * 24 * time.Hour,
		Absolute: 30 * 24 * time.Hour, Max: 64, Now: time.Now}
}

// Create starts a session and returns the cookie token (never stored).
func (s *Sessions) Create() (token string, sess Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if len(s.byDigest) >= s.Max {
		var oldestKey string
		var oldest time.Time
		for k, v := range s.byDigest {
			if oldestKey == "" || v.Seen.Before(oldest) {
				oldestKey, oldest = k, v.Seen
			}
		}
		delete(s.byDigest, oldestKey)
	}
	token = Token(32)
	now := s.Now()
	ss := &Session{CSRF: Token(32), Created: now, Seen: now}
	s.byDigest[digest(token)] = ss
	return token, *ss
}

// Get returns the live session for token and refreshes its idle timer.
func (s *Sessions) Get(token string) (Session, bool) {
	if token == "" || len(token) > 128 {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest(token)
	ss, ok := s.byDigest[k]
	if !ok {
		return Session{}, false
	}
	now := s.Now()
	if now.Sub(ss.Seen) > s.Idle || now.Sub(ss.Created) > s.Absolute {
		delete(s.byDigest, k)
		return Session{}, false
	}
	ss.Seen = now
	return *ss, true
}

// Delete ends one session.
func (s *Sessions) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byDigest, digest(token))
}

// DeleteAll ends every session (after a password change).
func (s *Sessions) DeleteAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byDigest = map[string]*Session{}
}

func (s *Sessions) sweepLocked() {
	now := s.Now()
	for k, v := range s.byDigest {
		if now.Sub(v.Seen) > s.Idle || now.Sub(v.Created) > s.Absolute {
			delete(s.byDigest, k)
		}
	}
}

// Throttle limits failed sign-ins per client address and overall.
type Throttle struct {
	mu sync.Mutex
	// fails holds, per key (LimitKey), each failure with the exact address
	// it came from, oldest first.
	fails    map[netip.Addr][]failure
	global   []time.Time
	PerAddr  int           // failures allowed per address per Window
	Global   int           // failures allowed across all addresses per Window
	Window   time.Duration // sliding window
	Now      func() time.Time
	maxAddrs int
	// known holds the keys (LimitKey) that signed in successfully in the
	// last knownFor: the global limit does not lock them out, so an attack
	// from many addresses cannot keep the admin from signing in.
	known map[netip.Addr]time.Time
	// passed holds the exact addresses (not their keys) that sent a right
	// secret through Pass in the last knownFor, likewise exempt from the
	// global limit, and judged by their own failures only (allowedLocked).
	passed map[netip.Addr]time.Time
}

// failure is one counted attempt: when, and from which exact address.
type failure struct {
	at   time.Time
	from netip.Addr
	// uncounted: not added to the overall list (BeginOwnLimit with that
	// list full), so taking it back takes nothing back there.
	uncounted bool
}

const (
	knownFor = 30 * 24 * time.Hour
	maxKnown = 64
)

// LimitKey is the address a Throttle counts addr against: IPv6 by its /64,
// since one host usually holds a whole /64. Whatever is kept per address
// beside a Throttle (a log line once per address) keys on it too.
func LimitKey(a netip.Addr) netip.Addr { return key(a) }

// key is LimitKey.
func key(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		p, err := a.Prefix(64)
		if err == nil {
			return p.Addr()
		}
	}
	return a
}

// NewThrottle returns Atlas's defaults: 5 failures per address and 50
// overall per 15 minutes.
func NewThrottle() *Throttle {
	return &Throttle{fails: map[netip.Addr][]failure{}, PerAddr: 5, Global: 50,
		Window: 15 * time.Minute, Now: time.Now, maxAddrs: 4096, known: map[netip.Addr]time.Time{}}
}

// Begin counts an attempt from addr before its secret is checked, so
// attempts that run in parallel cannot all slip under the limit: each one
// counts as a failure until Succeed, Pass or Refund takes it back. It reports
// whether addr may try now and, if not, how long to wait (a refused attempt
// is not counted).
func (t *Throttle) Begin(addr netip.Addr) (bool, time.Duration) {
	return t.begin(addr, true)
}

// BeginOwnLimit is Begin judged by addr's own limit only, not the overall
// one. It is for a secret too long to guess (first-run setup's 128-bit
// code), where the overall limit adds nothing against guessing and would
// only let wrong attempts from a few addresses keep everyone out. The
// attempt counts toward addr's own limit as Begin's does, and toward the
// overall one only while that holds fewer than Global entries: since
// nothing refuses these attempts there, the overall list would otherwise
// grow with every one of them, from as many addresses as a client has. It
// is taken back the same way as Begin's.
func (t *Throttle) BeginOwnLimit(addr netip.Addr) (bool, time.Duration) {
	return t.begin(addr, false)
}

func (t *Throttle) begin(addr netip.Addr, overall bool) (bool, time.Duration) {
	addr = addr.Unmap()
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.Now()
	if ok, wait := t.allowedLocked(addr, now, overall); !ok {
		return false, wait
	}
	t.failLocked(addr, now, overall || len(t.global) < t.Global)
	return true, 0
}

// allowedLocked drops failures older than the window and reports whether
// addr is under both limits. The first is its key's: every failure under
// the key counts, except for an exact address that passed (passed), which
// counts only its own, so others under its key (the rest of an IPv6 /64)
// cannot lock it out. The global limit does not apply to a key that signed
// in (known) or to the exact address that passed.
//
// A refused addr is told how long until both of its limits let it in, if
// nothing else is counted meanwhile and no other key or address that
// signs in or passes pushes its own out of the maxKnown kept: never less.
// A key can hold more than PerAddr failures (an address that passed adds
// its own to a neighbour's), and the overall list more than Global (exempt
// addresses still add to it), so the oldest entry running out is not
// enough. And an exemption (known, passed) runs out knownFor after it was
// earned, maybe before that wait ends, or before the retry callers name:
// they state the wait rounded up (Retry-After to whole seconds, "Try again
// in" to whole seconds or minutes), and a retry comes a little after it.
// So an exemption is judged at the end of the wait rounded up to a whole
// minute (retrySpan); one that runs out by then is dropped, and the wait is
// the one addr has without it.
//
// Without overall (BeginOwnLimit), addr is judged as if its key were known
// for good: by its key's limit alone.
func (t *Throttle) allowedLocked(addr netip.Addr, now time.Time, overall bool) (bool, time.Duration) {
	k := key(addr)
	t.global = prune(t.global, now, t.Window)
	t.fails[k] = pruneFailures(t.fails[k], now, t.Window)
	if len(t.fails[k]) == 0 {
		delete(t.fails, k)
	}
	passed, known := fresh(t.passed, addr, now), !overall || fresh(t.known, k, now)
	refused, wait := t.waitLocked(addr, now, passed, known)
	if !refused {
		return true, 0
	}
	// An exemption that runs out before the wait, rounded up to a whole
	// minute, ends: the wait from now without it, which is never shorter
	// (each exemption only leaves failures out). At most two rounds, one for
	// each exemption.
	for {
		at := now.Add(retrySpan(wait))
		p := passed && !at.After(t.passed[addr].Add(knownFor))
		kn := known && (!overall || !at.After(t.known[k].Add(knownFor)))
		if p == passed && kn == known {
			return false, wait
		}
		passed, known = p, kn
		_, w := t.waitLocked(addr, now, passed, known)
		wait = max(wait, w)
	}
}

// retrySpan is how long after now a refused address's exemptions must
// still hold to be counted: the wait rounded up to a whole minute. That is
// never less than what callers state (Retry-After rounds up to whole
// seconds, "Try again in" to whole seconds or minutes; a wait is never
// longer than Window, which Atlas leaves at 15 minutes, so never hours), and
// what is left of the minute after the stated time covers a retry that
// comes that much late.
func retrySpan(wait time.Duration) time.Duration {
	return (wait + time.Minute - 1) / time.Minute * time.Minute
}

// waitLocked reports whether addr, judged with the exemptions given, is
// refused now, and how long until both of its limits let it in if nothing
// else is counted meanwhile. A count falls below its limit when the entry
// at index count-limit, oldest first, runs out.
func (t *Throttle) waitLocked(addr netip.Addr, now time.Time, passed, known bool) (bool, time.Duration) {
	var counted []time.Time // the failures addr is judged by, oldest first
	for _, f := range t.fails[key(addr)] {
		if passed && f.from != addr {
			continue
		}
		counted = append(counted, f.at)
	}
	refused, wait := false, time.Duration(0)
	if n := len(counted); n >= t.PerAddr {
		refused, wait = true, counted[n-t.PerAddr].Add(t.Window).Sub(now)
	}
	if n := len(t.global); n >= t.Global && !known && !passed {
		refused, wait = true, max(wait, t.global[n-t.Global].Add(t.Window).Sub(now))
	}
	return refused, wait
}

// fresh reports whether m holds a, seen within knownFor; an older entry is
// dropped.
func fresh(m map[netip.Addr]time.Time, a netip.Addr, now time.Time) bool {
	seen, ok := m[a]
	if ok && now.Sub(seen) > knownFor {
		delete(m, a)
		return false
	}
	return ok
}

// failLocked records one failure from addr under its key, in bounded
// memory: at most maxAddrs keys, and under each key at most PerAddr
// failures for everyone and PerAddr for each address that passed (Begin
// refuses beyond that). With overall it is added to the overall list too;
// Begin refuses there beyond Global except for exempt addresses (at most
// maxKnown keys and maxKnown addresses, PerAddr each), and BeginOwnLimit
// adds only below Global.
func (t *Throttle) failLocked(addr netip.Addr, now time.Time, overall bool) {
	k := key(addr)
	if _, ok := t.fails[k]; !ok && len(t.fails) >= t.maxAddrs {
		for old := range t.fails { // bounded memory: drop an arbitrary entry
			delete(t.fails, old)
			break
		}
	}
	t.fails[k] = append(t.fails[k], failure{at: now, from: addr, uncounted: !overall})
	if overall {
		t.global = append(t.global, now)
	}
}

// Refund takes back one attempt counted by Begin that tested no secret,
// for example because the two new passwords did not match.
func (t *Throttle) Refund(addr netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refundLocked(addr.Unmap())
}

// refundLocked takes back the latest attempt addr has counted under its key
// (Begin counted one), and one overall unless that attempt was not counted
// there.
func (t *Throttle) refundLocked(addr netip.Addr) {
	k := key(addr)
	f := t.fails[k]
	uncounted := false
	for i := len(f) - 1; i >= 0; i-- {
		if f[i].from == addr {
			uncounted = f[i].uncounted
			t.fails[k] = append(f[:i], f[i+1:]...)
			break
		}
	}
	if len(t.fails[k]) == 0 {
		delete(t.fails, k)
	}
	if !uncounted {
		t.refundGlobalLocked()
	}
}

// Succeed clears the failures counted under addr's key, takes back the
// attempt counted by Begin, and exempts the key from the global limit.
// Sign-in uses it: a success there needs the admin password, and is rare.
func (t *Throttle) Succeed(addr netip.Addr) {
	k := key(addr)
	t.mu.Lock()
	defer t.mu.Unlock()
	addr = addr.Unmap()
	f, uncounted := t.fails[k], false
	for i := len(f) - 1; i >= 0; i-- {
		if f[i].from == addr {
			uncounted = f[i].uncounted
			break
		}
	}
	delete(t.fails, k)
	if !uncounted {
		t.refundGlobalLocked()
	}
	t.known = remember(t.known, k, t.Now())
}

// Pass takes back the attempt Begin counted for a right secret, exempts
// addr itself from the global limit, and from then on judges addr by its
// own failures only. Unlike Succeed it leaves the other failures under
// addr's key, which may be another address's (the rest of an IPv6 /64, or a
// shared NAT address): the read token, checked on every scrape, uses it, so
// a right token can never reset a neighbour's count, and a neighbour's
// wrong tokens cannot lock out an address that passed. An address shared
// by both (a NAT, or a proxy not listed as trusted) is one address: its
// failures are the neighbour's too. Failures from before a stale token was
// fixed run out with the window.
func (t *Throttle) Pass(addr netip.Addr) {
	addr = addr.Unmap()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refundLocked(addr)
	t.passed = remember(t.passed, addr, t.Now())
}

// remember marks a in m as seen now, keeping at most maxKnown entries (the
// oldest goes first), and returns m.
func remember(m map[netip.Addr]time.Time, a netip.Addr, now time.Time) map[netip.Addr]time.Time {
	if m == nil {
		m = map[netip.Addr]time.Time{}
	}
	if _, ok := m[a]; !ok && len(m) >= maxKnown {
		oldest, at := netip.Addr{}, time.Time{}
		for k, v := range m {
			if at.IsZero() || v.Before(at) {
				oldest, at = k, v
			}
		}
		delete(m, oldest)
	}
	m[a] = now
	return m
}

func (t *Throttle) refundGlobalLocked() {
	if len(t.global) > 0 {
		t.global = t.global[:len(t.global)-1]
	}
}

// prune drops the entries the window has run out on. An entry counts from
// when it was made until one window later, that instant excluded, so the
// wait allowedLocked gives ends exactly when the entry stops counting.
func prune(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= window {
		i++
	}
	return ts[i:]
}

// pruneFailures drops the failures the window has run out on, as prune.
func pruneFailures(fs []failure, now time.Time, window time.Duration) []failure {
	i := 0
	for i < len(fs) && now.Sub(fs[i].at) >= window {
		i++
	}
	return fs[i:]
}
