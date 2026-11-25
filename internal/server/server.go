// Package server is Atlas's web UI and machine endpoints.
//
//	/            overview          (signed in)
//	/inventory   inventory         (signed in)
//	/impact      impact            (signed in)
//	/map         map               (signed in)
//	/map/example.svg  the offline example map as a share-safe SVG download (signed in)
//	/changes     changes           (signed in)
//	/sources     the sources and how each read went (signed in)
//	/sources/new add a source: type, form, setup help (signed in)
//	/source      one source: status, coverage, codes, settings (signed in)
//	/sources/test      POST: a connection test, or read a fingerprint (signed in; 64 KiB body)
//	/sources/save      POST: add or change a source (signed in; 64 KiB body)
//	/sources/ssh-key   POST: a new SSH key (signed in, password)
//	/sources/enable    POST: pause or resume (signed in)
//	/sources/read-now  POST: read now, once a minute (signed in)
//	/sources/retry     POST: unpark after a fix (signed in)
//	/sources/identity  POST: same or different machine (signed in, password)
//	/sources/remove    POST: remove a source (signed in, password)
//	/needs       the Needs-you board (signed in)
//	/needs/acknowledge   POST: acknowledge an item (signed in)
//	/needs/accept-clock  POST: accept a forward clock jump (signed in, password)
//	/needs/merge         POST: yes, a merge suggestion is one machine (signed in)
//	/needs/keep-apart    POST: no, keep a merge suggestion apart (signed in)
//	/needs/runs-on       POST: the Proxmox guest a Docker engine runs on (signed in)
//	/needs/accept-drop   POST: accept a source scope that reads less (signed in)
//	/account     password, sign out (signed in)
//	/account/password  POST: change the password (signed in)
//	/login, /logout
//	/setup       first-run setup, until an admin exists; then unknown
//	/healthz     liveness, no data, no sign-in
//	/metrics     Prometheus text   (bearer read token)
//
// Security model (SECURITY.md): one admin password; sessions only over
// HTTPS, or over plain HTTP when explicitly allowed or on localhost; every
// state-changing request is a POST with a CSRF or form token and a
// same-origin check, both enforced in guard; strict Content-Security-Policy
// with no scripts at all; /metrics is off unless a read token is configured,
// and the token is accepted only where sessions are. Routing is exact:
// anything that is not a declared method and path gets one 404, whatever it
// is.
package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/UnixDaemon12/atlas/internal/auth"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

//go:embed web
var webFS embed.FS

// Config is the server's settings; see cmd/atlas serve for the variables.
type Config struct {
	DataDir string
	// SetupCodeFile is where the one-time setup code is kept while no admin
	// exists; empty means SetupCodePath(DataDir).
	SetupCodeFile  string
	ReadToken      string // empty disables bearer access to /metrics
	AllowHTTP      bool   // allow sign-in, and the read token, over plain HTTP from any address
	TrustedProxies []netip.Prefix
	Lockdown       bool // disables security-sensitive UI actions (password change)
	// SessionIdle and SessionMaxAge are how long a session lasts unused and
	// in all. A zero maximum age is DefaultSessionMaxAge (30 days); a zero
	// idle time is DefaultSessionIdle (7 days), or the maximum age when that
	// is shorter. New refuses values outside the bounds (SessionLifetimes).
	SessionIdle   time.Duration
	SessionMaxAge time.Duration
	Version       string
	// LogRequests logs every request (method, route, status, time,
	// client) at the trace level. The route is the matched route-table path
	// or "(unmatched)", never the path the client sent, and never the query.
	LogRequests bool
}

// Deps are the server's collaborators, injectable for tests.
type Deps struct {
	Logf func(level, format string, args ...any)
	// Sources is the source registry; nil without a master key: the
	// Sources pages say so and every source POST is refused.
	Sources SourceAdmin
	// Collector is the collector; nil when it was not built.
	Collector Collector
	// Store is the graph store; nil when none is open, and then every
	// count on the Inventory and Map pages is unknown.
	Store GraphStore
	// RegisterSecret adds a value to the log scrubber. The pages register
	// every typed secret before it is used, and every saved secret after a
	// save (collect.RegisterSecrets), before the collector reads again.
	RegisterSecret func(string)
	// HoldsSecret reports whether a value holds a secret the scrubber
	// knows. A form echo blanks such a value (a saved or earlier typed
	// secret pasted into a settings field). Nil: none is known.
	HoldsSecret func(string) bool
	// Test runs one connection test: one read of src with sec, under ctx.
	Test func(ctx context.Context, src sourcecfg.Source, sec sourcecfg.Secrets) TestResult
	// Probe reads the TLS fingerprint or SSH host key the address in sp
	// offers, sending no secret.
	Probe func(ctx context.Context, sp sourcecfg.Spec) (ProbeResult, error)
	// Metrics writes the collector's metrics after Atlas's own on /metrics.
	Metrics func(io.Writer)
}

// Server is the HTTP handler.
type Server struct {
	cfg      Config
	deps     Deps
	sessions *auth.Sessions
	throttle *auth.Throttle // sign-in, the setup code, the current password
	// bearerThrottle counts wrong read tokens on its own, so a scraper with
	// a stale token cannot lock anyone out of sign-in.
	bearerThrottle *auth.Throttle
	pages          map[string]*template.Template
	now            func() time.Time // the setup code's clock; tests set it

	mu          sync.Mutex // guards hash, hasHash, setupToken, setupIssued, writeFailing, hashFile, unreadable, badFile
	hash        auth.Hash
	hasHash     bool
	setupToken  string    // the one-time setup code; "" once setup has closed
	setupIssued time.Time // when the current setup code was written to its file; zero until it is
	// writeFailing is set while writing the setup code file fails, so the
	// failure is logged once, and its end once.
	writeFailing bool
	hashFile     os.FileInfo // admin.json as last loaded, to notice `atlas passwd`
	unreadable   bool        // admin.json exists, but its current version does not load
	badFile      os.FileInfo // the version that last failed to load (logged once)

	// typedMu guards freeTyped: the digests of valid secrets registered by
	// connection tests without the password (maxFreeTyped).
	typedMu   sync.Mutex
	freeTyped map[[32]byte]bool

	proxyMu   sync.Mutex
	untrusted map[netip.Addr]bool // untrusted proxies already named in the log
	// noForwardedFor is set once a listed proxy's request without
	// X-Forwarded-For has been logged (once per run).
	noForwardedFor atomic.Bool
	// localSignIn is set once a sign-in over plain HTTP that only local
	// allowed has been logged (once per run, SR-1).
	localSignIn atomic.Bool

	warnMu       sync.Mutex
	bearerWarned map[netip.Addr]time.Time // when a wrong read token from an address (auth.LimitKey) was last logged
	// The wrong setup code lines (warnWrongSetupCode): when the current
	// minute began, the lines logged in it and those left out.
	setupWarnStart            time.Time
	setupWarned, setupDropped int

	// acks are the Needs-you items acknowledged in this run.
	acks acks

	// Tests only: runs after a secret is checked (for setup: the code
	// checked and the new password hashed) and before anything is saved or
	// a session made.
	afterVerify func()
	// Tests only: hashes a new admin password (setup, password change)
	// in place of auth.NewHash, at a work factor Hash.Verify still accepts,
	// so that tests run under -race in reasonable time. Nil, as New leaves
	// it, means auth.NewHash.
	newHash func(pw string) (auth.Hash, error)
}

// hashPassword hashes a new admin password: auth.NewHash unless a test
// set newHash.
func (s *Server) hashPassword(pw string) (auth.Hash, error) {
	if s.newHash != nil {
		return s.newHash(pw)
	}
	return auth.NewHash(pw)
}

// adminState is what admin.json says right now.
type adminState int

const (
	// adminNone: no password yet, and first-run setup is open.
	adminNone adminState = iota
	// adminSet: a password is set; setup is closed for good.
	adminSet
	// adminUnavailable: admin.json exists but cannot be loaded (or setup
	// closed without a password). Sign-in and setup are both refused.
	adminUnavailable
)

// SetupCodeName is the setup code file's name in the data folder.
const SetupCodeName = "setup-code"

// SetupCodePath is where the setup code is kept for a data folder (unless
// Config.SetupCodeFile says otherwise). `atlas setup-code` reads it.
func SetupCodePath(dataDir string) string { return filepath.Join(dataDir, SetupCodeName) }

// writeAtomic writes the setup code file: auth.WriteFileAtomic, a temporary
// file created 0600 in the same folder and then renamed. A test watches it.
var writeAtomic = auth.WriteFileAtomic

// SetupCodeLifetime is how long a setup code works after it was written.
// Then a new one replaces it. A constant, not a setting.
const SetupCodeLifetime = 60 * time.Minute

// Session lifetimes: the defaults, and the bounds New accepts.
const (
	DefaultSessionIdle   = 7 * 24 * time.Hour
	DefaultSessionMaxAge = 30 * 24 * time.Hour
	MinSessionIdle       = 5 * time.Minute
	MaxSessionIdle       = 30 * 24 * time.Hour
	MinSessionMaxAge     = time.Hour
	MaxSessionMaxAge     = 90 * 24 * time.Hour
)

// SessionLifetimes puts the defaults in place of zero values and checks the
// bounds: idle 5m to 30d, maximum age 1h to 90d, and the maximum age at
// least the idle time. The errors name ATLAS_SESSION_IDLE and
// ATLAS_SESSION_MAX_AGE.
func SessionLifetimes(idle, maxAge time.Duration) (time.Duration, time.Duration, error) {
	if maxAge == 0 {
		maxAge = DefaultSessionMaxAge
	}
	if idle == 0 {
		// Unset, the idle time is 7d or the maximum age if that is shorter,
		// so setting only a short maximum age works.
		idle = min(DefaultSessionIdle, maxAge)
	}
	switch {
	case maxAge < MinSessionMaxAge || maxAge > MaxSessionMaxAge:
		return 0, 0, fmt.Errorf("ATLAS_SESSION_MAX_AGE must be from 1h to 90d, not %s", days(maxAge))
	case idle < MinSessionIdle || idle > MaxSessionIdle:
		return 0, 0, fmt.Errorf("ATLAS_SESSION_IDLE must be from 5m to 30d, not %s", days(idle))
	case maxAge < idle:
		return 0, 0, fmt.Errorf("ATLAS_SESSION_MAX_AGE (%s) must be at least ATLAS_SESSION_IDLE (%s)", days(maxAge), days(idle))
	}
	return idle, maxAge, nil
}

// days writes a whole number of days as "7d", anything else as Go does.
func days(d time.Duration) string {
	const day = 24 * time.Hour
	if d > 0 && d%day == 0 {
		return strconv.FormatInt(int64(d/day), 10) + "d"
	}
	return d.String()
}

// New loads the admin hash and parses the templates. With no admin yet it
// writes a one-time setup code to its file (Config.SetupCodeFile); with one,
// it removes a setup code file left from an earlier run.
func New(cfg Config, deps Deps) (*Server, error) {
	if deps.Logf == nil {
		deps.Logf = func(string, string, ...any) {}
	}
	idle, maxAge, err := SessionLifetimes(cfg.SessionIdle, cfg.SessionMaxAge)
	if err != nil {
		return nil, err
	}
	if cfg.SetupCodeFile == "" {
		cfg.SetupCodeFile = SetupCodePath(cfg.DataDir)
	}
	s := &Server{cfg: cfg, deps: deps, sessions: auth.NewSessions(), throttle: auth.NewThrottle(),
		bearerThrottle: auth.NewThrottle(), now: time.Now}
	s.sessions.Idle, s.sessions.Absolute = idle, maxAge
	if err := checkRoutes(s.routeTable()); err != nil {
		return nil, err
	}
	if err := s.parse(); err != nil {
		return nil, err
	}
	h, ok, err := auth.LoadHash(cfg.DataDir)
	if err != nil || ok {
		// A password file exists, loadable or not: setup is closed, and an
		// old code must not stay readable.
		s.removeSetupCodeFile()
		if err != nil {
			return nil, err
		}
	}
	s.hash, s.hasHash = h, ok
	if !ok {
		s.mu.Lock()
		err := s.issueSetupCodeLocked()
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// issueSetupCodeLocked makes a new one-time setup code (16 random bytes)
// and writes it to its file: mode 0600, one line, through a temporary file
// in the same folder and a rename. The code itself is never logged. The old
// code stops working even when the new one cannot be written; then the
// sweep tries again (keepSetupCodeFileLocked), once a minute, never a
// request.
func (s *Server) issueSetupCodeLocked() error {
	s.setupToken, s.setupIssued = auth.Token(16), time.Time{}
	if err := os.MkdirAll(filepath.Dir(s.cfg.SetupCodeFile), 0o700); err != nil {
		return fmt.Errorf("cannot create the folder for the setup code file %s", s.cfg.SetupCodeFile)
	}
	return s.writeSetupCodeLocked()
}

// writeSetupCodeLocked writes the current code to its file (writeAtomic).
// The code's 60 minutes start with its first write.
func (s *Server) writeSetupCodeLocked() error {
	if err := writeAtomic(s.cfg.SetupCodeFile, []byte(s.setupToken+"\n")); err != nil {
		return fmt.Errorf("cannot write the setup code file %s (%v)", s.cfg.SetupCodeFile, err)
	}
	if s.setupIssued.IsZero() {
		s.setupIssued = s.now()
	}
	return nil
}

// noteWriteLocked logs the outcome of a write of the setup code file once
// per change: the first failure at error, and the first success after
// failures at info. It reports whether the write worked.
func (s *Server) noteWriteLocked(err error) bool {
	if err != nil {
		if !s.writeFailing {
			s.writeFailing = true
			s.deps.Logf("error", "%v; setup cannot finish until it is written. Atlas tries again every minute and logs when it works", err)
		}
		return false
	}
	if s.writeFailing {
		s.writeFailing = false
		s.deps.Logf("info", "the setup code file %s can be written again", s.cfg.SetupCodeFile)
	}
	return true
}

// maxSetupCodeFile is the most of the setup code file read back: one code
// and a line break.
const maxSetupCodeFile = 256

// fileHoldsCodeLocked reports whether the setup code file is a plain file
// that holds this process's current code, and whether it is missing.
func (s *Server) fileHoldsCodeLocked() (holds, missing bool) {
	b, err := readSetupCodeFile(s.cfg.SetupCodeFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	return err == nil && auth.Equal(string(b), s.setupToken+"\n"), false
}

// errNotPlain is a setup code file that is not a regular file of at most
// maxSetupCodeFile bytes.
var errNotPlain = errors.New("not a plain setup code file")

// readSetupCodeFile reads the setup code file as `atlas setup-code` does: it
// is opened without following a link (Atlas writes a plain file there, so a
// link is never its own) and without blocking, and read only when the open
// file is a regular file of at most maxSetupCodeFile bytes. A FIFO or a
// device put there, at any moment, therefore never blocks the lock every
// request needs.
func readSetupCodeFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxSetupCodeFile {
		return nil, errNotPlain
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSetupCodeFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSetupCodeFile {
		return nil, errNotPlain
	}
	return b, nil
}

// keepSetupCodeFileLocked writes the current code to its file while setup
// is open when the file does not hold it: a write of a new code failed, or a
// second Atlas on this data folder wrote its own code there or removed the
// file as it stopped. Sweep runs it, once a minute. Only the path is
// logged.
func (s *Server) keepSetupCodeFileLocked() {
	if s.setupToken == "" {
		return
	}
	holds, missing := s.fileHoldsCodeLocked()
	if holds {
		return
	}
	unwritten := s.setupIssued.IsZero()
	if !s.noteWriteLocked(s.writeSetupCodeLocked()) {
		return
	}
	switch {
	case unwritten:
		s.deps.Logf("info", "a new setup code was written to %s", s.cfg.SetupCodeFile)
	case missing:
		s.deps.Logf("info", "the setup code file %s was missing; Atlas wrote its current code there again", s.cfg.SetupCodeFile)
	default:
		s.deps.Logf("warn", "the setup code file %s held another code, most likely written by a second Atlas that uses the same data folder; Atlas wrote its own code there again. Run one Atlas per data folder", s.cfg.SetupCodeFile)
	}
}

// expireSetupCodeLocked replaces the setup code once it is
// SetupCodeLifetime old. It runs on every look at the admin state (every
// setup request among them) and in Sweep. A new code that could not be
// written is not replaced again here: the sweep keeps trying to write it
// (keepSetupCodeFileLocked), so a request never causes more than the one
// write at expiry.
func (s *Server) expireSetupCodeLocked() {
	if s.setupToken == "" || s.setupIssued.IsZero() || s.now().Sub(s.setupIssued) < SetupCodeLifetime {
		return
	}
	if s.noteWriteLocked(s.issueSetupCodeLocked()) {
		s.deps.Logf("info", "a new setup code was written to %s", s.cfg.SetupCodeFile)
	}
}

// closeSetupLocked ends setup for good, as a password file exists: the code
// stops working and its file is removed, whichever Atlas wrote it, since no
// setup code may work once a password file exists.
func (s *Server) closeSetupLocked() {
	if s.setupToken != "" {
		s.setupToken = ""
		s.removeSetupCodeFile()
	}
}

// removeSetupCodeFile removes the setup code file; a missing one is fine.
func (s *Server) removeSetupCodeFile() {
	if err := os.Remove(s.cfg.SetupCodeFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.deps.Logf("warn", "cannot remove the setup code file %s (%v); setup is closed, so the code in it no longer works", s.cfg.SetupCodeFile, err)
	}
}

// SetupCodeFile is the file that holds the one-time setup code while setup
// is open, and "" once it has closed. The code itself is never handed out.
func (s *Server) SetupCodeFile() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setupToken == "" {
		return ""
	}
	return s.cfg.SetupCodeFile
}

// Sweep runs the checks that should not wait for a request: it notices a
// password set with `atlas passwd` (closing setup and removing the code
// file), replaces an expired setup code, so the file never holds a dead
// code for long, and writes the code back to a file that went missing or
// holds another code.
func (s *Server) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadHashLocked()
	s.keepSetupCodeFileLocked()
}

// SweepEvery runs Sweep every interval until ctx ends.
func (s *Server) SweepEvery(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}

// Close ends setup in this process if it is still open: the code dies with
// the process, and the next start writes a new one. It removes the setup
// code file only while the file holds this process's own code, so an Atlas
// that stops after another one started on the same data folder (an
// overlapping restart) leaves that one's file. Call it once the HTTP server
// has stopped.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setupToken == "" {
		return
	}
	if holds, _ := s.fileHoldsCodeLocked(); holds {
		s.removeSetupCodeFile()
	}
	s.setupToken = ""
}

// currentHash re-reads the password file, so a change made with
// `atlas passwd` applies at the next sign-in without a restart, including
// one made before the first browser setup: once a password file exists, the
// one-time setup code stops working. The file is read under the lock, so a
// read that started before a password change can never put the old hash
// back.
func (s *Server) currentHash() (auth.Hash, adminState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.reloadHashLocked()
	return s.hash, st
}

// stateLocked is the admin state as last read.
func (s *Server) stateLocked() adminState {
	switch {
	case s.unreadable:
		return adminUnavailable
	case s.hasHash:
		return adminSet
	case s.setupToken != "":
		return adminNone
	}
	return adminUnavailable
}

// sameVersion reports whether two looks at admin.json saw the same file:
// the same file, size and time.
func sameVersion(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

// reloadHashLocked reads admin.json again when it changed (another file,
// size or time), so one stat per request is the usual cost. A password set
// outside this process (`atlas passwd`) signs every browser out, as a
// change on the Account page does.
//
// It fails closed: a password file that exists but does not load (Atlas may
// not read it, it is damaged, or it is a link to nowhere) closes setup for
// good and refuses sign-in, even with the password held in memory, because
// that file is most likely a reset that must not leave the old password
// working. Removing the file while Atlas runs keeps the last password until
// a restart.
func (s *Server) reloadHashLocked() adminState {
	path := auth.HashPath(s.cfg.DataDir)
	fi, err := os.Stat(path)
	if err != nil {
		if _, lerr := os.Lstat(path); errors.Is(err, fs.ErrNotExist) && errors.Is(lerr, fs.ErrNotExist) {
			s.unreadable = false
			s.expireSetupCodeLocked()
			return s.stateLocked()
		}
		s.markUnreadableLocked(nil, err)
		return adminUnavailable
	}
	if prev := s.hashFile; prev != nil && sameVersion(prev, fi) {
		s.unreadable = false
		return s.stateLocked()
	}
	// A version that did not load is tried again on every request, so a
	// fix by chmod or chown (which keeps the file's time) is noticed; it is
	// logged once.
	h, ok, err := auth.LoadHash(s.cfg.DataDir)
	if err != nil || !ok {
		if err == nil {
			err = errors.New("it disappeared while being read")
		}
		s.markUnreadableLocked(fi, err)
		return adminUnavailable
	}
	s.hashFile, s.badFile, s.unreadable = fi, nil, false
	if s.hasHash && h != s.hash {
		s.sessions.DeleteAll()
		s.deps.Logf("info", "the admin password was changed outside the web page; every browser must sign in again")
	}
	s.hash, s.hasHash = h, true
	s.closeSetupLocked()
	return adminSet
}

// markUnreadableLocked records that admin.json exists but does not load:
// setup closes for good, every session ends, and the log says so once per
// version of the file.
func (s *Server) markUnreadableLocked(fi os.FileInfo, err error) {
	var first bool
	if fi == nil {
		first = !s.unreadable || s.badFile != nil
	} else {
		first = !s.unreadable || s.badFile == nil || !sameVersion(s.badFile, fi)
	}
	s.unreadable, s.badFile = true, fi
	s.closeSetupLocked()
	if first {
		s.sessions.DeleteAll()
		s.deps.Logf("error", "the admin password file %s exists but does not load (%v); sign-in and setup are refused until it is fixed: give it to Atlas's user with mode 0600, or set the password again with atlas passwd as that user", auth.HashPath(s.cfg.DataDir), err)
	}
}

// pageNames are the templates, each parsed with layout.html.
var pageNames = []string{"login", "setup", "account", "overview", "inventory", "impact", "map", "changes",
	"sources", "source", "source-new", "needs"}

// templateFuncs are the functions templates may call.
var templateFuncs = template.FuncMap{
	// formCtx hands a source form and the page's CSRF token to the
	// sourceform and setuphelp templates.
	"formCtx": func(csrf string, form any) map[string]any { return map[string]any{"CSRF": csrf, "Form": form} },
}

func (s *Server) parse() error {
	s.pages = map[string]*template.Template{}
	for _, page := range pageNames {
		t, err := template.New("layout.html").Funcs(templateFuncs).ParseFS(webFS, "web/layout.html", "web/parts.html", "web/"+page+".html")
		if err != nil {
			return fmt.Errorf("template %s: %w", page, err)
		}
		s.pages[page] = t
	}
	return nil
}

// Access says who may reach a route. Every route declares it where it is
// registered (routeTable), and TestRouteAccess pins exactly which routes are
// public, so a new route cannot be open by accident.
type Access int

const (
	// Public: anyone. Only sign-in, first-run setup, the stylesheet and
	// icon, and the health probe, none of which says anything about the
	// homelab (SECURITY.md gives each one's reason).
	Public Access = iota
	// Token: the read token only (Prometheus, Uptime Goblin). Off without one.
	Token
	// Admin: a signed-in session; a POST also needs its CSRF token.
	Admin
)

// Route is one registered route and who may reach it. Pattern is a method
// and an exact path: "GET /inventory". A GET route also answers HEAD.
type Route struct {
	Pattern string
	Access  Access
}

type routeEntry struct {
	Route
	open  http.HandlerFunc                                 // Public, Token
	admin func(http.ResponseWriter, *http.Request, viewer) // Admin
	// gone, when set and true, makes the route an unknown path for now:
	// notFound before any other check (first-run setup once it has closed).
	gone func() bool
	// maxBody is the route's body cap; 0 is maxBody. Only the source save
	// raises it, for pasted PEM certificates and keys (A2 design 11).
	maxBody int64
}

func (s *Server) routeTable() []routeEntry {
	open := func(p string, a Access, h http.HandlerFunc) routeEntry {
		return routeEntry{Route: Route{p, a}, open: h}
	}
	admin := func(p string, h func(http.ResponseWriter, *http.Request, viewer)) routeEntry {
		return routeEntry{Route: Route{p, Admin}, admin: h}
	}
	setup := func(e routeEntry) routeEntry {
		e.gone = s.setupClosed
		return e
	}
	return []routeEntry{
		open("GET /static/style.css", Public, staticFile("style.css", "text/css; charset=utf-8")),
		open("GET /static/icon.svg", Public, staticFile("icon.svg", "image/svg+xml")),
		open("GET /healthz", Public, s.healthz),
		open("GET /login", Public, s.loginPage),
		open("POST /login", Public, s.loginPost),
		setup(open("GET /setup", Public, s.setupPage)),
		setup(open("POST /setup", Public, s.setupPost)),
		open("GET /metrics", Token, s.metrics),
		admin("POST /logout", s.logoutPost),
		admin("GET /", s.emptyPage("overview", "Overview")),
		admin("GET /inventory", s.inventoryPage),
		admin("GET /impact", s.emptyPage("impact", "Impact")),
		admin("GET /map", s.mapPage),
		admin("GET /map/example.svg", s.mapExampleSVG),
		admin("GET /changes", s.emptyPage("changes", "Changes")),
		admin("GET /account", s.accountPage),
		admin("POST /account/password", s.passwordPost),
		admin("GET /sources", s.sourcesPage),
		admin("GET /sources/new", s.sourceNewPage),
		admin("GET /source", s.sourcePage),
		bigBody(admin("POST /sources/test", s.sourceTestPost), maxSaveBody), // the same form as save
		bigBody(admin("POST /sources/save", s.sourceSavePost), maxSaveBody),
		admin("POST /sources/ssh-key", s.sourceSSHKeyPost),
		admin("POST /sources/enable", s.sourceEnablePost),
		admin("POST /sources/read-now", s.sourceReadNowPost),
		admin("POST /sources/retry", s.sourceRetryPost),
		admin("POST /sources/identity", s.sourceIdentityPost),
		admin("POST /sources/remove", s.sourceRemovePost),
		admin("GET /needs", s.needsPage),
		admin("POST /needs/acknowledge", s.needsAckPost),
		admin("POST /needs/accept-clock", s.acceptClockPost),
		admin("POST /needs/merge", s.decisionPost(true)),
		admin("POST /needs/keep-apart", s.decisionPost(false)),
		admin("POST /needs/runs-on", s.runsOnPost),
		admin("POST /needs/accept-drop", s.acceptDropPost),
	}
}

// bigBody raises one route's body cap.
func bigBody(e routeEntry, n int64) routeEntry {
	e.maxBody = n
	return e
}

// staticFile serves one embedded file from web/static under its exact
// route. A missing file leaves the route without a handler, which New
// refuses.
func staticFile(name, contentType string) http.HandlerFunc {
	b, err := fs.ReadFile(webFS, "web/static/"+name)
	if err != nil {
		return nil
	}
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Del("Cache-Control") // a stylesheet or icon may be cached; pages may not
		h.Set("Content-Type", contentType)
		h.Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}
}

// checkRoutes refuses a route table the router could not enforce exactly:
// every pattern is GET or POST and one exact, clean path (no wildcard, no
// trailing slash but "/", no dot segment, no escape), declared once, with
// the handler its access level needs.
func checkRoutes(table []routeEntry) error {
	seen := map[string]bool{}
	for _, e := range table {
		method, path, ok := strings.Cut(e.Pattern, " ")
		switch {
		case !ok || (method != http.MethodGet && method != http.MethodPost):
			return fmt.Errorf("route %q: the method must be GET or POST", e.Pattern)
		case !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "{}*%?#\\ \t") || strings.Contains(path, "//"):
			return fmt.Errorf("route %q: not one exact path", e.Pattern)
		case path != "/" && strings.HasSuffix(path, "/"):
			return fmt.Errorf("route %q: a trailing slash would be a prefix", e.Pattern)
		case strings.Contains(path+"/", "/./") || strings.Contains(path+"/", "/../"):
			return fmt.Errorf("route %q: a dot segment", e.Pattern)
		case seen[e.Pattern]:
			return fmt.Errorf("route %q is declared twice", e.Pattern)
		}
		seen[e.Pattern] = true
		switch e.Access {
		case Public, Token:
			if e.open == nil || e.admin != nil {
				return fmt.Errorf("route %q has no handler for its access level", e.Pattern)
			}
		case Admin:
			if e.admin == nil || e.open != nil {
				return fmt.Errorf("route %q has no handler for its access level", e.Pattern)
			}
		default:
			return fmt.Errorf("route %q has an unknown access level %d", e.Pattern, e.Access)
		}
	}
	return nil
}

// Routes lists every route and who may reach it.
func (s *Server) Routes() []Route {
	var out []Route
	for _, e := range s.routeTable() {
		out = append(out, e.Route)
	}
	return out
}

// maxBody caps every request body but the source form's (save and test).
const maxBody = 16 << 10

// maxSaveBody caps the source form's body, posted to save or to test: a
// pasted client certificate and client key (sourcecfg allows 32 KiB of
// PEM) and the form around them.
const maxSaveBody = 64 << 10

// notFound is the one answer for everything that is not a route: an unknown
// path, a known path with a method it does not take, a path that is not in
// its clean form, and /metrics with no read token set. It never says which.
func notFound(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "404 page not found", http.StatusNotFound)
}

// logMethods are the methods the trace log names; any other is "(other)".
var logMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true, http.MethodConnect: true, http.MethodTrace: true}

// Handler returns the full HTTP handler, the only way into the server. It
// sets the security headers, caps the body, and routes exactly: the request
// path, as sent (escaped form), must equal a route's path, and the method
// must be the route's own (HEAD for a GET route). Anything else gets
// notFound, the same bytes whatever the method, so the table cannot be
// probed: no 405, no Allow header, and no redirect that would echo the
// request (Go's ServeMux sends both). Each route's access check (guard) runs
// before its handler.
func (s *Server) Handler() http.Handler {
	routes := map[string]map[string]http.HandlerFunc{}
	limits := map[string]int64{} // "METHOD path" -> a raised body cap
	for _, e := range s.routeTable() {
		method, path, _ := strings.Cut(e.Pattern, " ")
		if routes[path] == nil {
			routes[path] = map[string]http.HandlerFunc{}
		}
		h := s.guard(e)
		routes[path][method] = h
		if method == http.MethodGet {
			routes[path][http.MethodHead] = h
		}
		if e.maxBody > 0 {
			limits[e.Pattern] = e.maxBody
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.setHeaders(w, r)
		s.checkForwardedFor(r)
		next, route := http.HandlerFunc(notFound), "(unmatched)"
		limit := int64(maxBody)
		if p := r.URL.EscapedPath(); routes[p] != nil && routes[p][r.Method] != nil {
			next, route = routes[p][r.Method], p
			if n, ok := limits[r.Method+" "+p]; ok {
				limit = n
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if !s.cfg.LogRequests {
			next(w, r)
			return
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next(sw, r)
		method := r.Method
		if !logMethods[method] {
			method = "(other)"
		}
		// The route is a route-table constant: nothing the client sent in
		// the path or query reaches the log.
		s.deps.Logf("trace", "%q %q %d %s from %s", method, route, sw.status(),
			time.Since(start).Round(time.Microsecond), s.clientAddr(r))
	})
}

// csrfOptOut lists POST routes that skip the central origin and token
// check in guard. It is empty, and TestCSRFOptOutListIsEmpty keeps it so:
// adding a route here is a security decision.
var csrfOptOut = map[string]bool{}

// guard puts a route behind its access check. Every POST, whatever its
// level, also passes the same-origin check and the token its level needs:
// the session's CSRF token (Admin), the form token's double submit
// (Public), or the read token itself (Token). Handlers do not repeat these
// checks. A route that is gone for now answers notFound first. An unknown
// level, or an entry without the handler its level needs, answers notFound.
func (s *Server) guard(e routeEntry) http.HandlerFunc {
	method, _, _ := strings.Cut(e.Pattern, " ")
	csrf := method == http.MethodPost && !csrfOptOut[e.Pattern]
	var h http.HandlerFunc
	switch {
	case e.Access == Admin && e.admin != nil:
		h = s.requireSession(e.admin, csrf)
	case e.Access == Public && e.open != nil:
		h = e.open
		if csrf {
			h = s.requireFormToken(h)
		}
	case e.Access == Token && e.open != nil:
		h = s.requireBearer(e.open)
		if csrf {
			h = s.requireSameOrigin(h)
		}
	default:
		return notFound
	}
	if e.gone != nil {
		next := h
		h = func(w http.ResponseWriter, r *http.Request) {
			if e.gone() {
				notFound(w, r)
				return
			}
			next(w, r)
		}
	}
	return h
}

// Refusals. Each kind has its own fixed text, so the authorization matrix
// can tell them apart. None says whether a token was close, or names a
// route.
const (
	// refusedSignIn: a signed-in route's POST without a valid session (401).
	// A page asked for without one redirects to /login instead.
	refusedSignIn = "Sign in first."
	// refusedCSRF: a POST that failed the same-origin check or its token
	// (the session's CSRF token, or the sign-in and setup form token): 403.
	refusedCSRF = "The form expired or came from another site. Go back, reload the page and try again. " + proxyHelp
	// refusedScope: the read token on a page (403), a valid credential of
	// the wrong scope.
	refusedScope = "The read token does not open pages. Sign in to see them."
	// refusedToken: a token route without the right read token (401, with
	// WWW-Authenticate).
	refusedToken = "A valid read token is required."
	// refusedHTTPS: the read token over a transport that does not allow it
	// (403), decided before any compare.
	refusedHTTPS = "Atlas accepts the read token only over HTTPS (directly or through a listed reverse proxy), from this machine, or with ATLAS_ALLOW_HTTP=1."
	// refusedTooMany: too many wrong read tokens from this address (429),
	// decided before any compare.
	refusedTooMany = "Too many wrong read tokens from this address. Try again later."
	// refusedLockdown: a password change in the UI under ATLAS_UI_LOCKDOWN
	// (403), from a session that passed every other check.
	refusedLockdown = "password changes are disabled in the UI (lockdown); use atlas passwd"
	// refusedSourceLockdown: a source change that needs the password
	// (a credential, an address, a pin, a transport, a key, a removal, the
	// clock) under ATLAS_UI_LOCKDOWN (403), from a session that passed
	// every other check.
	refusedSourceLockdown = "source credential changes are disabled in the UI (lockdown)"
	// refusedNoSources: a source POST without a master key (503).
	refusedNoSources = "Sources are unavailable: set ATLAS_MASTER_KEY_FILE first."
	// refusedNoCollector: a POST that needs the collector, which is not
	// running (503).
	refusedNoCollector = "The collector is not running. Atlas's log says why."
)

// nginxSettings are the lines nginx needs. Host is $http_host, the Host the
// browser sent, port included; $host drops the port, and a POST from a
// browser on a port other than 443 (or 80) then fails the same-origin check.
const nginxSettings = "proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto $scheme; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"

// proxyHelp is the reverse proxy set-up, for refusals that may come from a
// proxy missing it.
const proxyHelp = "Behind a reverse proxy, list it in ATLAS_TRUSTED_PROXIES and have it pass Host (with the port the browser used), X-Forwarded-Proto and X-Forwarded-For. nginx: " + nginxSettings + " (Host $http_host keeps the port; $host drops it.) Caddy and Traefik pass all three by default; Nginx Proxy Manager's defaults pass Host without the port, so they work on the default port only. Without X-Forwarded-For, a client can choose the address its sign-in attempts count against."

// requireFormToken refuses a public POST without this browser's form token
// (preTokenOK: the cookie's value back in the form, plus sameOrigin).
func (s *Server) requireFormToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.preTokenOK(r) {
			http.Error(w, refusedCSRF, http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// requireSameOrigin refuses a POST from another origin.
func (s *Server) requireSameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sameOrigin(r) {
			http.Error(w, refusedCSRF, http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// setupClosed reports whether first-run setup is over: a password file
// exists, loadable or not. Then /setup is an unknown path.
func (s *Server) setupClosed() bool {
	_, st := s.currentHash()
	return st != adminNone
}

// setHeaders sets the headers every response carries. Cache-Control:
// no-store is on everything; only a served stylesheet or icon drops it.
func (s *Server) setHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	// Not "no-referrer": under the Fetch standard that makes browsers send
	// "Origin: null" on every form POST, which the same-origin check must
	// reject. "same-origin" keeps the real Origin for our own forms and
	// still sends no referrer (and Origin: null) to other sites.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	if s.secureScheme(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Set("Cache-Control", "no-store")
}

// statusWriter remembers the status code, for the trace log.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) status() int {
	if w.code == 0 {
		return http.StatusOK
	}
	return w.code
}

// clientAddr is the peer address, or the client named by a trusted proxy.
func (s *Server) clientAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer := ap.Addr().Unmap()
	if !s.trusted(peer) {
		return peer
	}
	// Every X-Forwarded-For line counts: a proxy that adds its own line
	// (HAProxy) leaves the client's, possibly forged, line first.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		a = a.Unmap()
		if !s.trusted(a) {
			return a
		}
	}
	return peer
}

// checkForwardedFor logs, once per run, a request from a listed proxy that
// carries no X-Forwarded-For: then every client behind that proxy counts as
// the proxy for the sign-in limits, and one that sends its own header may
// choose its address.
func (s *Server) checkForwardedFor(r *http.Request) {
	if s.noForwardedFor.Load() || len(r.Header.Values("X-Forwarded-For")) > 0 || !s.trustedPeer(r) {
		return
	}
	if s.noForwardedFor.CompareAndSwap(false, true) {
		ap, _ := netip.ParseAddrPort(r.RemoteAddr)
		s.deps.Logf("warn", "a request from the listed proxy %s sent no X-Forwarded-For, so Atlas counts its sign-in attempts against the proxy's own address, and a client that sends the header itself may choose its address. Make the proxy set it (nginx: "+nginxSettings+" Caddy, Traefik and Nginx Proxy Manager set it by default). Logged once.", ap.Addr().Unmap())
	}
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// secureScheme reports whether the browser reached us over HTTPS.
func (s *Server) secureScheme(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !s.trusted(ap.Addr().Unmap()) {
		return false
	}
	// Every value must say https: a proxy appends its own, so a client's
	// "https" in front of the proxy's "http" must not count.
	var vals []string
	for _, line := range r.Header.Values("X-Forwarded-Proto") {
		for _, v := range strings.Split(line, ",") {
			vals = append(vals, strings.TrimSpace(v))
		}
	}
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !strings.EqualFold(v, "https") {
			return false
		}
	}
	return true
}

// forwardedHeader reports a header a reverse proxy adds: Forwarded (RFC
// 7239), Via (RFC 9110, added by Apache, Squid, Varnish and others),
// X-Real-IP, or any X-Forwarded-* (For, Proto, Host, Port, Server, Prefix,
// Ssl, Uri and the rest: proxies send different sets, some only one). A
// request carrying any of them came through a proxy, so it is never "this
// machine".
func forwardedHeader(name string) bool {
	switch name = http.CanonicalHeaderKey(name); name {
	case "Forwarded", "Via", "X-Real-Ip":
		return true
	}
	return strings.HasPrefix(name, "X-Forwarded-")
}

// local reports a plain-HTTP request that never left this machine: a
// loopback peer that is not a listed proxy, no forwarding header at all, and
// a Host of localhost or a loopback address. A reverse proxy on this host
// that rewrites Host to 127.0.0.1 therefore does not make every client it
// forwards "local", as long as it adds any forwarding header or is listed
// in ATLAS_TRUSTED_PROXIES. One that adds none (nginx's bare proxy_pass
// http://127.0.0.1:8485 sends Host 127.0.0.1:8485 and no header) cannot be
// told apart from a local browser: the first sign-in that relies on local
// is logged at warn (noteLocalSignIn) so its admin sees it (SR-1).
func (s *Server) local(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer := ap.Addr().Unmap()
	if !peer.IsLoopback() || s.trusted(peer) {
		return false
	}
	for name := range r.Header {
		if forwardedHeader(name) {
			return false
		}
	}
	host, _, ok := splitHost(r.Host)
	if !ok {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// noteLocalSignIn logs, once per run, a sign-in over plain HTTP that only
// local allowed (no HTTPS, no ATLAS_ALLOW_HTTP): from a browser on this
// machine that is expected, but a reverse proxy on this machine that adds
// no forwarding header looks the same, and then every client it forwards
// signs in over plain HTTP as this machine (SR-1).
func (s *Server) noteLocalSignIn(r *http.Request) {
	if s.localSignIn.Load() || s.secureScheme(r) || s.cfg.AllowHTTP || !s.local(r) {
		return
	}
	if s.localSignIn.CompareAndSwap(false, true) {
		s.deps.Logf("warn", "signed in over plain HTTP as this machine: a loopback address, a loopback Host and no forwarding header. That is right for a browser on this machine. If a reverse proxy on this machine forwards to Atlas, list it in ATLAS_TRUSTED_PROXIES or make it send X-Forwarded-For (nginx: "+nginxSettings+"): otherwise every client it forwards signs in over plain HTTP as this machine. Logged once.")
	}
}

// sessionsAllowed: HTTPS, explicitly allowed HTTP, or localhost.
func (s *Server) sessionsAllowed(r *http.Request) bool {
	return s.secureScheme(r) || s.cfg.AllowHTTP || s.local(r)
}

// cookieName is Atlas's own: cookies do not keep ports apart, so it must
// differ from any other suite tool's on the same host.
func (s *Server) cookieName(r *http.Request) string {
	if s.secureScheme(r) {
		return "__Host-atlas"
	}
	return "atlas_session"
}

// Secure follows the scheme on purpose: over HTTPS (direct or through a
// trusted proxy) the cookie is Secure with the __Host- prefix; on a plain-HTTP
// install, which must be switched on with ATLAS_ALLOW_HTTP, a Secure cookie
// would never be sent back. Reviewed for Semgrep's cookie-missing-secure.
func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(r), Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.secureScheme(r), SameSite: http.SameSiteStrictMode})
}

type viewer struct {
	token string
	sess  auth.Session
}

func (s *Server) currentSession(r *http.Request) (viewer, bool) {
	if !s.sessionsAllowed(r) {
		return viewer{}, false
	}
	// A password set with `atlas passwd`, or a password file that no longer
	// loads, ends the sessions first.
	if _, st := s.currentHash(); st != adminSet {
		return viewer{}, false
	}
	c, err := r.Cookie(s.cookieName(r))
	if err != nil {
		return viewer{}, false
	}
	sess, ok := s.sessions.Get(c.Value)
	return viewer{token: c.Value, sess: sess}, ok
}

// requireSession sends visitors without a session to sign-in (a page, 303
// to /login, or /setup before an admin exists) or refuses them (a POST,
// 401). With csrf set (guard: every POST) it checks the origin and the
// session's CSRF token too. Without a session, a read token is checked as
// on a token route: refused over a transport that does not allow it, 429
// while throttled, and the right one is a valid credential of the wrong
// scope here, 403, never a page; a wrong one counts and is then no
// credential at all.
func (s *Server) requireSession(next func(http.ResponseWriter, *http.Request, viewer), csrf bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.currentSession(r)
		if !ok {
			switch res, wait := s.bearer(r); res {
			case bearerRefused:
				http.Error(w, refusedHTTPS, http.StatusForbidden)
				return
			case bearerThrottled:
				tooMany(w, wait)
				return
			case bearerRight:
				http.Error(w, refusedScope, http.StatusForbidden)
				return
			}
			if r.Method == http.MethodPost {
				http.Error(w, refusedSignIn, http.StatusUnauthorized)
				return
			}
			target := "/login"
			if _, st := s.currentHash(); st == adminNone {
				target = "/setup"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		if csrf && (!s.sameOrigin(r) || !auth.Equal(r.PostFormValue("csrf"), v.sess.CSRF)) {
			http.Error(w, refusedCSRF, http.StatusForbidden)
			return
		}
		next(w, r, v)
	}
}

// trustedPeer reports whether the TCP peer is a listed reverse proxy.
func (s *Server) trustedPeer(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && s.trusted(ap.Addr().Unmap())
}

// sameOrigin rejects cross-site POSTs. A browser sends Origin on every
// POST: it must name this host, with the scheme the browser used (https
// when secureScheme says so, else http). An absent Origin (a non-browser
// client) passes this check; the CSRF or form token and the SameSite=Strict
// cookie still stand behind it. "null", a second Origin header, or one with
// a path, user or query is refused. The browser's host, port included, is
// normally in Host: nginx sends its upstream's name there unless told
// otherwise, so its settings (nginxSettings) pass Host $http_host. A listed
// proxy that rewrites Host may pass the browser's host in X-Forwarded-Host
// instead (nginx does not send that header by default): only the last value
// counts, as proxies append theirs. Hosts are compared normalised
// (normHost), so a port other than the scheme's default must match too.
func (s *Server) sameOrigin(r *http.Request) bool {
	vals := r.Header.Values("Origin")
	if len(vals) == 0 {
		return true
	}
	if len(vals) > 1 || vals[0] == "null" {
		return false
	}
	u, err := url.Parse(vals[0])
	if err != nil || u.Opaque != "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := "http"
	if s.secureScheme(r) {
		scheme = "https"
	}
	if u.Scheme != scheme {
		return false
	}
	got, ok := normHost(u.Host, scheme)
	if !ok {
		return false
	}
	if want, ok := normHost(r.Host, scheme); ok && got == want {
		return true
	}
	if !s.trustedPeer(r) {
		return false
	}
	want, ok := normHost(lastValue(r.Header.Values("X-Forwarded-Host")), scheme)
	return ok && got == want
}

// lastValue is the last comma-separated value over every line of a header.
func lastValue(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	vals := strings.Split(lines[len(lines)-1], ",")
	return strings.TrimSpace(vals[len(vals)-1])
}

// splitHost splits a Host value into a lower-case host, without brackets or
// a trailing dot, and its port ("" when none). A bare IPv6 literal (no
// brackets) has no port.
func splitHost(h string) (host, port string, ok bool) {
	h = strings.ToLower(strings.TrimSpace(h))
	switch {
	case strings.HasPrefix(h, "["):
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return "", "", false
		}
		host, rest := h[1:end], h[end+1:]
		if rest != "" {
			p, found := strings.CutPrefix(rest, ":")
			if !found || p == "" {
				return "", "", false
			}
			port = p
		}
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return "", "", false
		}
		h = host
	case strings.Count(h, ":") == 1:
		h, port, _ = strings.Cut(h, ":")
		if port == "" {
			return "", "", false
		}
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, "/@?#[] \t") {
		return "", "", false
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return "", "", false
		}
		port = strconv.Itoa(n)
	}
	return h, port, true
}

// normHost is a Host (or Origin host) in one form, so equal hosts compare
// equal: lower case, no trailing dot, no port when it is the scheme's
// default (80 for http, 443 for https), and an IPv6 literal in brackets in
// its canonical form.
func normHost(h, scheme string) (string, bool) {
	host, port, ok := splitHost(h)
	if !ok {
		return "", false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		host = a.String()
		if a.Is6() {
			host = "[" + host + "]"
		}
	} else if strings.Contains(host, ":") {
		return "", false
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return host + ":" + port, true
	}
	return host, true
}

type page struct {
	Title    string
	Nav      string
	CSRF     string
	Version  string
	Flash    string
	Error    string
	Insecure bool // signed in over plain HTTP (allowed, but say so)
	Lockdown bool
	Data     any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, status int, p page) {
	if p.CSRF != "" { // signed in: the version is not shown to strangers
		p.Version = s.cfg.Version
	}
	p.Lockdown = s.cfg.Lockdown
	p.Insecure = p.CSRF != "" && !s.secureScheme(r) && !s.local(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.pages[name].Execute(w, p); err != nil {
		s.deps.Logf("error", "rendering %s failed: %v", name, err)
	}
}

// healthz says only that the server answers: no data, no sign-in.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

// bearerResult is what bearer found.
type bearerResult int

const (
	bearerNone      bearerResult = iota // no read token configured, or no Bearer Authorization header
	bearerRefused                       // the transport does not allow the read token: nothing compared
	bearerThrottled                     // too many wrong tokens from this address: nothing compared
	bearerWrong                         // compared, wrong: counted and logged
	bearerRight                         // compared, right
)

// bearer checks a request's read token, in this order: the transport (only
// where sessionsAllowed holds), then the address's wrong-token throttle,
// and only then the compare (auth.Equal: SHA-256 digests in constant time).
// The scheme is "Bearer" in any case (RFC 9110) and the token is the text
// after the first space; one that is not the right token counts as wrong,
// on any route that checks it. Another scheme carries no read token: a
// reverse proxy with HTTP Basic auth forwards one on every browser request,
// so it is not counted. wait is the throttle's.
func (s *Server) bearer(r *http.Request) (res bearerResult, wait time.Duration) {
	scheme, got, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if s.cfg.ReadToken == "" || !strings.EqualFold(scheme, "Bearer") {
		return bearerNone, 0
	}
	if !s.sessionsAllowed(r) {
		return bearerRefused, 0
	}
	addr := s.clientAddr(r)
	// Begin counts the attempt before the compare, as sign-in does, so wrong
	// tokens sent in parallel cannot all pass the limit. Pass takes it back
	// for the right token and exempts this exact address from the overall
	// limit; it leaves the wrong tokens counted under the same key (an IPv6
	// /64, or a NAT address others share), so a scrape never resets a
	// neighbour's count. From then on this exact address is judged by its
	// own wrong tokens only, so a neighbour in its /64 cannot lock it out
	// (one sharing the exact address still can). A stale scraper recovers
	// when the window passes.
	if ok, wait := s.bearerThrottle.Begin(addr); !ok {
		return bearerThrottled, wait
	}
	if auth.Equal(strings.TrimSpace(got), s.cfg.ReadToken) {
		s.bearerThrottle.Pass(addr)
		return bearerRight, 0
	}
	s.warnWrongBearer(addr)
	return bearerWrong, 0
}

// setupWarnBurst is how many wrong setup code lines are logged a minute.
const setupWarnBurst = 10

// warnWrongSetupCode logs a wrong or expired setup code at warning, at most
// setupWarnBurst lines a minute. Setup is judged by each address's own
// limit only (SR-2), so wrong codes from many addresses are not refused
// overall, and one line for each would let them grow the log without
// bound. The first line of a later minute is preceded by how many were
// left out before it.
func (s *Server) warnWrongSetupCode(addr netip.Addr) {
	now := s.now()
	s.warnMu.Lock()
	dropped := 0
	if s.setupWarnStart.IsZero() || now.Sub(s.setupWarnStart) >= time.Minute || now.Before(s.setupWarnStart) {
		dropped, s.setupDropped = s.setupDropped, 0
		s.setupWarnStart, s.setupWarned = now, 0
	}
	log := s.setupWarned < setupWarnBurst
	if log {
		s.setupWarned++
	} else {
		s.setupDropped++
	}
	s.warnMu.Unlock()
	if dropped > 0 {
		s.deps.Logf("warn", "%d more wrong or expired setup codes were not logged (at most %d lines a minute)", dropped, setupWarnBurst)
	}
	if log {
		s.deps.Logf("warn", "wrong or expired setup code from %s", addr)
	}
}

// maxBearerWarned caps how many addresses the wrong-token log remembers.
const maxBearerWarned = 4096

// warnWrongBearer logs a wrong read token at warning, at most once per
// address per throttle window, keyed as the throttle counts (an IPv6
// address by its /64). It names the address, never the token.
func (s *Server) warnWrongBearer(addr netip.Addr) {
	now, window := s.bearerThrottle.Now(), s.bearerThrottle.Window
	k := auth.LimitKey(addr)
	s.warnMu.Lock()
	last, seen := s.bearerWarned[k]
	first := !seen || now.Sub(last) >= window
	if first {
		if s.bearerWarned == nil {
			s.bearerWarned = map[netip.Addr]time.Time{}
		}
		if !seen && len(s.bearerWarned) >= maxBearerWarned {
			for a, at := range s.bearerWarned {
				if now.Sub(at) >= window {
					delete(s.bearerWarned, a)
				}
			}
			for a := range s.bearerWarned { // still full: drop an arbitrary entry
				if len(s.bearerWarned) < maxBearerWarned {
					break
				}
				delete(s.bearerWarned, a)
			}
		}
		s.bearerWarned[k] = now
	}
	s.warnMu.Unlock()
	if first {
		s.deps.Logf("warn", "wrong read token from %s (logged once per address, an IPv6 /64 counting as one, every %s; after %d wrong tokens the address is refused for %s)",
			addr, ago(window), s.bearerThrottle.PerAddr, ago(window))
	}
}

// tooMany answers 429 for a throttled read token.
func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
	http.Error(w, refusedTooMany, http.StatusTooManyRequests)
}

// requireBearer puts a token route behind the read token. With no token
// configured, bearer access does not exist: notFound, exactly as an
// unknown path, so /metrics is off and nothing is exposed by accident. Over
// a transport that does not allow the read token, 403 before anything else;
// a throttled address 429; a missing or wrong token 401. A session is no
// credential here.
func (s *Server) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.ReadToken == "" {
			notFound(w, r)
			return
		}
		if !s.sessionsAllowed(r) {
			http.Error(w, refusedHTTPS, http.StatusForbidden)
			return
		}
		switch res, wait := s.bearer(r); res {
		case bearerRight:
			next(w, r)
		case bearerThrottled:
			tooMany(w, wait)
		default:
			w.Header().Set("WWW-Authenticate", `Bearer realm="atlas"`)
			http.Error(w, refusedToken, http.StatusUnauthorized)
		}
	}
}

// metrics is behind the read token (routeTable: Token).
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	WriteMetrics(w, s.cfg.Version)
	if s.deps.Metrics != nil {
		s.deps.Metrics(w)
	}
}

// --- sign-in ---------------------------------------------------------------

// The form cookie is Atlas's own, for the same reason as the session cookie.
// Over HTTPS it carries the __Host- prefix, so a sibling host or a plain-HTTP
// page cannot set it.
const (
	preCookie       = "atlas_form"
	preCookieSecure = "__Host-atlas_form"
)

// formTokenLen is the length of a form token: 24 random bytes, base64.
var formTokenLen = len(auth.Token(24))

func (s *Server) formCookieName(r *http.Request) string {
	if s.secureScheme(r) {
		return preCookieSecure
	}
	return preCookie
}

// preToken sets a short-lived cookie whose value must come back in the form,
// so sign-in and setup forms cannot be submitted from another site.
func (s *Server) preToken(w http.ResponseWriter, r *http.Request) string {
	// Reuse a form cookie this browser already has, so every open sign-in
	// tab keeps working, not only the last one loaded.
	if c, err := r.Cookie(s.formCookieName(r)); err == nil && len(c.Value) == formTokenLen {
		return c.Value
	}
	tok := auth.Token(24)
	// Secure follows the scheme for the same reason as the session cookie.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: s.formCookieName(r), Value: tok, Path: "/", MaxAge: 900,
		HttpOnly: true, Secure: s.secureScheme(r), SameSite: http.SameSiteStrictMode})
	return tok
}

func (s *Server) preTokenOK(r *http.Request) bool {
	c, err := r.Cookie(s.formCookieName(r))
	return err == nil && len(c.Value) == formTokenLen && s.sameOrigin(r) && auth.Equal(c.Value, r.PostFormValue("form"))
}

const httpsNeeded = "Atlas accepts sign-ins only over HTTPS. Put it behind your reverse proxy with TLS, give it a certificate with ATLAS_TLS_CERT_FILE and ATLAS_TLS_KEY_FILE, or set ATLAS_ALLOW_HTTP=1 if this network is trusted. " + proxyHelp

// unavailable is the sign-in page's message while admin.json does not load.
const unavailable = "Sign-in is unavailable right now. Atlas's log says why."

// maxUntrusted caps how many untrusted proxies the log names.
const maxUntrusted = 16

// httpsNeededFor is the message for a sign-in refused for want of HTTPS. A
// refused request with X-Forwarded headers most likely came through a
// reverse proxy missing from ATLAS_TRUSTED_PROXIES, often at an internal
// Docker address the admin cannot easily see: the log names that peer, once
// per address, so it can be copied. The page tells a visitor only that the
// log has it.
func (s *Server) httpsNeededFor(r *http.Request) string {
	if r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Forwarded-Proto") == "" {
		return httpsNeeded
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return httpsNeeded
	}
	peer := ap.Addr().Unmap()
	if s.trusted(peer) {
		return httpsNeeded
	}
	s.proxyMu.Lock()
	first := !s.untrusted[peer] && len(s.untrusted) < maxUntrusted
	if first {
		if s.untrusted == nil {
			s.untrusted = map[netip.Addr]bool{}
		}
		s.untrusted[peer] = true
	}
	s.proxyMu.Unlock()
	if first {
		s.deps.Logf("warn", "a request came through a proxy at %s that is not in ATLAS_TRUSTED_PROXIES; if that is your reverse proxy, set ATLAS_TRUSTED_PROXIES=%s and restart Atlas", peer, peer)
	}
	return httpsNeeded + " This request came through a proxy Atlas does not trust yet: Atlas's log names its address."
}

// loginPage sends visitors to setup while it is open (before an admin
// exists), and never once it has closed.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	_, st := s.currentHash()
	if st == adminNone {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p := page{Title: "Sign in", Data: s.preToken(w, r)}
	status := http.StatusOK
	switch {
	case st == adminUnavailable:
		p.Error, status = unavailable, http.StatusServiceUnavailable
	case !s.sessionsAllowed(r):
		p.Error = s.httpsNeededFor(r)
	}
	s.render(w, r, "login", status, p)
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	addr := s.clientAddr(r)
	fail := func(status int, msg string) {
		s.render(w, r, "login", status, page{Title: "Sign in", Error: msg, Data: s.preToken(w, r)})
	}
	// guard has checked the form token and the origin.
	if !s.sessionsAllowed(r) {
		fail(http.StatusForbidden, s.httpsNeededFor(r))
		return
	}
	if _, st := s.currentHash(); st == adminUnavailable {
		fail(http.StatusServiceUnavailable, unavailable)
		return
	}
	// Begin counts the attempt before the slow check, so parallel guesses
	// cannot all pass the limit; success takes it back.
	if ok, wait := s.throttle.Begin(addr); !ok {
		fail(http.StatusTooManyRequests, fmt.Sprintf("Too many failed attempts. Try again in %s.", tryAgainIn(wait)))
		return
	}
	h, st := s.currentHash()
	if st != adminSet || !h.Verify(r.PostFormValue("password")) {
		s.deps.Logf("warn", "failed sign-in from %s", addr)
		fail(http.StatusUnauthorized, "That password is not right.")
		return
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	// The session is created under the lock, and only if the password just
	// checked is still the current one: a password change that finished
	// during the check has already signed everyone out, and a session made
	// after that with the old password must not survive it.
	s.mu.Lock()
	if s.reloadHashLocked() != adminSet || s.hash != h {
		s.mu.Unlock()
		s.deps.Logf("warn", "sign-in from %s used a password that was changed during the check", addr)
		fail(http.StatusUnauthorized, "That password is not right.")
		return
	}
	if old, err := r.Cookie(s.cookieName(r)); err == nil {
		s.sessions.Delete(old.Value) // no session fixation
	}
	tok, _ := s.sessions.Create()
	s.mu.Unlock()
	s.throttle.Succeed(addr)
	s.setSessionCookie(w, r, tok, int(s.sessions.Absolute.Seconds()))
	s.deps.Logf("info", "signed in from %s", addr)
	s.noteLocalSignIn(r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logoutPost(w http.ResponseWriter, r *http.Request, v viewer) {
	s.sessions.Delete(v.token)
	s.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// setupPage shows the setup form. guard has answered notFound if setup has
// closed; one that closed since is notFound too.
func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	if _, st := s.currentHash(); st != adminNone {
		notFound(w, r)
		return
	}
	p := page{Title: "Set up Atlas", Data: s.preToken(w, r)}
	if !s.sessionsAllowed(r) {
		p.Error = s.httpsNeededFor(r)
	}
	s.render(w, r, "setup", http.StatusOK, p)
}

// createHash is auth.CreateHash; a test replaces it to land `atlas passwd`
// between setup's last read and its write.
var createHash = auth.CreateHash

// wrongCode answers a wrong or an expired setup code alike.
const wrongCode = "That setup code is not right, or it has expired. Atlas keeps the current code in the file setup-code in its data folder and replaces it 60 minutes after writing it; on the server, atlas setup-code prints it."

// setupPost finishes first-run setup. Setup is server-side state only: it is
// open while no admin.json exists and the one-time code is set, and it
// closes for good once a password file exists, loadable or not; then
// /setup is an unknown path (guard). The code must be the current one: one
// that expired, even during the check, is a wrong code. The new password is
// hashed outside the lock, then admin.json is created with
// auth.CreateHash, which never replaces a file: a password set meanwhile
// with `atlas passwd` wins, and setup ends.
func (s *Server) setupPost(w http.ResponseWriter, r *http.Request) {
	addr := s.clientAddr(r)
	fail := func(status int, msg string) {
		s.render(w, r, "setup", status, page{Title: "Set up Atlas", Error: msg, Data: s.preToken(w, r)})
	}
	closed := func() {
		s.throttle.Refund(addr)
		notFound(w, r)
	}
	// guard has checked the form token and the origin.
	if !s.sessionsAllowed(r) {
		fail(http.StatusForbidden, s.httpsNeededFor(r))
		return
	}
	// Setup is judged by addr's own limit only (SR-2): before an admin
	// exists no address is known, so wrong codes from a few addresses
	// would otherwise fill the overall limit and keep the admin out, right
	// code and all. The code has 128 bits, so the overall limit adds
	// nothing against guessing it; each address still has 5 tries per 15
	// minutes, counted before the check as for sign-in, and a refused
	// address is refused before its code is looked at.
	if ok, wait := s.throttle.BeginOwnLimit(addr); !ok {
		fail(http.StatusTooManyRequests, fmt.Sprintf("Too many failed attempts. Try again in %s.", tryAgainIn(wait)))
		return
	}
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	// Read the file again under the lock: `atlas passwd` may have set a
	// password since this server started, and setup must never replace it.
	s.mu.Lock()
	st, code := s.reloadHashLocked(), s.setupToken
	s.mu.Unlock()
	if st != adminNone {
		closed()
		return
	}
	if !auth.Equal(strings.TrimSpace(r.PostFormValue("code")), code) {
		s.warnWrongSetupCode(addr)
		fail(http.StatusUnauthorized, wrongCode)
		return
	}
	// The code was right: what follows is not a guess, so it does not count.
	if pw != confirm {
		s.throttle.Refund(addr)
		fail(http.StatusBadRequest, "The two passwords do not match.")
		return
	}
	h, err := s.hashPassword(pw)
	if err != nil {
		s.throttle.Refund(addr)
		fail(http.StatusBadRequest, "Choose a password of at least 12 characters. A few random words work well.")
		return
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	const meanwhile = "setup from %s ended without a change: an admin password was set meanwhile (atlas passwd)"
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reloadHashLocked() != adminNone {
		s.deps.Logf("info", meanwhile, addr)
		closed()
		return
	}
	if s.setupToken != code { // it expired during the check: still counted
		s.warnWrongSetupCode(addr)
		fail(http.StatusUnauthorized, wrongCode)
		return
	}
	switch err := createHash(s.cfg.DataDir, h); {
	case errors.Is(err, auth.ErrHashExists):
		s.closeSetupLocked() // a password file exists: setup is over
		s.reloadHashLocked()
		s.deps.Logf("info", meanwhile, addr)
		closed()
		return
	case err != nil:
		s.throttle.Refund(addr)
		s.deps.Logf("error", "saving the admin password failed: %v", err)
		fail(http.StatusInternalServerError, "Atlas could not save the password. Check that its data directory is writable.")
		return
	}
	// hashFile stays unset, so the next look reads the file again and
	// notices if `atlas passwd` replaced it right after.
	s.hash, s.hasHash, s.hashFile = h, true, nil
	s.closeSetupLocked()
	s.throttle.Succeed(addr)
	tok, _ := s.sessions.Create()
	s.setSessionCookie(w, r, tok, int(s.sessions.Absolute.Seconds()))
	s.deps.Logf("info", "admin password set from %s", addr)
	s.noteLocalSignIn(r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) passwordPost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.cfg.Lockdown {
		http.Error(w, refusedLockdown, http.StatusForbidden)
		return
	}
	addr := s.clientAddr(r)
	p := page{Title: "Account", Nav: "account", CSRF: v.sess.CSRF}
	if ok, wait := s.throttle.Begin(addr); !ok {
		p.Error = fmt.Sprintf("Too many failed attempts. Try again in %s.", tryAgainIn(wait))
		s.render(w, r, "account", http.StatusTooManyRequests, p)
		return
	}
	h, st := s.currentHash()
	right := st == adminSet && h.Verify(r.PostFormValue("current"))
	switch {
	case st != adminSet: // nothing was checked: say why (SR-3)
		s.deps.Logf("warn", "password change on the Account page from %s refused: the password file (admin.json) is missing, unreadable or broken", addr)
	case !right:
		s.deps.Logf("warn", "wrong current password on the Account page from %s", addr)
	}
	if !right {
		p.Error = "The current password is not right."
		s.render(w, r, "account", http.StatusUnauthorized, p)
		return
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	// The current password was right: what follows is not a guess.
	if r.PostFormValue("new") != r.PostFormValue("confirm") {
		s.throttle.Refund(addr)
		p.Error = "The two new passwords do not match."
		s.render(w, r, "account", http.StatusBadRequest, p)
		return
	}
	nh, err := s.hashPassword(r.PostFormValue("new"))
	if err != nil {
		s.throttle.Refund(addr)
		p.Error = "Choose a password of at least 12 characters."
		s.render(w, r, "account", http.StatusBadRequest, p)
		return
	}
	// Saving, switching the hash, signing everyone out and signing this
	// browser in happen as one step under the lock, so no sign-in checked
	// against the old password can create a session after the wipe. The
	// file is read again first: a password set with `atlas passwd` during
	// the checks above wins (409). Only the moment between that read and the
	// rename remains, as rename cannot refuse a changed file.
	s.mu.Lock()
	if s.reloadHashLocked() != adminSet || s.hash != h {
		s.mu.Unlock()
		s.throttle.Refund(addr)
		p.Error = "The password was changed somewhere else in the meantime. Sign in again with the new one."
		s.render(w, r, "account", http.StatusConflict, p)
		return
	}
	if err := auth.SaveHash(s.cfg.DataDir, nh); err != nil {
		s.mu.Unlock()
		s.throttle.Refund(addr)
		s.deps.Logf("error", "saving the admin password failed: %v", err)
		p.Error = "Atlas could not save the password. Check that its data directory is writable."
		s.render(w, r, "account", http.StatusInternalServerError, p)
		return
	}
	s.hash = nh
	s.sessions.DeleteAll() // every other browser must sign in again
	tok, _ := s.sessions.Create()
	s.mu.Unlock()
	s.throttle.Succeed(addr)
	s.setSessionCookie(w, r, tok, int(s.sessions.Absolute.Seconds()))
	s.deps.Logf("info", "admin password changed from %s", addr)
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

// --- pages -----------------------------------------------------------------

// emptyPage serves a page that has nothing to show until sources are set
// up: its template says what it will show.
func (s *Server) emptyPage(name, title string) func(http.ResponseWriter, *http.Request, viewer) {
	return func(w http.ResponseWriter, r *http.Request, v viewer) {
		s.render(w, r, name, http.StatusOK, page{Title: title, Nav: name, CSRF: v.sess.CSRF})
	}
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, v viewer) {
	p := page{Title: "Account", Nav: "account", CSRF: v.sess.CSRF}
	if r.URL.Query().Get("changed") == "1" {
		p.Flash = "Password changed. Other browsers have been signed out."
	}
	s.render(w, r, "account", http.StatusOK, p)
}
