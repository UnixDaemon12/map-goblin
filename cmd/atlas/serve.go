package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/redact"
	"github.com/UnixDaemon12/atlas/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Log levels, quietest first. "warn" is accepted for "warning".
const (
	levelOff = iota
	levelError
	levelWarn
	levelInfo
	levelDebug
	levelTrace
)

var levelNames = map[string]int{"off": levelOff, "error": levelError, "warning": levelWarn, "warn": levelWarn,
	"info": levelInfo, "debug": levelDebug, "trace": levelTrace}

// lineLevels are the level names call sites use.
var lineLevels = map[string]int{"error": levelError, "warn": levelWarn, "info": levelInfo, "debug": levelDebug, "trace": levelTrace}

// parseLevel reads ATLAS_LOG_LEVEL: off, error, warning (or warn), info
// (the default, when empty), debug or trace, in any case. Anything else
// stops the start, so a typo never quietly means info.
func parseLevel(raw string) (int, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return levelInfo, nil
	}
	n, ok := levelNames[raw]
	if !ok {
		return 0, errors.New("ATLAS_LOG_LEVEL must be off, error, warning (or warn), info, debug or trace")
	}
	return n, nil
}

// scrubber masks the exact values of the secrets Atlas holds (the read
// token now; saved source credentials later), registered at start, in every
// log line and every error printed. redact.Text then masks the shapes of
// secrets it was never told about. A nil scrubber only redacts.
type scrubber struct {
	mu      sync.RWMutex
	secrets []string // longest first, so a secret inside another goes whole
}

// minScrubbed is the shortest value registered: masking a shorter one would
// mask ordinary words. The read token is 24 characters or more.
const minScrubbed = 8

// add registers a secret value.
func (s *scrubber) add(v string) {
	if len(v) < minScrubbed {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.secrets, v) {
		return
	}
	// Insert after every value at least as long (longest first, stable),
	// in linear time rather than re-sorting the whole list.
	i := sort.Search(len(s.secrets), func(i int) bool { return len(s.secrets[i]) < len(v) })
	s.secrets = slices.Insert(s.secrets, i, v)
}

// holds reports whether v holds a registered value (not a shape redact.Text
// would mask: only the exact secrets Atlas knows).
func (s *scrubber) holds(v string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, x := range s.secrets {
		if strings.Contains(v, x) {
			return true
		}
	}
	return false
}

// text masks every registered value in t, then redacts it.
func (s *scrubber) text(t string) string {
	if s != nil {
		s.mu.RLock()
		for _, v := range s.secrets {
			t = strings.ReplaceAll(t, v, "***")
		}
		s.mu.RUnlock()
	}
	return redact.Text(t)
}

// printErr writes an error for the person at the terminal as "atlas: ...",
// through the scrubber and redact.Text like a log line, so an error that
// came to hold a secret by mistake is masked. Every error the command
// prints goes through here (TestNoRawErrorWrites).
func printErr(w io.Writer, sc *scrubber, err error) {
	fmt.Fprintln(w, "atlas:", sc.text(err.Error()))
}

// logger prints lines at max and above. A line names its level as error,
// warn, info, debug or trace; an unknown level is never printed. Every
// line, at every level, goes through the scrubber and redact.Text first, so
// a registered secret, or a token, password, key=value secret, PEM key or
// URL query that reaches a log call by mistake, is masked; call sites still
// never log a secret on purpose. (Prose must therefore avoid "key: value"
// shapes, which read as a secret and are masked to the end of the line.)
type logger struct {
	l     *log.Logger
	max   int
	scrub *scrubber
}

func newLog(w io.Writer, max int, sc *scrubber) *logger {
	return &logger{l: log.New(w, "", log.LstdFlags), max: max, scrub: sc}
}

func (g *logger) logf(lv, format string, args ...any) {
	if n, ok := lineLevels[lv]; ok && n <= g.max {
		g.l.Printf("%-5s %s", lv, g.scrub.text(fmt.Sprintf(format, args...)))
	}
}

// always prints an info line whatever ATLAS_LOG_LEVEL says, scrubbed and
// redacted like every other. Only the line that says where the setup code
// is uses it: the person who runs Atlas needs it to finish setup.
func (g *logger) always(format string, args ...any) {
	g.l.Printf("%-5s %s", "info", g.scrub.text(fmt.Sprintf(format, args...)))
}

// newLogger is a logger with its own scrubber, as a function.
func newLogger(w io.Writer, max int) func(level, format string, args ...any) {
	return newLog(w, max, &scrubber{}).logf
}

// envBool reads an on/off setting. Unset is off; anything but 1, true, yes,
// on, 0, false, no or off is refused, so a typo never quietly means off.
func envBool(getenv func(string) string, name string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(getenv(name))) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	}
	return false, fmt.Errorf("%s must be 1, true, yes or on, or 0, false, no or off", name)
}

// dataDir is ATLAS_DATA_DIR, or "atlas" in the user's config directory.
func dataDir(getenv func(string) string) (string, error) {
	if d := getenv("ATLAS_DATA_DIR"); d != "" {
		return filepath.Clean(d), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("set ATLAS_DATA_DIR: no user config directory")
	}
	return filepath.Join(base, "atlas"), nil
}

// parseProxies reads ATLAS_TRUSTED_PROXIES. A range that covers every
// address is refused; a wide one (wider than /24 for IPv4, /64 for IPv6)
// comes back as a warning, because anything in it can set X-Forwarded-For.
// An IPv4-mapped IPv6 entry (::ffff:192.0.2.10) is turned into the IPv4
// address or range it names, since peers are compared unmapped.
func parseProxies(raw string) ([]netip.Prefix, []string, error) {
	var out []netip.Prefix
	var warnings []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, nil, fmt.Errorf("ATLAS_TRUSTED_PROXIES: %q is not an address or CIDR", part)
			}
			part = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, nil, fmt.Errorf("ATLAS_TRUSTED_PROXIES: %q is not an address or CIDR", part)
		}
		p = p.Masked()
		if p.Addr().Is4In6() { // masked, so at least /96
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		bits, min := p.Bits(), 64
		if p.Addr().Is4() {
			min = 24
		}
		if bits <= 0 {
			return nil, nil, fmt.Errorf("ATLAS_TRUSTED_PROXIES: %s trusts every address; name your reverse proxy instead", p)
		}
		if bits < min {
			warnings = append(warnings, fmt.Sprintf("ATLAS_TRUSTED_PROXIES: %s is a wide range, and every address in it can set X-Forwarded-For. Name your reverse proxy if you can.", p))
		}
		out = append(out, p)
	}
	return out, warnings, nil
}

// serverLog is the HTTP server's own log. Panics and accept errors go to
// the log; failed TLS handshakes (scanners, old clients) are left out.
type serverLog func(level, format string, args ...any)

func (l serverLog) Write(p []byte) (int, error) {
	if msg := strings.TrimRight(string(p), "\n"); !strings.Contains(msg, "TLS handshake error") {
		l("error", "%s", msg)
	}
	return len(p), nil
}

// certReloader serves the TLS certificate and reads the files again when
// either one changes, so a renewed certificate is used without a restart.
// A pair that does not load keeps the previous certificate in use. So does
// a key file other users can read or write (D9); at start it is refused.
type certReloader struct {
	certFile, keyFile string
	logf              func(level, format string, args ...any)
	mu                sync.Mutex
	cert              *tls.Certificate
	certMod, keyMod   time.Time
	bad               [2]time.Time // the pair that last failed, logged once
}

func newCertReloader(certFile, keyFile string, logf func(level, format string, args ...any)) (*certReloader, error) {
	c := &certReloader{certFile: certFile, keyFile: keyFile, logf: logf}
	if _, err := c.get(nil); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cs, cerr := os.Stat(c.certFile)
	ks, kerr := os.Stat(c.keyFile)
	if cerr != nil || kerr != nil {
		if c.cert == nil {
			return nil, errors.New("cannot read ATLAS_TLS_CERT_FILE or ATLAS_TLS_KEY_FILE")
		}
		return c.cert, nil
	}
	cm, km := cs.ModTime(), ks.ModTime()
	if c.cert != nil && cm.Equal(c.certMod) && km.Equal(c.keyMod) {
		return c.cert, nil
	}
	if perm := ks.Mode().Perm(); perm&0o006 != 0 {
		err := fmt.Errorf("ATLAS_TLS_KEY_FILE %s is open to other users (mode %04o), who could read the TLS key; run chmod o-rwx on it", c.keyFile, perm)
		if c.cert == nil {
			return nil, err
		}
		if c.bad != [2]time.Time{cm, km} {
			c.bad = [2]time.Time{cm, km}
			c.logf("error", "%v; still using the previous certificate", err)
		}
		return c.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		if c.cert == nil {
			// No secret name right before a colon in Atlas's own words, so
			// the redactor keeps the reason (R2L-1).
			return nil, fmt.Errorf("cannot load the TLS certificate and key files (%v)", err)
		}
		if c.bad != [2]time.Time{cm, km} {
			c.bad = [2]time.Time{cm, km}
			c.logf("warn", "the TLS certificate files changed but do not load (%v); still using the previous certificate", err)
		}
		return c.cert, nil
	}
	if c.cert != nil {
		c.logf("info", "TLS certificate files changed; using the new certificate")
	}
	// A key its group can read is fine when that group is Atlas's own; for
	// another group, a warning (systemd's credentials folder gives files to
	// root's group with an ACL, so there the group says nothing).
	if perm := ks.Mode().Perm(); perm&0o060 != 0 && !strings.HasPrefix(c.keyFile, "/run/credentials/") {
		if gid, ok := fileGroup(ks); ok && !inGroup(gid) {
			c.logf("warn", "ATLAS_TLS_KEY_FILE %s is open to group %d, which Atlas is not in (mode %04o); its members can read the TLS key. Run chmod g-rwx on it, or give it to Atlas's group", c.keyFile, gid, perm)
		}
	}
	c.cert, c.certMod, c.keyMod = &cert, cm, km
	return c.cert, nil
}

// inGroup reports whether this process is in group gid: its own group or a
// supplementary one. A variable, so a test can stand in for a group the
// test runner is not in.
var inGroup = func(gid int) bool {
	if gid == os.Getegid() || gid == os.Getgid() {
		return true
	}
	groups, err := os.Getgroups()
	return err == nil && slices.Contains(groups, gid)
}

// checkReadToken refuses a weak read token (D4): fewer than 24 characters,
// or fewer than 8 different ones (a word repeated, one key held down). The
// error never holds the token.
func checkReadToken(tok string) error {
	if tok == "" {
		return nil
	}
	distinct := map[rune]bool{}
	for _, r := range tok {
		distinct[r] = true
	}
	if utf8.RuneCountInString(tok) < 24 || len(distinct) < 8 {
		return errors.New("ATLAS_READ_TOKEN must be at least 24 characters, with at least 8 different characters (try: openssl rand -hex 32)")
	}
	return nil
}

// lifetime reads a session lifetime setting (D6): a Go duration such as 30m
// or 12h, or whole days such as 7d. Unset is 0, which means the default;
// server.SessionLifetimes checks the bounds.
func lifetime(getenv func(string) string, name string) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return 0, nil
	}
	bad := fmt.Errorf("%s must be a duration such as 30m, 12h or 7d, not %q", name, clean(raw))
	if n, ok := strings.CutSuffix(raw, "d"); ok {
		// At most 5 digits: 99999 days still fits in a time.Duration.
		if n == "" || len(n) > 5 || strings.Trim(n, "0123456789") != "" {
			return 0, bad
		}
		days, _ := strconv.Atoi(n)
		if days == 0 {
			return 0, bad
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, bad
	}
	return d, nil
}

// sessionLifetimes reads ATLAS_SESSION_IDLE and ATLAS_SESSION_MAX_AGE and
// checks them as the server will.
func sessionLifetimes(getenv func(string) string) (idle, maxAge time.Duration, err error) {
	if idle, err = lifetime(getenv, "ATLAS_SESSION_IDLE"); err != nil {
		return 0, 0, err
	}
	if maxAge, err = lifetime(getenv, "ATLAS_SESSION_MAX_AGE"); err != nil {
		return 0, 0, err
	}
	if _, _, err = server.SessionLifetimes(idle, maxAge); err != nil {
		return 0, 0, err
	}
	return idle, maxAge, nil
}

func runServe(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: atlas serve   (configured with ATLAS_* environment variables; see docs/configuration.md)")
		return 2
	}
	// Start errors, like log lines, go through the scrubber of registered
	// secrets and the redactor.
	sc := &scrubber{}
	fail := func(err error) int {
		printErr(stderr, sc, err)
		return 1
	}
	level, err := parseLevel(getenv("ATLAS_LOG_LEVEL"))
	if err != nil {
		return fail(err)
	}
	lg := newLog(stderr, level, sc)
	logf := lg.logf
	allowHTTP, err := envBool(getenv, "ATLAS_ALLOW_HTTP")
	if err != nil {
		return fail(err)
	}
	lockdown, err := envBool(getenv, "ATLAS_UI_LOCKDOWN")
	if err != nil {
		return fail(err)
	}
	dir, err := dataDir(getenv)
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(errors.New("cannot create the data directory " + dir))
	}
	readToken, err := secret(getenv, "ATLAS_READ_TOKEN", func(format string, args ...any) { logf("warn", format, args...) })
	if err != nil {
		return fail(err)
	}
	sc.add(readToken)
	if err := checkReadToken(readToken); err != nil {
		return fail(err)
	}
	if err := checkSecretRoles(getenv, readToken); err != nil {
		return fail(err)
	}
	if getenv("ATLAS_READ_TOKEN") != "" {
		if getenv("ATLAS_READ_TOKEN_FILE") != "" {
			logf("warn", "ATLAS_READ_TOKEN is ignored because ATLAS_READ_TOKEN_FILE is set; remove ATLAS_READ_TOKEN from the environment")
		} else {
			logf("warn", "ATLAS_READ_TOKEN is set in the environment, where docker inspect, compose config and anyone who can read Atlas's environment see it; put the token in a file only Atlas can read and set ATLAS_READ_TOKEN_FILE instead")
		}
	}
	idle, maxAge, err := sessionLifetimes(getenv)
	if err != nil {
		return fail(err)
	}
	proxies, proxyWarnings, err := parseProxies(getenv("ATLAS_TRUSTED_PROXIES"))
	if err != nil {
		return fail(err)
	}
	listen := getenv("ATLAS_LISTEN")
	if listen == "" {
		listen = defaultListen
	}
	certFile, keyFile := getenv("ATLAS_TLS_CERT_FILE"), getenv("ATLAS_TLS_KEY_FILE")
	if (certFile == "") != (keyFile == "") {
		return fail(errors.New("set both ATLAS_TLS_CERT_FILE and ATLAS_TLS_KEY_FILE, or neither"))
	}
	var certs *certReloader
	if certFile != "" {
		if certs, err = newCertReloader(certFile, keyFile, logf); err != nil {
			return fail(err)
		}
	}

	concurrency, err := collect.ParseConcurrency(getenv("ATLAS_COLLECT_CONCURRENCY"))
	if err != nil {
		return fail(err)
	}

	// The vault keeps source settings sealed with the master key. Nothing
	// is stored in it yet; a problem with it is logged, not fatal, as Atlas
	// still runs without it.
	key, vstore := openVaultKey(getenv, dir, logf)
	if vstore != nil {
		logf("debug", "vault open: %d saved settings", len(vstore.Names()))
	}

	// The stop signals are caught before server.New writes the setup code
	// file, so one that arrives during the start still ends in Close.
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals(signal.Ignored(syscall.SIGHUP))...)
	defer stop()

	// Listen first: server.New writes the setup code file, and an Atlas that
	// cannot listen (its port is taken, most likely by another Atlas on this
	// data folder) must stop before it touches that Atlas's file.
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fail(fmt.Errorf("cannot listen on %s: %v", listen, err))
	}
	defer ln.Close()

	// The source registry, the graph store and the collector (A2 design
	// 9.8), after the listen, so a second Atlas on this data folder stops
	// before it touches the store, and before server.New, which takes them
	// for the Sources pages. No master key: none of them.
	var col *collector
	if key.ID() != "" {
		col = openCollector(getenv, dir, key, sc, concurrency, logf)
	} else {
		logf("info", "no sources are read: set ATLAS_MASTER_KEY_FILE first")
	}
	defer col.stop(logf) // after a server error; the stop signal stops it first

	srv, err := server.New(server.Config{
		DataDir: dir, ReadToken: readToken, AllowHTTP: allowHTTP,
		TrustedProxies: proxies, Lockdown: lockdown, Version: version,
		SessionIdle: idle, SessionMaxAge: maxAge,
		LogRequests: level >= levelTrace,
	}, col.serverDeps(logf, sc))
	if err != nil {
		return fail(err)
	}
	defer srv.Close() // a stopped Atlas leaves no setup code file of its own behind

	go srv.SweepEvery(ctx, time.Minute) // replaces an expired setup code, notices atlas passwd, rewrites a lost file
	col.start(ctx)                      // one worker per source scope, and the hourly tick

	hs := newHTTPServer(listen, srv.Handler(), logf)
	if certs != nil {
		hs.TLSConfig.GetCertificate = certs.get
	}
	scheme := "http"
	if certs != nil {
		scheme = "https"
	}
	logf("info", "Atlas %s listening on %s://%s (data in %s)", version, scheme, ln.Addr(), dir)
	for _, w := range proxyWarnings {
		logf("warn", "%s", w)
	}
	if readToken == "" {
		logf("info", "/metrics is off: set ATLAS_READ_TOKEN_FILE to turn it on")
	}
	if path := srv.SetupCodeFile(); path != "" {
		// Printed whatever ATLAS_LOG_LEVEL says, so the person who runs
		// Atlas can find the code. The code itself is never logged: only
		// its file holds it.
		lg.always("No admin password yet. The one-time setup code is in %s, which only Atlas's user and root can read; a new code replaces it 60 minutes after it was written. Print it, as Atlas's user or root, with atlas setup-code (in Docker, docker exec atlas /atlas setup-code; for the Linux service, sudo cat %s)", path, path)
	}
	errc := make(chan error, 1)
	go func() {
		if certs != nil {
			errc <- hs.ServeTLS(ln, "", "")
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	select {
	case <-ctx.Done():
		logf("info", "shutting down")
		// The collector first: its fetches are cancelled and never
		// committed, its workers waited for, the store closed (design 9.8).
		col.stop(logf)
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		return 0
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		return fail(err)
	}
}

// stopSignals returns the signals that stop serve cleanly: the HTTP server
// stops (up to 10 s for open requests), Close removes this process's setup
// code file, and the exit code is 0. SIGHUP is among them, as a closed
// terminal or a stop through another supervisor sends it, unless Atlas
// started with SIGHUP ignored (hupIgnored: nohup, or a supervisor that
// ignores it): catching it would undo that, since Go then stops ignoring
// it, and Atlas would stop when the terminal closes. SIGQUIT is left to Go
// on purpose: it ends the process with a dump of every goroutine, for
// debugging, and skips Close.
func stopSignals(hupIgnored bool) []os.Signal {
	if hupIgnored {
		return []os.Signal{os.Interrupt, syscall.SIGTERM}
	}
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}

// defaultListen is where serve listens without ATLAS_LISTEN: loopback only.
// The container image sets ATLAS_LISTEN=:8485.
const defaultListen = "127.0.0.1:8485"

func newHTTPServer(listen string, h http.Handler, logf func(level, format string, args ...any)) *http.Server {
	return &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(serverLog(logf), "", 0),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		// "OPTIONS *" goes to Atlas's handler like any request, which
		// answers it as an unknown path, with every security header; Go's
		// own answer would be a bare 200.
		DisableGeneralOptionsHandler: true,
	}
}
