package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/docker/engine"
	"github.com/UnixDaemon12/atlas/internal/docker/exportclient"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

const (
	defaultListen = ":8486"
	defaultDocker = "unix:///var/run/docker.sock"
	defaultData   = "/data"
	// hostLabel is the label the exporter's own engine reads carry. It never
	// leaves the exporter: Atlas sets its own approved host label.
	hostLabel = "local"

	cacheTTL      = 10 * time.Second // a successful list is reused this long
	errorTTL      = 2 * time.Second  // a failed list is reused this long
	fetchTimeout  = 15 * time.Second
	failLimit     = 5  // wrong tokens answered 401 per remote key per failWindow
	failGlobal    = 30 // wrong tokens answered 401 overall per failWindow
	failWindow    = time.Minute
	maxFailKeys   = 1024
	maxHeaderSize = 8 << 10
)

// lister is the Docker side: engine.Client in production, a fake in tests.
type lister interface {
	List(ctx context.Context) (docker.Observation, error)
}

// inventoryReader is the v2 Docker side (engine.Client.ReadV2). A lister
// that is not one serves no /v2/inventory (404).
type inventoryReader interface {
	ReadV2(ctx context.Context) (docker.ObservationV2, docker.Stats, error)
}

// config is the validated startup configuration. token is a secret and is
// never logged; as a docker.Secret no fmt shape of a config shows it.
type config struct {
	listen   string
	dataDir  string
	certFile string
	keyFile  string
	token    docker.Secret
	docker   string // the endpoint, for the start line
	hostSys  string // the host's sysfs, mounted read-only; "" reads no host MACs or SMBIOS
	src      lister
}

// Configuration errors name the setting, never its value.
var (
	errTokenFile = errors.New("ATLAS_EXPORTER_TOKEN_FILE is required: an owner-only file holding 32 to 256 printable characters, 8 or more of them different")
	errListen    = errors.New("ATLAS_EXPORTER_LISTEN is not host:port")
	errDocker    = errors.New("ATLAS_EXPORTER_DOCKER is not unix:///abs/path, https://host:port or (with ATLAS_EXPORTER_DOCKER_ALLOW_HTTP=1) http://host:port")
	errCertPair  = errors.New("set both ATLAS_EXPORTER_TLS_CERT and ATLAS_EXPORTER_TLS_KEY, or neither")
	errDataDir   = errors.New("ATLAS_EXPORTER_DATA_DIR must be an absolute path")
	errAllowHTTP = errors.New(`ATLAS_EXPORTER_DOCKER_ALLOW_HTTP must be "1" or unset`)
	errList      = errors.New("docker list unavailable")
	errHostSys   = errors.New("ATLAS_EXPORTER_HOST_SYS must be an absolute path")
)

func loadConfig(getenv func(string) string) (*config, error) {
	cfg := &config{listen: getenv("ATLAS_EXPORTER_LISTEN"), docker: getenv("ATLAS_EXPORTER_DOCKER"),
		dataDir: getenv("ATLAS_EXPORTER_DATA_DIR"), certFile: getenv("ATLAS_EXPORTER_TLS_CERT"),
		keyFile: getenv("ATLAS_EXPORTER_TLS_KEY")}
	if cfg.listen == "" {
		cfg.listen = defaultListen
	}
	if _, port, err := net.SplitHostPort(cfg.listen); err != nil || port == "" {
		return nil, errListen
	}
	if cfg.docker == "" {
		cfg.docker = defaultDocker
	}
	if cfg.dataDir == "" {
		cfg.dataDir = defaultData
	}
	if !filepath.IsAbs(cfg.dataDir) {
		return nil, errDataDir
	}
	if (cfg.certFile == "") != (cfg.keyFile == "") {
		return nil, errCertPair
	}
	cfg.hostSys = getenv("ATLAS_EXPORTER_HOST_SYS")
	if cfg.hostSys != "" && (!filepath.IsAbs(cfg.hostSys) || filepath.Clean(cfg.hostSys) != cfg.hostSys) {
		return nil, errHostSys
	}
	allow := getenv("ATLAS_EXPORTER_DOCKER_ALLOW_HTTP")
	if allow != "" && allow != "1" {
		return nil, errAllowHTTP
	}
	tok, err := exportclient.LoadToken(getenv("ATLAS_EXPORTER_TOKEN_FILE"))
	if err != nil {
		return nil, errTokenFile
	}
	cfg.token = docker.NewSecret([]byte(tok))
	src, err := engine.New(engine.Config{Endpoint: cfg.docker, Host: hostLabel, AllowPlainHTTP: allow == "1", Timeout: fetchTimeout})
	if err != nil {
		return nil, errDocker
	}
	cfg.src = src
	return cfg, nil
}

// serve runs the HTTPS server until ctx ends. ready, when set, is told the
// listening address.
func serve(ctx context.Context, cfg *config, lg *logger, ready func(net.Addr)) error {
	cert, fp, created, err := loadOrCreateCert(cfg.dataDir, cfg.certFile, cfg.keyFile, time.Now())
	if err != nil {
		return err
	}
	if created {
		lg.publicf("generated a self-signed certificate in %s", cfg.dataDir)
	}
	// Public: Atlas pins the exporter by this fingerprint.
	lg.publicf("certificate fingerprint SHA256 %s", fp)
	h := newHandler(cfg.src, cfg.token.Reveal(), time.Now, lg)
	h.setHostSys(cfg.hostSys)
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return errors.New("cannot listen on ATLAS_EXPORTER_LISTEN")
	}
	srv := &http.Server{
		Handler:           h,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderSize,
		ErrorLog:          log.New(lg.serverWriter(), "", 0),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	lg.publicf("Map Goblin Docker exporter %s listening on %s", clean(version), ln.Addr())
	if ready != nil {
		ready(ln.Addr())
	}
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}

// handler serves GET /v1/containers to holders of the token, and nothing
// else.
type handler struct {
	tokenSum [sha256.Size]byte
	cache    *cache // /v1/containers
	cacheV2  *cache // /v2/inventory; nil when the source cannot read v2
	inv      *inventory
	thr      *throttle
	clock    func() time.Time
}

func newHandler(src lister, token string, clock func() time.Time, lg *logger) *handler {
	h := &handler{
		tokenSum: sha256.Sum256([]byte(token)),
		cache:    &cache{src: src, clock: clock, lg: lg},
		thr:      &throttle{m: map[string]*failures{}},
		clock:    clock,
	}
	if r, ok := src.(inventoryReader); ok {
		h.inv = &inventory{src: r, lg: lg}
		h.cacheV2 = &cache{load: h.inv.load, clock: clock, lg: lg}
	}
	return h
}

// setHostSys sets the sysfs root the v2 inventory reads host MACs and the
// SMBIOS UUID from ("" reads neither).
func (h *handler) setHostSys(root string) {
	if h.inv != nil {
		h.inv.hostSys = root
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	c := h.cache
	if r.URL.EscapedPath() == exportclient.InventoryPath && h.cacheV2 != nil {
		c = h.cacheV2
	} else if r.URL.EscapedPath() != exportclient.ContainersPath {
		c = nil
	}
	if c == nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		hdr.Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// The token is checked first, so the right token always works: no one
	// sharing Atlas's address (a /64 neighbour, a NAT, Docker's userland
	// proxy) can lock it out. Wrong tokens are counted, atomically, and
	// past the limit get 429 instead of 401. The throttle only slows noise;
	// what keeps the token safe is its strength (exportclient.ValidToken).
	if !h.authorized(r.Header.Values("Authorization")) {
		if !h.thr.reject(clientKey(r.RemoteAddr), h.clock()) {
			hdr.Set("Retry-After", "60")
			http.Error(w, "too many attempts", http.StatusTooManyRequests)
			return
		}
		hdr.Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := c.get(r.Context())
	if err != nil {
		http.Error(w, "docker list unavailable", http.StatusBadGateway)
		return
	}
	hdr.Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// authorized compares the bearer token in constant time, over hashes so the
// length does not show either.
func (h *handler) authorized(vals []string) bool {
	if len(vals) != 1 {
		return false
	}
	tok, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(sum[:], h.tokenSum[:]) == 1
}

// clientKey is the throttle key for a remote address: the IPv4 address, or
// the IPv6 /64, so one host cannot dodge the limit by rotating addresses
// inside its own prefix. Forwarding headers are never believed.
func clientKey(remote string) string {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return "?"
	}
	a := ap.Addr().Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// cache holds the latest encoded list. One fetch runs at a time; requests
// that arrive meanwhile wait for it, so Docker is never hammered.
type cache struct {
	src   lister
	load  func(ctx context.Context) ([]byte, error) // set: used instead of src
	clock func() time.Time
	lg    *logger

	mu    sync.Mutex
	body  []byte
	err   error
	until time.Time
	wait  chan struct{} // non-nil while a fetch runs
}

func (c *cache) get(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	for c.wait != nil {
		ch := c.wait
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		if c.wait == nil {
			// Take the result the fetch we waited for left, even if a slow
			// clock says it is already old.
			b, err := c.body, c.err
			c.mu.Unlock()
			return b, err
		}
	}
	start := c.clock()
	if start.Before(c.until) {
		b, err := c.body, c.err
		c.mu.Unlock()
		return b, err
	}
	ch := make(chan struct{})
	c.wait = ch
	c.mu.Unlock()

	body, err := c.fetch()

	c.mu.Lock()
	c.body, c.err = body, err
	ttl := cacheTTL
	if err != nil {
		ttl = errorTTL
	}
	c.until = start.Add(ttl)
	c.wait = nil
	close(ch)
	c.mu.Unlock()
	return body, err
}

// fetch lists containers once, with its own deadline so one caller giving
// up does not fail the others.
func (c *cache) fetch() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	if c.load != nil {
		return c.load(ctx)
	}
	o, err := c.src.List(ctx)
	if err != nil {
		c.lg.errorf("docker list failed: %v", err)
		return nil, errList
	}
	b, err := docker.EncodeExport(o.Containers)
	if err != nil {
		c.lg.errorf("docker list refused: %v", err)
		return nil, errList
	}
	return b, nil
}

// throttle counts wrong tokens per remote key, and overall, in fixed
// windows. It never refuses a right token: the handler checks the token
// first.
type throttle struct {
	mu     sync.Mutex
	m      map[string]*failures
	global failures // every key's wrong tokens; eviction never resets it
}

type failures struct {
	start time.Time
	n     int
}

// current reports whether f's window, started at f.start, still holds now.
func (f *failures) current(now time.Time) bool {
	return f.n > 0 && now.Sub(f.start) < failWindow && !now.Before(f.start)
}

// reject counts one wrong token from key and reports whether it may be
// answered 401 (true) or is over a limit and gets 429 (false). Checking
// and counting happen under one lock, so requests that run in parallel
// cannot all slip under the limit. A refused attempt is not counted.
func (t *throttle) reject(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.global.current(now) {
		t.global = failures{start: now}
	}
	f := t.m[key]
	if f != nil && !f.current(now) {
		delete(t.m, key)
		f = nil
	}
	if t.global.n >= failGlobal || (f != nil && f.n >= failLimit) {
		return false
	}
	t.global.n++
	if f != nil {
		f.n++
		return true
	}
	if len(t.m) >= maxFailKeys {
		t.evictLocked(now)
	}
	t.m[key] = &failures{start: now, n: 1}
	return true
}

// evictLocked drops expired keys and, if the map is still full, the
// oldest. The overall count still holds what the dropped key had.
func (t *throttle) evictLocked(now time.Time) {
	var oldest string
	var oldestAt time.Time
	for k, f := range t.m {
		if !f.current(now) {
			delete(t.m, k)
			continue
		}
		if oldest == "" || f.start.Before(oldestAt) {
			oldest, oldestAt = k, f.start
		}
	}
	if len(t.m) >= maxFailKeys {
		delete(t.m, oldest)
	}
}

// logger writes start lines, the public fingerprint and errors. Errors go
// through redact.Text; nothing logs a token or container data.
type logger struct {
	mu sync.Mutex
	w  io.Writer
}

func newLogger(w io.Writer) *logger { return &logger{w: w} }

func (l *logger) line(level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%s %s %s\n", time.Now().UTC().Format(time.RFC3339), level, clean1(msg))
}

// publicf logs a line built only from public values (paths, addresses,
// the certificate fingerprint), which redaction could mangle.
func (l *logger) publicf(format string, args ...any) {
	l.line("info", fmt.Sprintf(format, args...))
}

func (l *logger) errorf(format string, args ...any) {
	l.line("error", redact.Text(fmt.Sprintf(format, args...)))
}

// serverWriter is the HTTP server's own log (TLS handshake errors and the
// like), redacted line by line.
func (l *logger) serverWriter() io.Writer { return serverLog{l} }

type serverLog struct{ l *logger }

func (s serverLog) Write(p []byte) (int, error) {
	s.l.line("error", redact.Text(strings.TrimRight(string(p), "\n")))
	return len(p), nil
}

// clean1 keeps a log entry on one line and free of terminal controls.
func clean1(s string) string {
	if len(s) > 2048 {
		s = s[:2048]
	}
	return cleanText(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s))
}
