// Package engine reads one Docker host's container list through the Docker
// Engine API, normally via a read-only socket proxy or a local unix socket.
//
// v1 reads only GET /containers/json?all=1 and GET /_ping; v2 (ReadV2)
// reads GET /info, /containers/json?all=1, /networks and /volumes. The
// transport itself refuses any request outside the exact GET allowlist
// (ReadPaths), and the self-check probes go through a second transport that
// admits only them. SelfCheck (v2, two tiers) and SelfCheckReadOnly (v1)
// send eleven bodiless writes (start, stop, restart, kill, pause,
// unpause, update, rename, exec, archive upload and remove) to a container
// name that cannot exist, only to check that the proxy refuses them; it
// never sends a create. It never follows
// a redirect, never uses a proxy from the environment, caps time and size,
// and never returns or logs a private key, a response body or a server
// message. Errors carry no content.
package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// Config names the approved source.
//
// Endpoint is one of:
//   - unix:///abs/path/docker.sock, a local socket or socket proxy;
//   - https://host:port, a socket proxy or Docker daemon behind TLS;
//   - http://host:port, only when AllowPlainHTTP is set. Plain HTTP is only
//     for a proxy on a private same-host Docker network, never across a LAN.
//
// Host is the approved host label the Observation carries.
//
// For https, Fingerprint pins the server's leaf certificate by SHA-256 (hex,
// colons allowed); otherwise CAFile, when set, names the PEM roots to verify
// against; otherwise the system roots apply. Fingerprint and CAFile are
// mutually exclusive. CertFile and KeyFile together give an optional client
// certificate (mTLS); KeyFile must be a regular file readable by its owner
// only. TLS options are refused for unix and http endpoints.
//
// The TLS material may instead be given as values (from the sealed source
// registry): CA beside CAFile, ClientCert beside CertFile, ClientKey beside
// KeyFile; at most one of each pair. Formatting a Config with any verb
// never shows ClientKey.
type Config struct {
	Endpoint       string
	Host           string
	AllowPlainHTTP bool
	CAFile         string
	CertFile       string
	KeyFile        string
	CA             []byte
	ClientCert     []byte
	ClientKey      docker.Secret `json:"-"`
	Fingerprint    string
	Timeout        time.Duration
}

// Format prints a Config without its client key, for every verb.
func (c Config) Format(f fmt.State, _ rune) {
	key := "not set"
	if c.ClientKey.IsSet() {
		key = "set"
	}
	fmt.Fprintf(f, "engine.Config{Endpoint:%q Host:%q KeyFile:%q ClientKey:%s}", c.Endpoint, c.Host, c.KeyFile, key)
}

// Client errors. None carries a secret, a body or a server message.
var (
	ErrConfig    = errors.New("engine: invalid source configuration")
	ErrKey       = errors.New("engine: TLS file refused")
	ErrTransport = errors.New("engine: request failed")
	ErrStatus    = errors.New("engine: unexpected response status")
	ErrPing      = errors.New("engine: ping answer refused")
	// ErrWritable means a self-check write probe was not refused with 403:
	// a write may reach Docker, or the behaviour is unknown. The caller
	// must not use the source.
	ErrWritable = errors.New("engine: source is not proven read-only")
)

const (
	defaultTimeout = 10 * time.Second
	maxTLSFile     = 64 << 10
	maxUnixPath    = 107 // sun_path on Linux, less the terminator
	maxPingBytes   = 64
	maxDrainBytes  = 64 << 10
	listPath       = "/containers/json?all=1"
	pingPath       = "/_ping"
	probePrefix    = "/containers/map-goblin-write-probe-"
)

// Client is a hardened, read-only Engine API client for one source.
type Client struct {
	base    string // scheme://host[:port], no path
	host    string
	hc      *http.Client // reads: the exact GET allowlist only
	probeHC *http.Client // self-check probes only
	tr      *http.Transport
	clock   func() time.Time
	probe   func() (string, error)
}

// New validates cfg and loads any TLS material.
func New(cfg Config) (*Client, error) {
	if !docker.ValidHost(cfg.Host) {
		return nil, ErrConfig
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, ErrConfig
	}
	tlsOpts := cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "" || cfg.Fingerprint != "" ||
		len(cfg.CA) > 0 || len(cfg.ClientCert) > 0 || cfg.ClientKey.IsSet()
	if cfg.CAFile != "" && len(cfg.CA) > 0 || cfg.CertFile != "" && len(cfg.ClientCert) > 0 || cfg.KeyFile != "" && cfg.ClientKey.IsSet() {
		return nil, ErrConfig
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = defaultTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{Proxy: nil, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true,
		DialContext: dialer.DialContext, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout}
	var base string
	switch u.Scheme {
	case "unix":
		sock := u.Path
		if u.Host != "" || tlsOpts || !validSocketPath(sock) || u.RawPath != "" {
			return nil, ErrConfig
		}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sock)
		}
		base = "http://localhost"
	case "http":
		if !cfg.AllowPlainHTTP || tlsOpts || !validHostPort(u) {
			return nil, ErrConfig
		}
		base = "http://" + u.Host
	case "https":
		if !validHostPort(u) {
			return nil, ErrConfig
		}
		tlsCfg, err := tlsConfig(cfg)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = tlsCfg
		tr.ForceAttemptHTTP2 = true
		base = "https://" + u.Host
	default:
		return nil, ErrConfig
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		base:    base,
		host:    cfg.Host,
		tr:      tr,
		hc:      &http.Client{Transport: allowRT{tr, readAllowed}, Timeout: timeout, CheckRedirect: noRedirect},
		probeHC: &http.Client{Transport: allowRT{tr, probeAllowed}, Timeout: timeout, CheckRedirect: noRedirect},
		clock:   time.Now,
		probe:   probeName,
	}, nil
}

// validSocketPath accepts an absolute, clean path of printable ASCII
// without spaces that fits in a unix socket address.
func validSocketPath(p string) bool {
	if len(p) < 2 || len(p) > maxUnixPath || p[0] != '/' || path.Clean(p) != p {
		return false
	}
	for i := range len(p) {
		if c := p[i]; c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

// validHostPort accepts host:port with an explicit, nonzero port and no path.
func validHostPort(u *url.URL) bool {
	if u.Host == "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return false
	}
	p := u.Port()
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := range len(p) {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// tlsConfig builds the client TLS settings for an https endpoint.
func tlsConfig(cfg Config) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	haveCA := cfg.CAFile != "" || len(cfg.CA) > 0
	haveCert := cfg.CertFile != "" || len(cfg.ClientCert) > 0
	haveKey := cfg.KeyFile != "" || cfg.ClientKey.IsSet()
	if cfg.Fingerprint != "" && haveCA {
		return nil, ErrConfig
	}
	if haveCert != haveKey {
		return nil, ErrConfig
	}
	if cfg.Fingerprint != "" {
		pin, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(cfg.Fingerprint), ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return nil, ErrConfig
		}
		// The pin replaces chain verification for a self-signed proxy; the
		// leaf must match exactly. VerifyConnection runs on every handshake,
		// resumed ones included (VerifyPeerCertificate does not).
		tc.InsecureSkipVerify = true // #nosec G402 -- replaced by the exact leaf pin below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrTransport
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errPin
			}
			return nil
		}
	}
	if haveCA {
		b := cfg.CA
		if cfg.CAFile != "" {
			var err error
			if b, err = readFile(cfg.CAFile, false); err != nil {
				return nil, err
			}
		} else if len(b) > maxTLSFile {
			return nil, ErrKey
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, ErrKey
		}
		tc.RootCAs = pool
	}
	if haveKey {
		certPEM, keyPEM := cfg.ClientCert, []byte(cfg.ClientKey.Reveal())
		if cfg.CertFile != "" {
			var err error
			if certPEM, err = readFile(cfg.CertFile, false); err != nil {
				return nil, err
			}
		}
		if cfg.KeyFile != "" {
			var err error
			if keyPEM, err = readFile(cfg.KeyFile, true); err != nil {
				return nil, err
			}
		}
		defer clear(keyPEM) // a copy either way: the file's bytes or the Secret's
		if len(certPEM) > maxTLSFile || len(keyPEM) > maxTLSFile {
			return nil, ErrKey
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, ErrKey
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	return tc, nil
}

// readFile reads a small regular file. A secret file must be readable by
// its owner only.
func readFile(p string, secret bool) ([]byte, error) { return readFileWith(p, secret, os.OpenFile) }

// readFileWith keeps the open boundary injectable for the file-swap test.
// The open never blocks (a FIFO would otherwise wait for a writer before
// the regular-file check is reached), and the checks judge the opened
// descriptor, never a path a concurrent replacement could change.
func readFileWith(p string, secret bool, open func(string, int, fs.FileMode) (*os.File, error)) ([]byte, error) {
	f, err := open(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-named configuration file
	if err != nil {
		return nil, ErrKey
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxTLSFile || (secret && st.Mode().Perm()&0o077 != 0) {
		return nil, ErrKey
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
	if err != nil || len(b) > maxTLSFile || len(b) == 0 {
		clear(b)
		return nil, ErrKey
	}
	return b, nil
}

// do sends one bodiless request and returns the response. The caller
// closes the body.
func (c *Client) do(ctx context.Context, method, p string) (*http.Response, error) {
	return c.doWith(ctx, c.hc, method, p)
}

func (c *Client) doWith(ctx context.Context, hc *http.Client, method, p string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, nil)
	if err != nil {
		return nil, ErrConfig
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, transportError(ctx, err)
	}
	return resp, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	_ = resp.Body.Close()
}

// List reads the approved host's container list once, unversioned, and
// decodes it with docker.DecodeEngineList. Only status 200 is accepted. The
// read time is taken before the request, so freshness never overstates.
func (c *Client) List(ctx context.Context) (docker.Observation, error) {
	at := c.clock()
	resp, err := c.do(ctx, http.MethodGet, listPath)
	if err != nil {
		return docker.Observation{}, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return docker.Observation{}, ErrStatus
	}
	return docker.DecodeEngineList(c.host, resp.Body, at)
}

// Ping checks that the endpoint answers GET /_ping with 200 and body "OK".
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, pingPath)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return ErrStatus
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPingBytes+1))
	if err != nil {
		return ErrTransport
	}
	if string(b) != "OK" {
		return ErrPing
	}
	return nil
}

// writeProbes are the writes SelfCheckReadOnly sends, each to a container
// name that cannot exist, so a Docker daemon reached directly answers 404
// (or 400) and changes nothing. They cover every container write route a
// socket proxy commonly switches on by itself, even with other POSTs
// refused (tecnativa/docker-socket-proxy's ALLOW_START, ALLOW_STOP and
// ALLOW_RESTARTS, for example): start, stop, restart, kill, pause, unpause,
// update, rename, exec, file upload and remove. Every probe is bodiless and
// has no query, so update has no settings and rename no new name: on real
// Docker both are refused before anything is looked up. A create route is
// never probed: on real Docker it would make a container.
var writeProbes = []struct{ method, suffix string }{
	{http.MethodPost, "/start"},
	{http.MethodPost, "/stop"},
	{http.MethodPost, "/restart"},
	{http.MethodPost, "/kill"},
	{http.MethodPost, "/pause"},
	{http.MethodPost, "/unpause"},
	{http.MethodPost, "/update"},
	{http.MethodPost, "/rename"},
	{http.MethodPost, "/exec"},
	{http.MethodPut, "/archive"},
	{http.MethodDelete, ""},
}

// SelfCheckReadOnly refuses a source that accepts any of the probed writes.
// It sends, in order, bodiless POST /containers/<probe>/start, then POST
// .../stop, .../restart, .../kill, .../pause, .../unpause, .../update,
// .../rename and .../exec, PUT .../archive and DELETE /containers/<probe>,
// where <probe> is map-goblin-write-probe-<16 random hex>. The name cannot
// exist, so a Docker daemon reached directly answers 404 or 400 without
// side effects. Every probe must get exactly 403; the first other status,
// 404, 2xx, 3xx, 409 and 500 included, returns ErrWritable and no further
// probe is sent. A transport failure returns ErrTransport. The caller must
// refuse the source unless this returns nil.
//
// Passing is evidence, not proof: it shows these eleven writes are refused,
// not that every write route of the proxy is. A proxy should allow only
// GET /containers/json and /_ping.
func (c *Client) SelfCheckReadOnly(ctx context.Context) error {
	name, err := c.probe()
	if err != nil || !validProbe(name) {
		return ErrConfig
	}
	for _, p := range writeProbes {
		if err := c.probeOnce(ctx, p.method, probePrefix+name+p.suffix); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) probeOnce(ctx context.Context, method, p string) error {
	resp, err := c.doWith(ctx, c.probeHC, method, p)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusForbidden {
		return ErrWritable
	}
	return nil
}

// probeName returns 16 random lowercase hex characters.
func probeName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func validProbe(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
