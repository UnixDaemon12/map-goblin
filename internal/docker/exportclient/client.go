// Package exportclient reads one host's container list from the Map Goblin
// Docker exporter (cmd/atlas-docker-exporter).
//
// Read makes one request, GET /v1/containers; ReadV2 asks GET /v2/inventory
// (and /v1/containers once if the exporter has no v2 route). Each carries a
// bearer token, over HTTPS
// with the exporter's self-signed leaf certificate pinned by SHA-256. It
// never follows a redirect, never uses a proxy from the environment, caps
// time and size, and never returns or logs the token, a response body or a
// server message. Errors carry no content.
package exportclient

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// Config names the approved exporter.
//
// BaseURL is https://host:port with no path. Host is the approved host label
// the Observation carries. TokenFile holds the exporter's bearer token on
// one line and must be a regular file readable by its owner only.
// Fingerprint is required: the SHA-256 of the exporter's leaf certificate
// (hex, colons allowed), as the exporter logs it on start.
//
// Token is the bearer token as a value (from the sealed source registry);
// exactly one of Token and TokenFile is set, and Token follows the same
// rules (ValidToken). Formatting a Config with any verb never shows it.
type Config struct {
	BaseURL     string
	Host        string
	TokenFile   string
	Token       docker.Secret `json:"-"`
	Fingerprint string
	Timeout     time.Duration
}

// Format prints a Config without its token, for every verb.
func (c Config) Format(f fmt.State, _ rune) {
	tok := "not set"
	if c.Token.IsSet() {
		tok = "set"
	}
	fmt.Fprintf(f, "exportclient.Config{BaseURL:%q Host:%q TokenFile:%q Token:%s}", c.BaseURL, c.Host, c.TokenFile, tok)
}

// Client errors. None carries a secret, a body or a server message.
var (
	ErrConfig    = errors.New("exportclient: invalid source configuration")
	ErrToken     = errors.New("exportclient: token file refused")
	ErrTransport = errors.New("exportclient: request failed")
	ErrStatus    = errors.New("exportclient: unexpected response status")
)

const (
	defaultTimeout = 10 * time.Second
	maxTokenFile   = 512
	// MinTokenBytes and MaxTokenBytes bound the exporter token's length.
	// The exporter checks the token before its wrong-token throttle (so
	// the right token always works), which leaves the token's strength as
	// what keeps it safe: 32 characters at least, as from openssl rand -hex 32.
	MinTokenBytes = 32
	MaxTokenBytes = 256
	// minTokenDistinct is how many different bytes a token must hold, so a
	// run of one character is refused.
	minTokenDistinct = 8
	maxDrainBytes    = 64 << 10
	// MaxServerAge bounds how old the exporter's answer can be when it is
	// sent: its list cache lifetime, or a list fetch already running when
	// the request arrived, whichever is longer. The exporter's tests hold
	// its cacheTTL and fetchTimeout to it.
	MaxServerAge = 15 * time.Second
	// ContainersPath is the exporter's only route.
	ContainersPath = "/v1/containers"
)

// Client is a hardened client for one exporter.
type Client struct {
	base  string // https://host:port, no path
	host  string
	auth  docker.Secret // "Bearer <token>": a Secret, so no fmt shape of a Client reaches it
	hc    *http.Client
	clock func() time.Time
}

// New validates cfg and loads the token.
func New(cfg Config) (*Client, error) {
	if !docker.ValidHost(cfg.Host) {
		return nil, ErrConfig
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, ErrConfig
	}
	pin, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(cfg.Fingerprint), ":", ""))
	if err != nil || len(pin) != sha256.Size {
		return nil, ErrConfig
	}
	if cfg.Token.IsSet() && cfg.TokenFile != "" {
		return nil, ErrConfig
	}
	var tok string
	if cfg.Token.IsSet() {
		if !ValidToken(cfg.Token.Reveal()) {
			return nil, ErrToken
		}
		tok = cfg.Token.Reveal()
	} else if tok, err = LoadToken(cfg.TokenFile); err != nil {
		return nil, err
	}
	// The pin replaces chain verification for the exporter's self-signed
	// certificate; the leaf must match exactly. VerifyConnection runs on
	// every handshake, resumed ones included (VerifyPeerCertificate does not).
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- replaced by the exact leaf pin below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrTransport
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errPin
			}
			return nil
		}}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = defaultTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true, DialContext: dialer.DialContext,
		MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout}
	return &Client{
		base: "https://" + u.Host,
		host: cfg.Host,
		auth: docker.NewSecret([]byte("Bearer " + tok)),
		hc: &http.Client{Transport: tr, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		clock: time.Now,
	}, nil
}

// LoadToken reads the exporter's bearer token from an owner-only regular
// file: one line of MinTokenBytes to MaxTokenBytes printable ASCII without
// spaces, with at least 8 different characters. A trailing newline is
// dropped. The exporter uses the same rules for its own token file. The
// error never carries the file's content.
func LoadToken(path string) (string, error) { return loadTokenWith(path, os.OpenFile) }

// loadTokenWith keeps the open boundary injectable for the file-swap test.
// The open never blocks (a FIFO would otherwise wait for a writer before
// the regular-file check is reached), and the checks judge the opened
// descriptor, never a path a concurrent replacement could change.
func loadTokenWith(path string, open func(string, int, fs.FileMode) (*os.File, error)) (string, error) {
	if path == "" {
		return "", ErrToken
	}
	f, err := open(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-named token file
	if err != nil {
		return "", ErrToken
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > maxTokenFile {
		return "", ErrToken
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil || len(b) > maxTokenFile {
		clear(b)
		return "", ErrToken
	}
	t := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	clear(b)
	if !ValidToken(t) {
		return "", ErrToken
	}
	return t, nil
}

// ValidToken reports whether t meets the token rules LoadToken applies.
func ValidToken(t string) bool {
	if len(t) < MinTokenBytes || len(t) > MaxTokenBytes {
		return false
	}
	var seen [128]bool
	distinct := 0
	for i := range len(t) {
		c := t[i]
		if c <= ' ' || c > '~' {
			return false
		}
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	return distinct >= minTokenDistinct
}

// Read asks the exporter for the container list once and decodes it with
// docker.DecodeExport. Only status 200 is accepted. The exporter may answer
// from its cache or from a list fetch already running, so its data can be
// up to MaxServerAge older than the request, and its answer carries no read
// time. The observation is therefore dated MaxServerAge before the time
// taken just before the request, so freshness never overstates.
func (c *Client) Read(ctx context.Context) (docker.Observation, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+ContainersPath, nil)
	if err != nil {
		return docker.Observation{}, ErrConfig
	}
	req.Header.Set("Authorization", c.auth.Reveal())
	req.Header.Set("Accept", "application/json")
	at := c.clock()
	resp, err := c.hc.Do(req)
	if err != nil {
		return docker.Observation{}, transportError(ctx, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return docker.Observation{}, ErrStatus
	}
	return docker.DecodeExport(c.host, resp.Body, at.Add(-MaxServerAge))
}
