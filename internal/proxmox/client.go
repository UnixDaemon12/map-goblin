package proxmox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Client holds the dedicated read-only API token and makes the two GET
// requests this package admits: the node-scoped QEMU index (QEMUPath) and the
// token's view of its own permissions (permsPath). It never follows a
// redirect, never uses a proxy from the environment, caps time and size, and
// never returns or logs the token or the response body.
type Client struct {
	base  string // scheme://host[:port], no path
	node  string
	tok   Token // never printable, even through this unexported field
	hc    *http.Client
	clock func() time.Time
}

// Config names the approved source. TokenFile holds one line,
// `user@realm!tokenid=secret`, and must be a regular file readable by its
// owner only; Token is the same line held as a value (NewToken). Exactly
// one of the two is set. Fingerprint, when set, pins the server's leaf certificate by
// SHA-256 (hex, colons allowed), as Proxmox's default certificate is
// self-signed; when empty, normal verification against system roots applies.
type Config struct {
	BaseURL     string
	Node        string
	TokenFile   string
	Token       Token
	Fingerprint string
	Timeout     time.Duration
}

// Client errors. None carries a secret, a body or a server message.
var (
	ErrConfig    = errors.New("proxmox: invalid source configuration")
	ErrToken     = errors.New("proxmox: token file refused")
	ErrTransport = errors.New("proxmox: request failed")
	ErrStatus    = errors.New("proxmox: unexpected response status")
)

const (
	defaultTimeout = 10 * time.Second
	maxTokenFile   = 512
)

// NewClient validates cfg and loads the token.
func NewClient(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || !ValidNode(cfg.Node) {
		return nil, ErrConfig
	}
	tok := cfg.Token
	switch {
	case !tok.IsZero() && cfg.TokenFile != "":
		return nil, ErrConfig
	case tok.IsZero():
		line, err := loadToken(cfg.TokenFile)
		if err != nil {
			return nil, err
		}
		tok = newToken(line)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Fingerprint != "" {
		pin, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(cfg.Fingerprint), ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return nil, ErrConfig
		}
		// The pin replaces chain verification for a self-signed host; the
		// leaf must match exactly. VerifyConnection runs on every handshake,
		// resumed ones included (VerifyPeerCertificate does not).
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- replaced by the exact leaf pin below
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrTransport
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return ErrTransport
			}
			return nil
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = defaultTimeout
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true,
		MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true}
	return &Client{
		base: "https://" + u.Host,
		node: cfg.Node,
		tok:  tok,
		hc: &http.Client{Transport: tr, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		clock: time.Now,
	}, nil
}

// loadToken reads `user@realm!id=secret` from an owner-only regular file.
func loadToken(path string) (string, error) { return loadTokenWith(path, os.OpenFile) }

// loadTokenWith opens without blocking, so a FIFO (planted, or swapped in
// after any earlier check) is refused at once instead of waiting for a
// writer, and inspects the opened descriptor, never a pre-open stat.
func loadTokenWith(path string, open func(string, int, fs.FileMode) (*os.File, error)) (string, error) {
	if path == "" {
		return "", ErrToken
	}
	f, err := open(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
		return "", ErrToken
	}
	t := strings.TrimRight(string(b), "\r\n")
	if !validTokenLine(t) {
		return "", ErrToken
	}
	return t, nil
}

// ReadQEMU reads the approved node's QEMU index once. The read time is
// taken before the request, so freshness never overstates.
func (c *Client) ReadQEMU(ctx context.Context) (Observation, error) {
	path, err := QEMUPath(c.node)
	if err != nil {
		return Observation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return Observation{}, ErrConfig
	}
	req.Header.Set("Authorization", c.tok.authorization())
	req.Header.Set("Accept", "application/json")
	at := c.clock()
	resp, err := c.hc.Do(req)
	if err != nil {
		return Observation{}, ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return Observation{}, ErrStatus
	}
	return DecodeQEMU(c.node, resp.Body, at)
}

// permsPath is the token's view of its own permissions. Reading it needs no
// privilege and returns only what the token itself holds.
const permsPath = "/api2/json/access/permissions"

// ErrPrivileges is a permissions answer Atlas can't read.
var ErrPrivileges = errors.New("proxmox: permissions response refused")

// readOnlyPriv is everything the node QEMU read needs, on each selected guest.
const readOnlyPriv = "VM.Audit"

// ExcessPrivileges reads the token's own permissions and returns, sorted,
// each "path privilege" the token holds beyond VM.Audit on the /vms/<id>
// paths of the selected guests (extra), and each selected guest with no
// VM.Audit that could cover it (missing). VM.Audit on any other guest is
// extra: Proxmox lists every guest the token can audit, so the QEMU read would
// return that guest's row and name too. A selected guest counts as missing
// when neither its own /vms/<id> path nor "/", "/vms" or a /pool/ path holds
// VM.Audit; the QEMU read will not list it. Two empty lists mean the token is
// as narrow as Atlas needs for this selection. Atlas warns on anything else;
// it never uses the extra rights.
//
// The answer is decoded as strictly as the QEMU index: a repeated key, or a
// key that differs only in case from one Atlas reads, at any level, refuses
// it, so a later duplicate can't hide a privilege.
func (c *Client) ExcessPrivileges(ctx context.Context, selected []int) (extra []string, missing []int, err error) {
	narrow := make(map[string]bool, len(selected))
	for _, id := range selected {
		narrow["/vms/"+strconv.Itoa(id)] = true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+permsPath, nil)
	if err != nil {
		return nil, nil, ErrConfig
	}
	req.Header.Set("Authorization", c.tok.authorization())
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, nil, ErrStatus
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPermsBytes+1))
	if err != nil || len(b) > maxPermsBytes {
		return nil, nil, ErrPrivileges
	}
	top, err := strictObject(b, topFields)
	if err != nil {
		return nil, nil, ErrPrivileges
	}
	data, ok := top["data"]
	if !ok || len(data) == 0 || data[0] != '{' {
		return nil, nil, ErrPrivileges
	}
	// The paths Atlas reads: each selected guest's path and the broader paths
	// that can carry VM.Audit down to it.
	pathFields := []string{"/", "/vms"}
	for p := range narrow {
		pathFields = append(pathFields, p)
	}
	paths, err := strictObject(data, pathFields)
	if err != nil || len(paths) > maxPermPaths {
		return nil, nil, ErrPrivileges
	}
	audited := map[string]bool{}
	broad := false
	for path, raw := range paths {
		if len(raw) == 0 || raw[0] != '{' {
			return nil, nil, ErrPrivileges
		}
		privs, err := strictObject(raw, []string{readOnlyPriv})
		if err != nil {
			return nil, nil, ErrPrivileges
		}
		for p := range privs {
			if p == readOnlyPriv {
				audited[path] = true
				if path == "/" || path == "/vms" || strings.HasPrefix(path, "/pool/") {
					broad = true
				}
			}
			if !narrow[path] || p != readOnlyPriv {
				extra = append(extra, safeField(path)+" "+safeField(p))
			}
		}
	}
	if !broad {
		for _, id := range selected {
			if !audited["/vms/"+strconv.Itoa(id)] {
				missing = append(missing, id)
			}
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	return extra, missing, nil
}

const (
	maxPermsBytes = 256 << 10
	maxPermPaths  = 4096
)

// safeField keeps printable ASCII only, so a hostile answer can't steer a
// terminal or a log line.
func safeField(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}
