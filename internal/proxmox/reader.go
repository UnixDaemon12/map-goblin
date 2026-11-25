package proxmox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Reader is the A2 Proxmox reader (design 8.1): one API endpoint (a
// cluster or a standalone node), read with a token value or an owner-only
// token file, over HTTPS to the configured host only, with the server's leaf
// certificate pinned (VerifyConnection, on every handshake), no redirect, no
// environment proxy, a per-request timeout, a 1 MiB cap per answer, at most
// MaxInFlightV2 requests in flight and MaxRequestsPerSecondV2 per second.
// Every request passes the path allowlist (Allowed) in the transport.
//
// Each Proxmox node is its own collector scope (design 17.1): Discover
// lists the nodes, and ReadNode reads one node. The Reader never returns,
// logs or wraps the token, a response body or a server message: every error
// is one of the package's fixed sentinels.
type Reader struct {
	base       string
	host       string
	token      *Token // a pointer, so no fmt verb on a Reader prints it
	hc         *http.Client
	tr         *http.Transport
	timeout    time.Duration
	allowAgent bool
	clock      func() time.Time
	sem        chan struct{}
	pace       *pacer
	budget     int
}

// ReaderConfig configures a Reader. Exactly one of Token and TokenFile is
// set (design 6.6). Fingerprint is required: the SHA-256 of the server's
// leaf certificate, hex with optional colons.
type ReaderConfig struct {
	// BaseURL is https://host[:port], with no path, query or userinfo.
	BaseURL     string
	Fingerprint string
	Token       Token
	TokenFile   string
	// Timeout caps one request; 0 or over RequestTimeoutV2 means
	// RequestTimeoutV2.
	Timeout time.Duration
	// AllowAgentPrivilege accepts VM.GuestAgent.Audit as part of the role
	// and reads guest-agent IPs where it is held. Off by default: the 16.2
	// role does not hold it, so a token with it is refused as excess.
	AllowAgentPrivilege bool
	// Bind, when set, runs first, before the token file is read or any
	// connection is made; an error refuses the reader with that error. The
	// collector wires the saved-address binding check here (design 6.5).
	Bind func(baseURL, fingerprint string) error
}

// Reader errors (in addition to ErrConfig, ErrToken, ErrResponse,
// ErrPrivileges, ErrExcessPrivilege and ErrNotAllowed). None carries a
// secret, a body or a server message.
var (
	// ErrAuth is a 401, or a 403 on a read every token may make.
	ErrAuth = errors.New("proxmox: authentication refused")
	// ErrPin is a server certificate that does not match the pin.
	ErrPin = errors.New("proxmox: server certificate does not match the pin")
	// ErrTimeout is a core read past its deadline.
	ErrTimeout = errors.New("proxmox: request timed out")
	// ErrOverLimit is a core answer over a cap (more guests or nodes than
	// allowed).
	ErrOverLimit = errors.New("proxmox: answer over its limit")
	// ErrNodeGone is a read of a node the cluster no longer lists.
	ErrNodeGone = errors.New("proxmox: node not in the cluster")
	// ErrMissingPrivilege is a read the source can't do without a role
	// privilege the token lacks: the cluster status (Sys.Audit on "/"), which
	// lists the nodes and confirms the read node still exists, or the guest
	// list (VM.Audit on "/" or "/vms" with propagation: Proxmox filters the
	// list rather than refusing it, so without that the list is never read),
	// or a 403 on either. The PrivilegeReport returned beside it says which
	// privilege is missing or only partly held.
	ErrMissingPrivilege = errors.New("proxmox: token lacks a privilege the read needs")
)

// errTooLarge is an answer over MaxResponseBytes.
var errTooLarge = errors.New("proxmox: answer too large")

// NewReader validates cfg and loads the token. It makes no request.
func NewReader(cfg ReaderConfig) (*Reader, error) {
	if cfg.Bind != nil {
		if err := cfg.Bind(cfg.BaseURL, cfg.Fingerprint); err != nil {
			return nil, err
		}
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, ErrConfig
	}
	pin, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(cfg.Fingerprint), ":", ""))
	if err != nil || len(pin) != sha256.Size {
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
		var ok bool
		if tok, ok = tokenFromLine(line); !ok {
			return nil, ErrToken
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > RequestTimeoutV2 {
		timeout = RequestTimeoutV2
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12,
		// The pin replaces chain verification for a self-signed host; the
		// leaf must match exactly. VerifyConnection runs on every handshake,
		// resumed ones included.
		InsecureSkipVerify: true, // #nosec G402 -- replaced by the exact leaf pin below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return ErrPin
			}
			return nil
		}}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true,
		DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
		MaxResponseHeaderBytes: 64 << 10, MaxConnsPerHost: MaxInFlightV2, MaxIdleConnsPerHost: MaxInFlightV2,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout}
	return &Reader{
		base:    "https://" + u.Host,
		host:    u.Host,
		token:   &tok,
		tr:      tr,
		timeout: timeout,
		hc: &http.Client{Transport: allowTransport{host: u.Host, next: tr}, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		allowAgent: cfg.AllowAgentPrivilege,
		clock:      time.Now,
		sem:        make(chan struct{}, MaxInFlightV2),
		pace:       &pacer{gap: time.Second / MaxRequestsPerSecondV2},
		budget:     MaxRequestsV2,
	}, nil
}

// Close drops idle connections.
func (r *Reader) Close() { r.tr.CloseIdleConnections() }

// pacer spaces request starts at least gap apart.
type pacer struct {
	mu   sync.Mutex
	next time.Time
	gap  time.Duration
}

func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(p.gap)
	p.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// get makes one allowlisted GET of the API path p and returns the status
// and, for a 200, the body (at most MaxResponseBytes). A transport failure
// is ErrPin, ErrTimeout, ctx's error, or ErrTransport.
func (r *Reader) get(ctx context.Context, p string) (int, []byte, error) {
	if !Allowed(p) {
		return 0, nil, ErrNotAllowed
	}
	select {
	case r.sem <- struct{}{}:
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
	defer func() { <-r.sem }()
	if err := r.pace.wait(ctx); err != nil {
		return 0, nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, r.base+requestURI(p), nil)
	if err != nil {
		return 0, nil, ErrNotAllowed
	}
	req.Header.Set("Authorization", r.token.authorization())
	req.Header.Set("Accept", "application/json")
	resp, err := r.hc.Do(req)
	if err != nil {
		return 0, nil, transportErr(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return 0, nil, transportErr(ctx, err)
	}
	if len(b) > MaxResponseBytes {
		return http.StatusOK, nil, errTooLarge
	}
	return http.StatusOK, b, nil
}

func transportErr(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, ErrPin):
		return ErrPin
	case errors.Is(err, ErrNotAllowed):
		return ErrNotAllowed
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	}
	return ErrTransport
}

// Discovery is what Discover found: the cluster name ("" for a standalone
// node), every node, the major PVE version and the token's privileges.
type Discovery struct {
	Cluster    string
	Nodes      []Node
	Major      int
	Privileges PrivilegeReport
}

// Discover reads the token's permissions, the version and the cluster
// status. A token beyond the role is refused (ErrExcessPrivilege, with the
// report filled). The cluster status is required here: without Sys.Audit on
// "/" the nodes can't be listed (ErrMissingPrivilege, with the report
// naming the privilege in Missing or Partial).
func (r *Reader) Discover(ctx context.Context) (Discovery, error) {
	f := r.fetcher("")
	return f.discover(ctx)
}

// NodeRead is one node's read: the observation, the privilege report and
// the major PVE version.
type NodeRead struct {
	Obs        ObservationV2
	Privileges PrivilegeReport
	Major      int
}

// ReadNode reads one node as one scope (design 8.1, 17.1). An error is a
// core read failure or a stop (FailReason names its outcome reason); an
// area that could not be read is a Gap in the observation, never an empty
// list. ErrExcessPrivilege comes with the report filled.
func (r *Reader) ReadNode(ctx context.Context, node string) (NodeRead, error) {
	if !ValidNode(node) {
		return NodeRead{}, ErrNode
	}
	return r.fetcher(node).readNode(ctx)
}

func (r *Reader) fetcher(node string) *fetcher {
	return &fetcher{g: r.get, node: node, allowAgent: r.allowAgent, clock: r.clock, budget: r.budget}
}

// FailReason maps a Reader error to the collector's Failed outcome reason
// (design 9.3, 8.1.3): a plain code word. context.Canceled maps to "": a
// cancelled fetch is never committed.
func FailReason(err error) string {
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		return ""
	case errors.Is(err, ErrExcessPrivilege):
		return "excess-privilege"
	case errors.Is(err, ErrMissingPrivilege):
		return "missing-privilege"
	case errors.Is(err, ErrAuth), errors.Is(err, ErrToken), errors.Is(err, ErrTokenValue):
		return "auth"
	case errors.Is(err, ErrPin):
		return "tls-pin"
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrTransport):
		return "unreachable"
	case errors.Is(err, ErrOverLimit):
		return "over-limit"
	case errors.Is(err, ErrNodeGone):
		return "identity-changed"
	case errors.Is(err, ErrResponse), errors.Is(err, ErrStatus), errors.Is(err, ErrPrivileges):
		return "bad-response"
	}
	return "internal"
}
