package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// Engine API v2 reads and the two-tier self-check (A2 design 8.2.1,
// 8.2.2, 16.1, 16.3).

// Read paths: the exact GET allowlist. Nothing else is ever sent by a
// read, enforced in the transport (allowRT), not only by the callers.
const (
	versionPath  = "/version"
	infoPath     = "/info"
	networksPath = "/networks"
	volumesPath  = "/volumes"
)

// ReadPaths returns the exact request URIs a read may send, all GET.
func ReadPaths() []string {
	return []string{pingPath, versionPath, infoPath, listPath, networksPath, volumesPath}
}

func readAllowed(method, uri string) bool {
	if method != http.MethodGet {
		return false
	}
	for _, p := range ReadPaths() {
		if uri == p {
			return true
		}
	}
	return false
}

// broadProbes are the reads a narrow proxy refuses and a broad one passes
// (design 8.2.2): container inspect, logs, archive, export and exec
// inspect, each of a name that cannot exist. All GET; nothing is changed
// on a Docker daemon reached directly (it answers 404).
var broadProbes = []struct{ prefix, suffix string }{
	{probePrefix, "/json"},
	{probePrefix, "/logs"},
	{probePrefix, "/archive?path=/"},
	{probePrefix, "/export"},
	{execProbePrefix, "/json"},
}

const execProbePrefix = "/exec/map-goblin-write-probe-"

// probeAllowed admits only the self-check probes: a write probe's method
// and route, or a broad-read GET, each naming map-goblin-write-probe-<16
// hex>. A create is never admitted.
func probeAllowed(method, uri string) bool {
	for _, p := range writeProbes {
		if name, ok := probeTarget(uri, probePrefix, p.suffix); ok && method == p.method && validProbe(name) {
			return true
		}
	}
	if method != http.MethodGet {
		return false
	}
	for _, p := range broadProbes {
		if name, ok := probeTarget(uri, p.prefix, p.suffix); ok && validProbe(name) {
			return true
		}
	}
	return false
}

func probeTarget(uri, prefix, suffix string) (string, bool) {
	rest, ok := strings.CutPrefix(uri, prefix)
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, suffix)
}

// errNotAllowed is what the transport returns for a request outside its
// allowlist; it never reaches the network.
var errNotAllowed = errors.New("engine: request outside the allowlist")

// allowRT sends a request only when allow admits its method and exact
// request URI (path and query as sent).
type allowRT struct {
	next  http.RoundTripper
	allow func(method, uri string) bool
}

func (a allowRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil && r.Body != http.NoBody {
		_ = r.Body.Close()
		return nil, errNotAllowed
	}
	if !a.allow(r.Method, r.URL.RequestURI()) {
		return nil, errNotAllowed
	}
	return a.next.RoundTrip(r)
}

// Errors beyond the v1 set. Each is also ErrTransport, as v1 callers knew
// it, but names the reason.
var (
	// ErrPin: the server's certificate does not match the pin.
	ErrPin error = transportErr("engine: server certificate does not match the pin")
	// ErrTimeout: the read ran out of time.
	ErrTimeout error = transportErr("engine: request timed out")
	// ErrNotAllowed: a request outside the allowlist was refused before
	// it was sent (a programming error, never a server answer).
	ErrNotAllowed error = transportErr("engine: request outside the allowlist")
	// ErrForbidden: the proxy refused a core read (403) or wants
	// credentials (401).
	ErrForbidden = errors.New("engine: core read refused by the source")
)

type transportErr string

func (e transportErr) Error() string        { return string(e) }
func (e transportErr) Is(target error) bool { return target == ErrTransport }

var errPin = errors.New("engine: pin mismatch")

// transportError names a failed request without its content.
func transportError(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, errPin):
		return ErrPin
	case errors.Is(err, errNotAllowed):
		return ErrNotAllowed
	case ctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	}
	return ErrTransport
}

// Format prints the client without any TLS material, for every verb.
func (c Client) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("engine.Client(" + c.host + ")"))
}

// get sends one allowlisted GET and returns the response for status 200,
// the status error otherwise. The caller closes the body of a 200.
func (c *Client) get(ctx context.Context, p string) (*http.Response, int, error) {
	resp, err := c.do(ctx, http.MethodGet, p)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		drain(resp)
		return nil, code, ErrStatus
	}
	return resp, http.StatusOK, nil
}

// ReadV2 reads the engine once through the allowlist: GET /info and GET
// /containers/json?all=1 (both required), then GET /networks and GET
// /volumes. A 403 on networks or volumes is a Gap (forbidden) and that part
// unread; any other failure fails the whole read, never an empty part.
// The read time is taken before the first request. ReadV2 does not run the
// self-check: the collector runs SelfCheck at Test, at start and every
// 24 h, and refuses the source on its verdict.
func (c *Client) ReadV2(ctx context.Context) (docker.ObservationV2, docker.Stats, error) {
	at := c.clock()
	o := docker.ObservationV2{Host: c.host, Source: docker.SourceProxy, At: at,
		Caps: docker.Caps{Engine: true, NetAttach: true, Mounts: true}}
	var st docker.Stats
	core := func(p string, dec func(*http.Response) error) error {
		resp, code, err := c.get(ctx, p)
		if err != nil {
			if code == http.StatusUnauthorized || code == http.StatusForbidden {
				return ErrForbidden
			}
			return err
		}
		defer drain(resp)
		return dec(resp)
	}
	err := core(infoPath, func(r *http.Response) (err error) { o.Engine, err = docker.DecodeInfo(r.Body); return })
	if err == nil {
		err = core(listPath, func(r *http.Response) (err error) { o.Containers, st, err = docker.DecodeContainersV2(r.Body); return })
	}
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	optional := func(p, what string, dec func(*http.Response) error) error {
		resp, code, err := c.get(ctx, p)
		if code == http.StatusForbidden {
			o.Gaps = append(o.Gaps, docker.Gap{What: what, Reason: docker.GapForbidden})
			return nil
		}
		if err != nil {
			return err
		}
		defer drain(resp)
		return dec(resp)
	}
	err = optional(networksPath, docker.GapNetworks, func(r *http.Response) (err error) {
		o.Networks, err = docker.DecodeNetworks(r.Body)
		o.Caps.Networks = err == nil
		return
	})
	if err == nil {
		err = optional(volumesPath, docker.GapVolumes, func(r *http.Response) (err error) {
			o.Volumes, err = docker.DecodeVolumes(r.Body)
			o.Caps.Volumes, o.Caps.Shares = err == nil, err == nil
			return
		})
	}
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	f, err := docker.FinishObservationV2(o)
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	return f, st, nil
}

// Verdict is the two-tier self-check result (design 8.2.2).
type Verdict struct {
	// Writable: a write probe was answered with something other than 403
	// or 405 (a raw Docker socket answers 404). Blocking: the source is
	// never read.
	Writable bool
	// Broad: a broad-read probe (inspect, logs, archive, export, exec
	// inspect) was answered with something other than 403, so the proxy
	// passes it. Refused unless the admin overrides with the password.
	Broad bool
	// BroadChecked: the broad tier ran (it does not after a writable
	// verdict).
	BroadChecked bool
	// Probe names the first probe that passed, as fixed text ("POST
	// /containers/<probe>/start"); "" when clean.
	Probe string
}

// Clean reports whether both tiers passed.
func (v Verdict) Clean() bool { return !v.Writable && !v.Broad && v.BroadChecked }

// Allows reports whether the source may be read: never when writable,
// and when broad only with the admin's override (allowBroad, set with the
// password; lane L6 keeps it).
func (v Verdict) Allows(allowBroad bool) bool {
	return !v.Writable && v.BroadChecked && (!v.Broad || allowBroad)
}

// Reason is the Failed reason a refused verdict commits ("" when the
// source may be read): proxy-writable, or proxy-broad without the
// override.
func (v Verdict) Reason(allowBroad bool) string {
	switch {
	case v.Writable:
		return "proxy-writable"
	case !v.BroadChecked:
		return "proxy-writable"
	case v.Broad && !allowBroad:
		return "proxy-broad"
	}
	return ""
}

// Code is the Needs-you code the verdict raises. A broad proxy keeps
// docker.proxy-broad as a standing warning even with the override.
func (v Verdict) Code() string {
	switch {
	case v.Writable || !v.BroadChecked:
		return "docker.proxy-writable"
	case v.Broad:
		return "docker.proxy-broad"
	}
	return ""
}

// SelfCheck runs the two tiers against map-goblin-write-probe-<16 random
// hex>. Writes first (the v1 set: POST start, stop, restart, kill, pause,
// unpause, update, rename, exec; PUT archive; DELETE), each bodiless with
// no query; each must get 403 or 405, and the first other answer ends the
// check as Writable with no further probe. Then the broad reads (GET
// .../json, .../logs, .../archive?path=/, .../export and
// /exec/<probe>/json); each must get 403, and the first other answer ends
// it as Broad. A create is never sent. A transport failure is an error,
// never a verdict: the caller refuses the source.
func (c *Client) SelfCheck(ctx context.Context) (Verdict, error) {
	name, err := c.probe()
	if err != nil || !validProbe(name) {
		return Verdict{}, ErrConfig
	}
	for _, p := range writeProbes {
		code, err := c.probeStatus(ctx, p.method, probePrefix+name+p.suffix)
		if err != nil {
			return Verdict{}, err
		}
		if code != http.StatusForbidden && code != http.StatusMethodNotAllowed {
			return Verdict{Writable: true, Probe: p.method + " /containers/<probe>" + p.suffix}, nil
		}
	}
	for _, p := range broadProbes {
		code, err := c.probeStatus(ctx, http.MethodGet, p.prefix+name+p.suffix)
		if err != nil {
			return Verdict{}, err
		}
		if code != http.StatusForbidden {
			return Verdict{Broad: true, BroadChecked: true, Probe: "GET " + strings.TrimSuffix(p.prefix, "map-goblin-write-probe-") + "<probe>" + p.suffix}, nil
		}
	}
	return Verdict{BroadChecked: true}, nil
}

func (c *Client) probeStatus(ctx context.Context, method, p string) (int, error) {
	resp, err := c.doWith(ctx, c.probeHC, method, p)
	if err != nil {
		return 0, err
	}
	defer drain(resp)
	return resp.StatusCode, nil
}

// ReasonFor maps a ReadV2 or SelfCheck error to the collector's Failed
// reason (a plain code word, collect.Reason*).
func ReasonFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrPin):
		return "tls-pin"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrForbidden):
		return "auth"
	case errors.Is(err, docker.ErrOverLimit):
		return "over-limit"
	case errors.Is(err, ErrNotAllowed), errors.Is(err, ErrConfig), errors.Is(err, ErrKey):
		return "internal"
	case errors.Is(err, ErrTransport):
		return "unreachable"
	}
	return "bad-response"
}
