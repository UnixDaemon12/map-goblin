package exportclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// InventoryPath is the exporter's v2 route (A2 design 8.2.5).
const InventoryPath = "/v2/inventory"

// Errors beyond the v1 set. Each is also ErrTransport, as v1 callers knew
// it, but names the reason.
var (
	// ErrPin: the exporter's certificate does not match the pin. The token
	// is never sent: the handshake fails before any request.
	ErrPin error = transportErr("exportclient: server certificate does not match the pin")
	// ErrTimeout: the read ran out of time.
	ErrTimeout error = transportErr("exportclient: request timed out")
	// ErrAuth: the exporter refused the token (401) or throttled it (429).
	ErrAuth = errors.New("exportclient: the exporter refused the token")
)

type transportErr string

func (e transportErr) Error() string        { return string(e) }
func (e transportErr) Is(target error) bool { return target == ErrTransport }

var errPin = errors.New("exportclient: pin mismatch")

func transportError(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, errPin):
		return ErrPin
	case ctx.Err() != nil, errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	}
	return ErrTransport
}

// Format prints the client without its token, for every verb.
func (c Client) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("exportclient.Client(" + c.host + ")"))
}

// get sends one GET with the token and returns the response; the caller
// closes the body.
func (c *Client) get(ctx context.Context, p string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+p, nil)
	if err != nil {
		return nil, ErrConfig
	}
	req.Header.Set("Authorization", c.auth.Reveal())
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, transportError(ctx, err)
	}
	return resp, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	_ = resp.Body.Close()
}

// ReadV2 asks the exporter for its v2 inventory once and decodes it with
// docker.DecodeExportV2 (the exporter filtered it with the same decoders;
// Atlas filters it again). An exporter without the v2 route (404) is read
// once more on /v1/containers and converted with Caps{} (containers only;
// the collector shows docker.transport-v1). At most two requests. The
// observation is dated MaxServerAge before the request, as Read's is.
func (c *Client) ReadV2(ctx context.Context) (docker.ObservationV2, docker.Stats, error) {
	at := c.clock().Add(-MaxServerAge)
	resp, err := c.get(ctx, InventoryPath)
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		defer drain(resp)
		return docker.DecodeExportV2(c.host, resp.Body, at)
	case http.StatusNotFound:
		drain(resp)
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		drain(resp)
		return docker.ObservationV2{}, docker.Stats{}, ErrAuth
	default:
		drain(resp)
		return docker.ObservationV2{}, docker.Stats{}, ErrStatus
	}
	resp, err = c.get(ctx, ContainersPath)
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	defer drain(resp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		return docker.ObservationV2{}, docker.Stats{}, ErrAuth
	default:
		return docker.ObservationV2{}, docker.Stats{}, ErrStatus
	}
	v1, err := docker.DecodeExport(c.host, resp.Body, at)
	if err != nil {
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	o, err := docker.V2FromV1(v1)
	return o, docker.Stats{}, err
}

// ReasonFor maps a ReadV2 error to the collector's Failed reason (a plain
// code word, collect.Reason*).
func ReasonFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrPin):
		return "tls-pin"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrAuth):
		return "auth"
	case errors.Is(err, docker.ErrOverLimit):
		return "over-limit"
	case errors.Is(err, ErrConfig), errors.Is(err, ErrToken):
		return "internal"
	case errors.Is(err, ErrTransport):
		return "unreachable"
	}
	return "bad-response"
}
