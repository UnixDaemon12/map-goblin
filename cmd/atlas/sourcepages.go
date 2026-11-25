package main

// The Sources pages' collaborators (A2 design 11): the registry, the
// collector and the store, the scrubber, a connection test and a
// fingerprint probe, wired into server.Deps.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/docker/dockerssh"
	"github.com/UnixDaemon12/atlas/internal/server"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// serverDeps are the server's collaborators: what of the collector opened
// (none without a master key), the scrubber, the test and the probe. A nil
// part stays a nil interface, so the pages say it is unavailable.
func (c *collector) serverDeps(logf func(string, string, ...any), sc *scrubber) server.Deps {
	d := server.Deps{Logf: logf, RegisterSecret: sc.add, HoldsSecret: sc.holds, Test: testSource, Probe: probeSource}
	if c == nil {
		return d
	}
	if c.reg != nil {
		d.Sources = c.reg
	}
	if c.st != nil {
		d.Store = c.st
	}
	if c.mgr != nil {
		d.Collector = c.mgr
		d.Metrics = c.mgr.WriteMetrics
	}
	return d
}

// testReaders are the source types a test reads with; the registered ones
// unless a test replaces them.
var testReaders = collect.Registered

// testSource is server.Deps.Test: one read of src with sec through its
// type's registered reader, bound to the address and pin sec carries. A
// Proxmox source is discovered (cluster identity, node list and the token's
// privileges); a Docker one is read once. It returns codes and counts only.
func testSource(ctx context.Context, src sourcecfg.Source, sec sourcecfg.Secrets) server.TestResult {
	t, ok := testReaders()[src.Type]
	if !ok {
		return server.TestResult{Outcome: "internal"}
	}
	rd, err := t.NewReader(src, sec)
	if err != nil {
		return server.TestResult{Outcome: testReason(ctx, err)}
	}
	if cl, ok := rd.(interface{ Close() }); ok {
		defer cl.Close()
	}
	if ms, ok := rd.(collect.MemberSource); ok {
		id, err := ms.Discover(ctx)
		if err != nil {
			return server.TestResult{Outcome: testReason(ctx, err), Privileges: collect.ExcessPrivileges(err)}
		}
		return server.TestResult{Outcome: "ok", Identity: id.Name, Members: len(id.Members)}
	}
	obs, err := rd.Read(ctx)
	if err != nil {
		return server.TestResult{Outcome: testReason(ctx, err)}
	}
	res := server.TestResult{Outcome: "ok"}
	if cr, ok := rd.(collect.CodeReporter); ok {
		res.Codes = cr.Codes()
	}
	// The Docker counts come from the observation itself: the registered
	// mapper keeps per-scope state (the engine-ID duplicate check) that a
	// test must not touch.
	var o *docker.ObservationV2
	switch v := obs.(type) {
	case docker.ObservationV2:
		o = &v
	case *docker.ObservationV2:
		o = v
	}
	if o != nil {
		res.Identity = o.Engine.ID
		res.Facets = 1 + len(o.Containers) + len(o.Networks) + len(o.Volumes)
	}
	return res
}

// testReason is a test error's plain reason word.
func testReason(ctx context.Context, err error) string {
	var fe *collect.FetchError
	switch {
	case errors.As(err, &fe) && fe.Reason != "":
		return fe.Reason
	case errors.Is(err, sourcecfg.ErrAddressChanged):
		return "address-changed"
	case errors.Is(err, sourcecfg.ErrSecretMissing):
		return "secret-missing"
	case ctx.Err() != nil:
		return collect.ReasonTimeout
	}
	return "internal"
}

// probeTimeout bounds one probe.
const probeTimeout = 10 * time.Second

// errProbe is a probe that read no fingerprint or host key.
var errProbe = errors.New("no fingerprint or host key was read")

// probeSource is server.Deps.Probe: it connects to the address in sp and
// returns what the server offers, for the admin to compare and confirm:
// the SHA-256 of an https server's leaf certificate, or an SSH host key.
// Nothing is sent but the TLS or SSH handshake: no secret, no request, no
// authentication. The address comes from the admin's form; no environment
// proxy is used.
func probeSource(ctx context.Context, sp sourcecfg.Spec) (server.ProbeResult, error) {
	port := sp.Addr.Port()
	switch sp.Addr.Scheme() {
	case sourcecfg.SchemeHTTPS:
		if port == 0 && sp.Type == sourcecfg.TypeProxmox {
			port = sourcecfg.ProxmoxPort
		}
		if port == 0 {
			return server.ProbeResult{}, errProbe
		}
		pin, err := tlsLeafPin(ctx, net.JoinHostPort(sp.Addr.Host(), strconv.Itoa(port)))
		if err != nil {
			return server.ProbeResult{}, errProbe
		}
		return server.ProbeResult{TLSPin: pin}, nil
	case sourcecfg.SchemeSSH:
		if port == 0 {
			port = sourcecfg.SSHPort
		}
		hk, err := dockerssh.ScanHostKey(ctx, net.JoinHostPort(sp.Addr.Host(), strconv.Itoa(port)), probeTimeout)
		if err != nil {
			return server.ProbeResult{}, errProbe
		}
		return server.ProbeResult{HostKeyLine: hk.Line, HostKeyFP: hk.Fingerprint}, nil
	}
	return server.ProbeResult{}, errProbe
}

// tlsLeafPin completes a TLS handshake with hostport and returns the
// SHA-256 of the leaf certificate as upper-case hex pairs joined by colons,
// the form `pvenode cert info` and the exporter's log print, so the admin
// can compare them by eye (sourcecfg takes it with or without colons). The chain is not
// verified on purpose: the probe only shows the fingerprint for the admin
// to compare with the server's own, and nothing is sent over the
// connection, which is closed at once. Every later connection pins it.
func tlsLeafPin(ctx context.Context, hostport string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- reads the fingerprint only; see above
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errProbe
	}
	sum := sha256.Sum256(certs[0].Raw)
	return colonHex(sum[:]), nil
}

// colonHex writes b as upper-case hex pairs joined by colons.
func colonHex(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(b))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
