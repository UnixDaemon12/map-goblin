package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/redact"
)

// runHealthcheck asks this server's /healthz, for container health checks
// (the image has no shell or curl). It connects to the address the server
// listens on (ATLAS_LISTEN), or to loopback when that is every address,
// sends nothing secret, and reads at most a few bytes. With TLS on, the
// certificate is not verified for this local call: it names the public
// host, not the listen address.
func runHealthcheck(getenv func(string) string, stdout, stderr io.Writer) int {
	target, err := healthTarget(getenv("ATLAS_LISTEN"))
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: ATLAS_LISTEN is not host:port")
		return 1
	}
	scheme := "http"
	tr := &http.Transport{Proxy: nil}
	if getenv("ATLAS_TLS_CERT_FILE") != "" {
		scheme = "https"
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- loopback health probe only
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(scheme + "://" + target + "/healthz")
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: not answering")
		return 1
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	// Whatever answers on that port may send control characters: they never
	// reach the terminal. Docker keeps this output in the container's health
	// log, so it is redacted like a log line too.
	said := clean(redact.Text(strings.TrimSpace(string(b))))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "healthcheck: HTTP %d %s\n", resp.StatusCode, said)
		return 1
	}
	fmt.Fprintln(stdout, said)
	return 0
}

// healthTarget is the host:port to ask: the listen address itself when it
// names one (192.0.2.5:8485, [::1]:8485), loopback when it listens on every
// address (:8485, 0.0.0.0:8485, [::]:8485).
func healthTarget(listen string) (string, error) {
	if listen == "" {
		listen = defaultListen
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "", errors.New("not host:port")
	}
	if a, err := netip.ParseAddr(host); host == "" || (err == nil && a.Unmap().Is4() && a.IsUnspecified()) {
		host = "127.0.0.1"
	} else if err == nil && a.IsUnspecified() {
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}
