package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker/exportclient"
)

// runHealthcheck asks this exporter's own GET /v1/containers on loopback
// with the token file, the way Atlas does, and succeeds on a 200 answer
// that decodes. The image has no shell or curl. It pins the exporter's own
// certificate (read from its file), so the token is never sent to anything
// else that answers on the port. It prints no container data.
func runHealthcheck(getenv func(string) string, stdout, stderr io.Writer) int {
	target, err := healthTarget(getenv("ATLAS_EXPORTER_LISTEN"))
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: ATLAS_EXPORTER_LISTEN is not host:port")
		return 1
	}
	certPath := getenv("ATLAS_EXPORTER_TLS_CERT")
	if certPath == "" {
		dir := getenv("ATLAS_EXPORTER_DATA_DIR")
		if dir == "" {
			dir = defaultData
		}
		certPath = filepath.Join(dir, certName)
	}
	fp, err := certFingerprint(certPath)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: cannot read the exporter's certificate")
		return 1
	}
	c, err := exportclient.New(exportclient.Config{BaseURL: "https://" + target, Host: hostLabel,
		TokenFile: getenv("ATLAS_EXPORTER_TOKEN_FILE"), Fingerprint: fp, Timeout: 5 * time.Second})
	if err != nil {
		if errors.Is(err, exportclient.ErrToken) {
			fmt.Fprintln(stderr, "healthcheck: token file refused")
		} else {
			fmt.Fprintln(stderr, "healthcheck: invalid settings")
		}
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if _, err := c.Read(ctx); err != nil {
		switch {
		case errors.Is(err, exportclient.ErrStatus):
			fmt.Fprintln(stderr, "healthcheck: the exporter did not answer 200")
		case errors.Is(err, exportclient.ErrTransport):
			fmt.Fprintln(stderr, "healthcheck: not answering")
		default:
			fmt.Fprintln(stderr, "healthcheck: answer refused")
		}
		return 1
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

// certFingerprint reads the certificate serve presents from a PEM file:
// the first CERTIFICATE block, skipping any other block before it, the way
// tls.X509KeyPair picks the leaf for serve. So one owner-only file holding
// the key and then the certificate, named by both settings, pins the same
// certificate serve logs (finding M968-D-2).
func certFingerprint(p string) (string, error) {
	b, err := readPEMFile(p, false, true)
	if err != nil {
		return "", err
	}
	defer clear(b) // the file may hold the private key too
	for rest := b; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return "", errCertFile
		}
		if block.Type != "CERTIFICATE" {
			clear(block.Bytes)
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", errCertFile
		}
		return fingerprint(block.Bytes), nil
	}
}

// healthTarget is the host:port to ask: the listen address itself when it
// names one, loopback when it listens on every address.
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
