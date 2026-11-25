// Command atlas-docker-exporter is the Map Goblin Docker exporter. It runs in
// its own small container next to Docker, holds the Docker socket, and
// serves one host's allowlisted container list to Atlas over HTTPS with a
// bearer token:
//
//	atlas-docker-exporter serve        (the default)
//	atlas-docker-exporter healthcheck  (the container HEALTHCHECK)
//	atlas-docker-exporter version
//
// It only ever reads Docker through the engine client's exact GET allowlist
// (/info, /containers/json?all=1, /networks, /volumes). It never asks Docker
// to change anything. v1 keeps only the container name, image (digest
// dropped), state, published ports, network names and the two Compose
// labels; v2 adds the engine ID, name and OS, per-network IPs and MACs,
// named-volume mounts, Traefik host names and port, networks and volumes
// (NFS or CIFS server and path only). Env, commands, bind-mount paths,
// other labels, volume options and IDs never leave the host.
//
// Settings come from the environment, never from flags:
//
//	ATLAS_EXPORTER_TOKEN_FILE  required; the bearer token, owner-only file
//	ATLAS_EXPORTER_LISTEN      default :8486
//	ATLAS_EXPORTER_DOCKER      default unix:///var/run/docker.sock
//	ATLAS_EXPORTER_DOCKER_ALLOW_HTTP  "1" allows an http:// socket proxy on a
//	                           private same-host Docker network
//	ATLAS_EXPORTER_TLS_CERT, ATLAS_EXPORTER_TLS_KEY  optional own certificate
//	ATLAS_EXPORTER_DATA_DIR    default /data; the generated certificate
//	ATLAS_EXPORTER_HOST_SYS    optional; the host's /sys mounted read-only,
//	                           for host MACs and the DMI UUID in /v2/inventory
//
// Routes: GET /v1/containers (the v1 document) and GET /v2/inventory (the
// v2 document: engine identity, containers with network attachments and
// named-volume mounts, networks, volumes with NFS or CIFS targets, gaps).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

const usage = `usage: atlas-docker-exporter [command]

commands:
  serve         serve GET /v1/containers and GET /v2/inventory over HTTPS
                (the default)
  healthcheck   ask this exporter's /v1/containers on localhost with the
                token file (for the container HEALTHCHECK)
  version       print the version
  help          show this message

Settings come from ATLAS_EXPORTER_* environment variables, never from
flags: ATLAS_EXPORTER_TOKEN_FILE (required), ATLAS_EXPORTER_LISTEN
(default :8486), ATLAS_EXPORTER_DOCKER (default
unix:///var/run/docker.sock), ATLAS_EXPORTER_DOCKER_ALLOW_HTTP,
ATLAS_EXPORTER_TLS_CERT and ATLAS_EXPORTER_TLS_KEY, ATLAS_EXPORTER_DATA_DIR
(default /data), ATLAS_EXPORTER_HOST_SYS (optional, the host's /sys mounted
read-only).
`

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	if len(args) > 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch cmd {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		lg := newLogger(stderr)
		cfg, err := loadConfig(getenv)
		if err != nil {
			lg.errorf("refusing to start: %v", err)
			return 1
		}
		if err := serve(ctx, cfg, lg, nil); err != nil {
			lg.errorf("stopped: %v", err)
			return 1
		}
		return 0
	case "healthcheck":
		return runHealthcheck(getenv, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "atlas-docker-exporter: unknown command %q\n%s", clean(cmd), usage)
	return 2
}

// clean replaces control and invisible format characters, and caps the
// length, so text from argv cannot steer the terminal.
func clean(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return cleanText(s)
}

// cleanText replaces control and invisible format characters (bidi
// overrides, zero-width characters, line and paragraph separators) with "?".
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}
