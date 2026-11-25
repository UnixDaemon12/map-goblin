package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/docker"
	"github.com/UnixDaemon12/atlas/internal/docker/dockerssh"
	"github.com/UnixDaemon12/atlas/internal/docker/engine"
	"github.com/UnixDaemon12/atlas/internal/docker/exportclient"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// dockerSourceFlags lists, per source, the flags it takes besides -source
// and -host. A flag of another source is refused, so a mistyped command
// never quietly reads something other than what was meant.
var dockerSourceFlags = map[string][]string{
	docker.SourceSSH:      {"addr", "user", "key-file", "host-key"},
	docker.SourceProxy:    {"endpoint", "allow-plain-http", "ca-file", "cert-file", "key-file", "fingerprint"},
	docker.SourceExporter: {"url", "token-file", "fingerprint"},
}

// dockerReader is one approved Docker source, read once.
type dockerReader interface {
	Read(ctx context.Context) (docker.Observation, error)
}

// engineReader adapts the Engine client: it proves the source refuses
// writes before it lists anything.
type engineReader struct{ c *engine.Client }

func (r engineReader) Read(ctx context.Context) (docker.Observation, error) {
	if err := r.c.SelfCheckReadOnly(ctx); err != nil {
		return docker.Observation{}, err
	}
	return r.c.List(ctx)
}

// runDockerPreview makes one read-only container listing of one approved
// Docker host and prints it with aliases. The legend (alias -> real name)
// is printed locally for verification only; nothing is saved or sent.
func runDockerPreview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("docker-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	source := fs.String("source", "", "ssh, proxy or exporter")
	host := fs.String("host", "", "the approved host label (letters, digits, '-', '.')")
	addr := fs.String("addr", "", "ssh: host:port of the Docker host's sshd")
	user := fs.String("user", "", "ssh: the account the locked-down key is installed for")
	keyFile := fs.String("key-file", "", "ssh: the private key (owner-only, unencrypted); proxy: the client certificate's key (owner-only)")
	hostKey := fs.String("host-key", "", "ssh: the pinned host key, an ssh-ed25519 AAAA... line or SHA256:... fingerprint")
	endpoint := fs.String("endpoint", "", "proxy: unix:///path, https://host:port or http://host:port")
	plain := fs.Bool("allow-plain-http", false, "proxy: allow http:// (only for a proxy on a private same-host Docker network, never across a LAN)")
	caFile := fs.String("ca-file", "", "proxy: PEM roots for the proxy's certificate")
	certFile := fs.String("cert-file", "", "proxy: client certificate (mTLS)")
	fp := fs.String("fingerprint", "", "proxy, exporter: SHA-256 of the server's TLS certificate (hex)")
	base := fs.String("url", "", "exporter: https://host:8486")
	tokenFile := fs.String("token-file", "", "exporter: the exporter's token file (owner-only)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	allowed, ok := dockerSourceFlags[*source]
	if !ok {
		fmt.Fprintln(stderr, "atlas docker-preview: --source must be ssh, proxy or exporter")
		return 2
	}
	var stray []string
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "source" && f.Name != "host" && !contains(allowed, f.Name) {
			stray = append(stray, "--"+f.Name)
		}
	})
	if len(stray) != 0 {
		fmt.Fprintf(stderr, "atlas docker-preview: %s not used with --source %s\n", strings.Join(stray, ", "), *source)
		return 2
	}
	var r dockerReader
	var err error
	switch *source {
	case docker.SourceSSH:
		r, err = dockerssh.New(dockerssh.Config{Addr: *addr, User: *user, Host: *host, KeyFile: *keyFile, HostKey: *hostKey})
	case docker.SourceProxy:
		var c *engine.Client
		c, err = engine.New(engine.Config{Endpoint: *endpoint, Host: *host, AllowPlainHTTP: *plain,
			CAFile: *caFile, CertFile: *certFile, KeyFile: *keyFile, Fingerprint: *fp})
		r = engineReader{c}
	case docker.SourceExporter:
		r, err = exportclient.New(exportclient.Config{BaseURL: *base, Host: *host, TokenFile: *tokenFile, Fingerprint: *fp})
	}
	if err != nil {
		fmt.Fprintln(stderr, "atlas docker-preview:", redact.Text(err.Error()))
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	obs, err := r.Read(ctx)
	if err != nil {
		msg := redact.Text(err.Error())
		if errors.Is(err, engine.ErrWritable) {
			msg += "; the proxy must refuse every write (allow only GET /containers/json and /_ping), so Atlas will not use it"
		}
		fmt.Fprintln(stderr, "atlas docker-preview:", msg)
		return 1
	}
	printDockerPreview(stdout, obs)
	return 0
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// printDockerPreview prints the observation with aliases (Container N in
// name order), then the private legend. Every field was checked against
// the decoders' character allowlists, so none can steer the terminal.
func printDockerPreview(w io.Writer, obs docker.Observation) {
	fmt.Fprintf(w, "Docker containers on Host 1, read by %s at %s: %d listed.\n", obs.Source, obs.At.UTC().Format(time.RFC3339), len(obs.Containers))
	if len(obs.Containers) == 0 {
		fmt.Fprintln(w, "  The read worked and listed nothing; that is not proof that no containers run anywhere.")
	}
	for i, c := range obs.Containers {
		fmt.Fprintf(w, "  Container %d: %s, image %s, ports %s, networks %s", i+1, c.State, c.Image, dockerPorts(c.Ports), orNone(strings.Join(c.Networks, ",")))
		if c.Project != "" || c.Service != "" {
			fmt.Fprintf(w, ", compose %s/%s", orNone(c.Project), orNone(c.Service))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, fieldsNote(obs.Source))
	fmt.Fprintln(w, "Legend (private, this terminal only):")
	fmt.Fprintf(w, "  Host 1 = %s\n", obs.Host)
	for i, c := range obs.Containers {
		fmt.Fprintf(w, "  Container %d = %s\n", i+1, c.Name)
	}
}

// fieldsNote says what crossed the network for the source. The ssh source
// and the exporter pick the fields on the Docker host; the Engine list a
// proxy returns carries commands, mounts and every label to Atlas, which
// drops them on arrival.
func fieldsNote(source string) string {
	if source == docker.SourceProxy {
		return "Only these fields are kept. The proxy's container list also carries commands, mounts and all labels to Atlas, which drops them on arrival (environment variables are not in the list)."
	}
	return "Only these fields are read; environment variables, commands, mounts and other labels never leave the host."
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// dockerPorts formats ports the way docker ps does: 0.0.0.0:8080->80/tcp,
// [::]:8080->80/tcp, 8080->80/tcp, or 80/tcp when not published, in the
// observation's own (sorted) order.
func dockerPorts(ps []docker.Port) string {
	if len(ps) == 0 {
		return "(none)"
	}
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		cp := strconv.Itoa(int(p.ContainerPort)) + "/" + p.Proto
		if p.HostPort == 0 {
			out = append(out, cp)
			continue
		}
		hp := strconv.Itoa(int(p.HostPort))
		if p.HostIP != "" {
			hp = net.JoinHostPort(p.HostIP, hp)
		}
		out = append(out, hp+"->"+cp)
	}
	return strings.Join(out, ", ")
}

// runDockerSSHKey writes a new locked-down key for the SSH source and
// prints the authorized_keys line for the Docker host. The private key is
// never printed.
func runDockerSSHKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("docker-ssh-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "the new private key file (must not exist; written 0600)")
	comment := fs.String("comment", "", "a short label added to the key's comment (letters, digits, '.', '_', '-')")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" {
		if *out == "" {
			fmt.Fprintln(stderr, "atlas docker-ssh-key: --out FILE is required")
		}
		return 2
	}
	pub, err := dockerssh.GenerateKey(*out)
	if err != nil {
		msg := redact.Text(err.Error())
		if errors.Is(err, dockerssh.ErrExists) {
			msg += " (Atlas never replaces a key file; choose a new path)"
		}
		fmt.Fprintln(stderr, "atlas docker-ssh-key:", msg)
		return 1
	}
	// The line holds only the public key, the forced command and the
	// comment; it is a plain string by the time it is written.
	line := dockerssh.AuthorizedKeysLine(pub, *comment)
	fmt.Fprintln(stdout, line)
	fmt.Fprintln(stdout, "Add the line above, as one line, to ~/.ssh/authorized_keys of an account on the Docker host that may run docker ps; the key can then run only that one listing, and the private key stays in the file you named (see docs/docker-discovery.md).")
	return 0
}
