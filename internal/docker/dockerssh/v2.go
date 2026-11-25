package dockerssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// Forced command v2 (A2 design 8.2.3, 16.3). One fixed POSIX sh program:
// every field is selected on the Docker host by an explicit Go template
// (never {{json .}}), mounts are volume names only, bind paths are never
// printed, and each step runs only if the one before succeeded, so the
// final #end line is printed only when every section is whole. Pinned by
// TestSSHCommandPinned.
const forcedCommandV2 = `docker info --format '{"id":{{json .ID}},"name":{{json .Name}},"os":{{json .OSType}}}'` +
	` && echo '#ps'` +
	` && docker ps --all --no-trunc --format '{"name":{{json .Names}},"image":{{json .Image}},"state":{{json .State}},"ports":{{json .Ports}},"project":{{json (.Label "com.docker.compose.project")}},"service":{{json (.Label "com.docker.compose.service")}}}'` +
	` && echo '#net'` +
	` && nets=$(docker network ls -q)` +
	` && printf '%s\n' "$nets" | xargs -r docker network inspect --format '{"net":{{json .Name}},"driver":{{json .Driver}},"internal":{{json .Internal}},"subnets":[{{range $i,$c := .IPAM.Config}}{{if $i}},{{end}}{{json $c.Subnet}}{{end}}]}{{range $k,$v := .Containers}}{{println}}{"net":{{json $.Name}},"ctr":{{json $v.Name}},"ip":{{json $v.IPv4Address}},"ip6":{{json $v.IPv6Address}},"mac":{{json $v.MacAddress}}}{{end}}'` +
	` && echo '#vol'` +
	` && docker volume ls --format '{"name":{{json .Name}},"driver":{{json .Driver}}}'` +
	` && echo '#mnt'` +
	` && ctrs=$(docker ps -aq)` +
	` && printf '%s\n' "$ctrs" | xargs -r docker container inspect --format '{"ctr":{{json .Name}},"vols":[{{range $i,$m := .Mounts}}{{if eq $m.Type "volume"}}{{json $m.Name}},{{end}}{{end}}""]}'` +
	` && echo '#mac'` +
	` && cat /sys/class/net/*/address` +
	` && echo '#end'`

// ForcedCommandV2 returns the exact v2 command for the key's
// authorized_keys command= option.
func ForcedCommandV2() string { return forcedCommandV2 }

// ErrFrom is returned by AuthorizedKeysLineV2 for a from= value it refuses.
var ErrFrom = errors.New("dockerssh: from= must be one IP address or CIDR prefix")

// AuthorizedKeysLineV2 returns the v2 authorized_keys line for pub:
//
//	restrict[,from="<from>"],command="<ForcedCommandV2>" <type> <base64> map-goblin[-comment]
//
// from is opt-in (design 16.3): "" leaves it out; otherwise it must be one
// IP address or CIDR prefix (canonical form is written), the address
// Atlas connects from. The comment rule is AuthorizedKeysLine's.
func AuthorizedKeysLineV2(pub ssh.PublicKey, comment, from string) (string, error) {
	opts := "restrict"
	if from != "" {
		f, ok := normFrom(from)
		if !ok {
			return "", ErrFrom
		}
		opts += `,from="` + f + `"`
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	c := commentPrefix
	if s := safeComment(comment); s != "" {
		c += "-" + s
	}
	return opts + `,command="` + strings.ReplaceAll(forcedCommandV2, `"`, `\"`) + `" ` + key + " " + c, nil
}

// normFrom returns one IP address or CIDR prefix in canonical form.
func normFrom(s string) (string, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return "", false
		}
		return p.Masked().String(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// ReadV2 runs the forced command once and decodes the v2 answer, whole or
// not at all. The command sent is ForcedCommandV2; the host's forced
// command runs whatever is sent. A host that still has the v1 line answers
// with a v1 listing: that is accepted, converted with Caps{} (containers
// only, the collector shows docker.transport-v1), but only when it lists
// at least one container, as an empty answer cannot be told from a
// command that printed nothing. The read time is taken before dialling.
func (c *Collector) ReadV2(ctx context.Context) (docker.ObservationV2, docker.Stats, error) {
	at := c.clock()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	out, err := c.exec(ctx, forcedCommandV2)
	if errors.Is(err, errOutCap) {
		return docker.ObservationV2{}, docker.Stats{}, docker.ErrOverLimit
	}
	if err != nil {
		dl, _ := ctx.Deadline()
		if (ctx.Err() != nil || !c.clock().Before(dl)) && !errors.Is(err, ErrHostKey) && !errors.Is(err, ErrAuth) {
			return docker.ObservationV2{}, docker.Stats{}, ErrTimeout
		}
		return docker.ObservationV2{}, docker.Stats{}, err
	}
	return decodeAnswer(c.host, out, at)
}

// decodeAnswer decodes a v2 answer, or a non-empty v1 listing.
func decodeAnswer(host string, out []byte, at time.Time) (docker.ObservationV2, docker.Stats, error) {
	if docker.SSHV2Framed(out) {
		return docker.DecodeSSHV2(host, bytes.NewReader(out), at)
	}
	if len(out) == 0 {
		return docker.ObservationV2{}, docker.Stats{}, docker.ErrResponse
	}
	v1, err := docker.DecodePS(host, bytes.NewReader(out), at)
	if err != nil || len(v1.Containers) == 0 {
		return docker.ObservationV2{}, docker.Stats{}, docker.ErrResponse
	}
	o, err := docker.V2FromV1(v1)
	return o, docker.Stats{}, err
}

// ErrNoAnswer is returned by SelfCheck when the key's forced command ran
// (the probe was not executed) but gave no answer: the Docker daemon is
// down, a v1 line on a host with no containers printed nothing, or a
// restricting wrapper refused the probe and echoed its text back
// (SSH_ORIGINAL_COMMAND). The check is unknown, never a pass and never
// ssh-unrestricted: the source is not used.
var ErrNoAnswer = errors.New("dockerssh: the forced command ran but gave no answer")

// SelfCheck is the SSH self-check verdict (design 8.2.3): what the key
// was allowed to do that a locked-down key must not.
type SelfCheck struct {
	// PTY: a pty request was granted.
	PTY bool
	// Tunnel: a direct-tcpip channel was opened, or refused for any reason
	// other than "administratively prohibited" or an unknown channel type
	// (a connect failure means forwarding is permitted).
	Tunnel bool
	// Command: the key ran the probe command itself (the joined marker,
	// which only running the probe prints, came back: the key's forced
	// command is missing, or runs what is asked), or the command exited 0
	// with an answer that is not the forced command's and not an echo of
	// the probe's text (the forced command was changed).
	Command bool
	// V1: the forced command is the v1 line (containers only).
	V1 bool
}

// Restricted reports whether the key passed every check.
func (s SelfCheck) Restricted() bool { return !s.PTY && !s.Tunnel && !s.Command }

// Reason is the Failed reason the verdict stands for ("" when restricted).
func (s SelfCheck) Reason() string {
	if s.Restricted() {
		return ""
	}
	return reasonSSHUnrestricted
}

// Code is the Needs-you code the verdict raises ("" when restricted).
func (s SelfCheck) Code() string {
	if s.Restricted() {
		return ""
	}
	return codeSSHUnrestricted
}

const (
	reasonSSHUnrestricted = "ssh-unrestricted"
	codeSSHUnrestricted   = "docker.ssh-unrestricted"
	// tunnelProbe is the target of the direct-tcpip probe: the host's own
	// port 1, which nothing listens on.
	tunnelProbe = "127.0.0.1:1"
	// execProbePrefix starts the marker the exec probe prints. The forced
	// command never prints it (it ignores what is asked), so seeing it
	// means the key ran the asked command.
	execProbePrefix = "map-goblin-selfcheck-"
)

// execProbe is one self-check's probe: the command sent, and the marker
// only running it prints. The command passes the prefix and the random
// digits to printf as two arguments, so its text never holds the joined
// marker: a wrapper that echoes SSH_ORIGINAL_COMMAND shows the text (the
// digits after a space), never the marker.
type execProbe struct {
	cmd    string // printf %s%s <prefix> <digits>
	marker string // <prefix><digits>
	digits string
}

// newExecProbe returns a fresh probe with 16 random hex digits, so no
// earlier output can be mistaken for this check's.
func newExecProbe() (execProbe, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return execProbe{}, err
	}
	d := hex.EncodeToString(b[:])
	return execProbe{cmd: "printf %s%s " + execProbePrefix + " " + d, marker: execProbePrefix + d, digits: d}, nil
}

// SelfCheck asks, on one connection: a direct-tcpip channel to the host's
// own port 1 (must be refused as prohibited), a pty on a session (must be
// refused), and an exec of "printf %s%s <prefix> <digits>" on that
// session, the digits fresh and random. A locked-down key runs its forced
// command instead, so the joined marker must never come back, and the
// answer must be the forced command's (v2, or a non-empty v1). The
// outcomes are distinct:
//
//   - the marker in the output: the key ran the asked command (Command);
//   - stdout or stderr over its cap: docker.ErrOverLimit (reason
//     over-limit), never ssh-unrestricted;
//   - the probe's digits without the marker: a restricting wrapper echoed
//     SSH_ORIGINAL_COMMAND and ran nothing: ErrNoAnswer, unknown;
//   - no marker, and the forced command could not answer (a non-zero exit,
//     or nothing printed: the Docker daemon is down, or a v1 line on a host
//     with no containers): ErrNoAnswer, unknown, never ssh-unrestricted;
//   - no marker, exit 0, an answer that does not decode: Command (the
//     forced command was changed).
//
// A granted pty or tunnel is a verdict whatever the exec gave. Every
// error fails closed: the source is not used. It runs at Test and at
// start; an error is a failed check (unknown), never a pass.
func (c *Collector) SelfCheck(ctx context.Context) (SelfCheck, error) {
	var v SelfCheck
	probe, err := newExecProbe()
	if err != nil {
		return v, ErrRead
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	s, err := c.connect(ctx)
	if err != nil {
		return v, err
	}
	defer s.close()

	conn, err := s.client.DialContext(ctx, "tcp", tunnelProbe)
	if err == nil {
		_ = conn.Close()
		v.Tunnel = true
	} else {
		var oce *ssh.OpenChannelError
		if !errors.As(err, &oce) {
			return SelfCheck{}, ErrRead
		}
		v.Tunnel = oce.Reason != ssh.Prohibited && oce.Reason != ssh.UnknownChannelType
	}

	sess, err := s.client.NewSession()
	if err != nil {
		return SelfCheck{}, ErrRead
	}
	defer sess.Close()
	v.PTY = sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}) == nil
	stdout := &capWriter{max: docker.MaxResponseBytes, keep: true, abort: s.abort}
	stderr := &capWriter{max: maxStderr, abort: s.abort}
	sess.Stdout, sess.Stderr = stdout, stderr
	err = sess.Run(probe.cmd)
	out := stdout.buf.Bytes()
	if bytes.Contains(out, []byte(probe.marker)) {
		v.Command = true
		return v, nil
	}
	// unknown is the verdict when the exec settled nothing: a pty or a
	// tunnel still stands, otherwise the check is unknown (err).
	unknown := func(err error) (SelfCheck, error) {
		if v.PTY || v.Tunnel {
			return v, nil
		}
		return SelfCheck{}, err
	}
	if stdout.over || stderr.over {
		return unknown(docker.ErrOverLimit)
	}
	noAnswer := func() (SelfCheck, error) { return unknown(ErrNoAnswer) }
	if bytes.Contains(out, []byte(probe.digits)) {
		return noAnswer()
	}
	if err != nil {
		var exitErr *ssh.ExitError
		var missing *ssh.ExitMissingError
		if !errors.As(err, &exitErr) && !errors.As(err, &missing) {
			return SelfCheck{}, ErrRead
		}
		return noAnswer()
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return noAnswer()
	}
	o, _, derr := decodeAnswer(c.host, out, c.clock())
	switch {
	case derr != nil:
		v.Command = true
	case !o.Caps.Engine:
		v.V1 = true
	}
	return v, nil
}

// HostKey is a server host key as Test shows it for the admin to confirm.
type HostKey struct {
	// Line is the authorized_keys form, `<type> <base64>`, which Config
	// HostKey accepts.
	Line string
	// Fingerprint is `SHA256:<base64>`, as ssh-keygen -lf prints it.
	Fingerprint string
}

// ErrNoHostKey is returned by ScanHostKey when no key was offered.
var ErrNoHostKey = errors.New("dockerssh: no host key received")

// ScanHostKey connects to addr and returns the host key the server offers,
// without authenticating: the handshake is ended once the key is seen.
// Test only displays it; the admin confirms it with the password and it is
// never accepted automatically. Only ed25519, ECDSA and RSA-SHA2 host keys
// are asked for.
func ScanHostKey(ctx context.Context, addr string, timeout time.Duration) (HostKey, error) {
	if !validAddr(addr) {
		return HostKey{}, ErrConfig
	}
	if timeout <= 0 || timeout > time.Minute {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return HostKey{}, ErrRead
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var got ssh.PublicKey
	seen := errors.New("seen")
	cfg := &ssh.ClientConfig{
		User: "map-goblin-scan",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return seen
		},
		HostKeyAlgorithms: algosAny,
		BannerCallback:    func(string) error { return nil },
		Timeout:           timeout,
	}
	_, _, _, _ = ssh.NewClientConn(conn, addr, cfg)
	if got == nil {
		return HostKey{}, ErrNoHostKey
	}
	if _, cert := got.(*ssh.Certificate); cert || algosForKeyType(got.Type()) == nil {
		return HostKey{}, ErrNoHostKey
	}
	sum := sha256.Sum256(got.Marshal())
	return HostKey{
		Line:        strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))),
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
	}, nil
}

// ReasonFor maps a ReadV2 or SelfCheck error to the collector's Failed
// reason (a plain code word, collect.Reason*).
func ReasonFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrHostKey):
		return "host-key"
	case errors.Is(err, ErrAuth):
		return "auth"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, docker.ErrOverLimit):
		return "over-limit"
	case errors.Is(err, ErrNoAnswer):
		return "bad-response"
	case errors.Is(err, ErrRead):
		return "unreachable"
	case errors.Is(err, ErrConfig), errors.Is(err, ErrKey):
		return "internal"
	}
	return "bad-response"
}
