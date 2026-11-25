// Package dockerssh reads one host's Docker engine over SSH with a
// locked-down key: the host's authorized_keys line carries `restrict` and a
// forced command whose Go templates allowlist the fields on the host, so
// Env, bind paths and other labels never leave it. v1 (ForcedCommand,
// Read) lists containers; v2 (ForcedCommandV2, ReadV2) adds the engine
// identity, networks, attachments, volumes, named-volume mounts and host
// MACs. SelfCheck refuses a key that allows a pty, a tunnel or another
// command.
//
// The collector accepts only the pinned server key (never known_hosts, never
// an "ignore" callback), opens a single session with no PTY, no agent or port
// forwarding, no environment and no subsystem, runs the one command, caps
// time and output, and decodes the answer with docker.DecodePS. It never
// logs, prints or returns key material, and its errors carry no content from
// the server.
package dockerssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// forcedCommand is the only command the key may run. Each member is a JSON
// string produced by docker's own json template function.
const forcedCommand = `docker ps --all --no-trunc --format '{"name":{{json .Names}},"image":{{json .Image}},"state":{{json .State}},"ports":{{json .Ports}},"networks":{{json .Networks}},"project":{{json (.Label "com.docker.compose.project")}},"service":{{json (.Label "com.docker.compose.service")}}}'`

// ForcedCommand returns the exact command to put in the key's
// authorized_keys `command=` option. The sshd forced command overrides
// whatever the client asks for, so this is also the only thing the key can
// do.
func ForcedCommand() string { return forcedCommand }

// commentPrefix starts every authorized_keys comment Atlas writes.
const commentPrefix = "map-goblin"

// maxCommentBytes caps the caller's part of the key comment.
const maxCommentBytes = 64

// AuthorizedKeysLine returns the authorized_keys line for pub:
//
//	restrict,command="<ForcedCommand>" <type> <base64> map-goblin[-comment]
//
// `restrict` turns off PTY allocation and agent, port and X11 forwarding,
// and the forced command (with `"` escaped as `\"`) is all the key can run.
// The comment keeps only letters, digits, '.', '_' and '-' (other bytes are
// dropped) and is capped, so a caller's text can never add an option or a
// second line.
func AuthorizedKeysLine(pub ssh.PublicKey, comment string) string {
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	c := commentPrefix
	if s := safeComment(comment); s != "" {
		c += "-" + s
	}
	return `restrict,command="` + strings.ReplaceAll(forcedCommand, `"`, `\"`) + `" ` + key + " " + c
}

func safeComment(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; alnum(c) || c == '.' || c == '_' || c == '-' {
			if b.Len() == maxCommentBytes {
				break
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// Errors. None carries key material, a server message or command output.
var (
	ErrConfig  = errors.New("dockerssh: invalid source configuration")
	ErrKey     = errors.New("dockerssh: private key file refused")
	ErrExists  = errors.New("dockerssh: key file already exists")
	ErrHostKey = errors.New("dockerssh: server host key does not match the pin")
	ErrTimeout = errors.New("dockerssh: read timed out")
	ErrRead    = errors.New("dockerssh: ssh read failed")
	ErrExit    = errors.New("dockerssh: remote command failed")
	ErrOutput  = errors.New("dockerssh: remote command output refused")
	// ErrAuth means the server refused the key. It is also ErrRead, as v1
	// callers knew it.
	ErrAuth error = authError{}
)

type authError struct{}

func (authError) Error() string        { return "dockerssh: the server refused the key" }
func (authError) Is(target error) bool { return target == ErrRead }

// GenerateKey writes a new ed25519 private key in OpenSSH PEM form,
// unencrypted, to path, which must not exist yet (the file is created with
// O_EXCL and mode 0600, so an existing file or symlink is never replaced). It
// returns the public half for AuthorizedKeysLine.
func GenerateKey(path string) (ssh.PublicKey, error) {
	if path == "" {
		return nil, ErrConfig
	}
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrKey
	}
	blk, err := ssh.MarshalPrivateKey(priv, commentPrefix)
	if err != nil {
		return nil, ErrKey
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		return nil, ErrKey
	}
	data := pem.EncodeToMemory(blk)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrExists
		}
		return nil, ErrKey
	}
	// The file is ours from here on, so a failed write removes it.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, ErrKey
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, ErrKey
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, ErrKey
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, ErrKey
	}
	return pub, nil
}

// Config names one approved SSH source.
//
//   - Addr is host:port of the Docker host's sshd.
//   - User is the account the locked-down key is installed for.
//   - Host is the approved host label put on the Observation.
//   - Key is the private key as a value (from the sealed source registry);
//     exactly one of Key and KeyFile is set. It is copied at New and never
//     printed: formatting a Config with any verb shows no key.
//   - KeyFile is the private key: a regular file readable by its owner only
//     (mode & 0o077 == 0), unencrypted (a passphrase-protected key is
//     refused, as the collector runs unattended). Its content is never
//     printed, logged or returned.
//   - HostKey pins the server's host key. It is either an authorized_keys
//     style line, `ssh-ed25519 AAAA… [comment]` (for example the host's
//     /etc/ssh/ssh_host_ed25519_key.pub), or a SHA-256 fingerprint,
//     `SHA256:<base64>`, alone or as the whole line `ssh-keygen -lf` prints
//     (`256 SHA256:<base64> comment (ED25519)`). A bare fingerprint does not
//     say which key type it names, so the collector then prefers ed25519;
//     prefer the line or the full ssh-keygen output for a host whose pinned
//     key is not ed25519.
//   - Timeout bounds the whole read (dial, handshake, command, output). Zero
//     or anything over a minute means 10 s.
type Config struct {
	Addr, User, Host, KeyFile, HostKey string
	Key                                docker.Secret `json:"-"`
	Timeout                            time.Duration
}

// Format prints a Config without its key, for every verb.
func (c Config) Format(f fmt.State, _ rune) {
	key := "not set"
	if c.Key.IsSet() {
		key = "set"
	}
	fmt.Fprintf(f, "dockerssh.Config{Addr:%q User:%q Host:%q KeyFile:%q Key:%s}", c.Addr, c.User, c.Host, c.KeyFile, key)
}

// Collector holds one validated SSH source. It is safe for concurrent use.
type Collector struct {
	addr    string
	user    string
	host    string
	signer  ssh.Signer
	pin     [sha256.Size]byte
	algos   []string
	timeout time.Duration
	clock   func() time.Time
}

// String names the collector without any key material, so formatting a
// Collector (with any verb) can never print the private key.
func (c Collector) String() string { return "dockerssh.Collector(" + c.host + ")" }

// GoString is String for the %#v verb.
func (c Collector) GoString() string { return c.String() }

// Format prints String for every verb, so no verb (%d, %x on the struct)
// can reach the signer.
func (c Collector) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

const (
	defaultTimeout = 10 * time.Second
	maxKeyFile     = 16 << 10
	maxHostKey     = 16 << 10
	maxStderr      = 64 << 10
	maxUser        = 32
)

// New validates cfg and loads the private key.
func New(cfg Config) (*Collector, error) {
	if !validAddr(cfg.Addr) || !validUser(cfg.User) || !docker.ValidHost(cfg.Host) {
		return nil, ErrConfig
	}
	pin, algos, ok := parseHostKey(cfg.HostKey)
	if !ok {
		return nil, ErrConfig
	}
	if cfg.Key.IsSet() == (cfg.KeyFile != "") {
		if !cfg.Key.IsSet() {
			return nil, ErrKey
		}
		return nil, ErrConfig
	}
	var signer ssh.Signer
	var err error
	if cfg.Key.IsSet() {
		signer, err = parseSecretKey(cfg.Key, parseKey)
	} else {
		signer, err = loadKey(cfg.KeyFile)
	}
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = defaultTimeout
	}
	return &Collector{
		addr: cfg.Addr, user: cfg.User, host: cfg.Host,
		signer: signer, pin: pin, algos: algos, timeout: timeout,
		clock: time.Now,
	}, nil
}

// validAddr accepts host:port with a decimal port 1..65535 and a host of
// letters, digits, '.', '-', or an IP literal (IPv6 in brackets).
func validAddr(s string) bool {
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" || len(h) > 253 || p == "" || p[0] == '0' || len(p) > 5 {
		return false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return false
	}
	if strings.Contains(h, ":") { // IPv6: must be a literal, no zone
		ip := net.ParseIP(h)
		return ip != nil && !strings.Contains(h, "%") && "["+h+"]:"+p == s
	}
	if !alnum(h[0]) || !alnum(h[len(h)-1]) {
		return false
	}
	for i := range len(h) {
		if c := h[i]; !alnum(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// validUser accepts [a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}.
func validUser(s string) bool {
	if s == "" || len(s) > maxUser || !(alnum(s[0]) || s[0] == '_') {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// Host-key algorithms per pinned key type. SHA-1 "ssh-rsa" signatures,
// DSA, certificates and security-key types are never offered.
var (
	algosED25519 = []string{ssh.KeyAlgoED25519}
	algosECDSA   = []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521}
	algosRSA     = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	algosAny     = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
)

func algosForKeyType(t string) []string {
	switch t {
	case ssh.KeyAlgoED25519:
		return algosED25519
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return []string{t}
	case ssh.KeyAlgoRSA:
		return algosRSA
	}
	return nil
}

// parseHostKey turns the HostKey setting into the SHA-256 of the pinned
// key's wire form and the host-key algorithms to offer. A refusal returns
// nothing partial.
func parseHostKey(s string) (pin [sha256.Size]byte, algos []string, ok bool) {
	if pin, algos, ok = parsePin(s); !ok {
		return [sha256.Size]byte{}, nil, false
	}
	return pin, algos, true
}

func parsePin(s string) (pin [sha256.Size]byte, algos []string, ok bool) {
	if len(s) > maxHostKey {
		return pin, nil, false
	}
	for i := range len(s) {
		if c := s[i]; (c < ' ' || c > '~') && c != '\n' && c != '\r' && c != '\t' {
			return pin, nil, false
		}
	}
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "\r\n") {
		return pin, nil, false
	}
	f := strings.Fields(s)
	switch {
	case len(f) == 1 && strings.HasPrefix(f[0], "SHA256:"):
		if !fingerprint(f[0], &pin) {
			return pin, nil, false
		}
		return pin, algosAny, true
	case len(f) >= 3 && strings.HasPrefix(f[1], "SHA256:"):
		// ssh-keygen -lf: "<bits> SHA256:<b64> [comment ...] (<TYPE>)".
		if !digits(f[0]) || !fingerprint(f[1], &pin) {
			return pin, nil, false
		}
		switch f[len(f)-1] {
		case "(ED25519)":
			algos = algosED25519
		case "(ECDSA)":
			algos = algosECDSA
		case "(RSA)":
			algos = algosRSA
		default:
			return pin, nil, false
		}
		return pin, algos, true
	case len(f) >= 2:
		raw, err := base64.StdEncoding.Strict().DecodeString(f[1])
		if err != nil {
			return pin, nil, false
		}
		pub, err := ssh.ParsePublicKey(raw)
		if err != nil || pub.Type() != f[0] {
			return pin, nil, false
		}
		if _, cert := pub.(*ssh.Certificate); cert {
			return pin, nil, false
		}
		if algos = algosForKeyType(pub.Type()); algos == nil {
			return pin, nil, false
		}
		return sha256.Sum256(pub.Marshal()), algos, true
	}
	return pin, nil, false
}

func fingerprint(s string, pin *[sha256.Size]byte) bool {
	b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
	if err != nil || len(b) != sha256.Size {
		return false
	}
	copy(pin[:], b)
	return true
}

func digits(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// loadKey reads an unencrypted private key from an owner-only regular file.
func loadKey(path string) (ssh.Signer, error) { return loadKeyWith(path, os.OpenFile) }

// loadKeyWith keeps the open boundary injectable for the file-swap test.
// The open never blocks (a FIFO would otherwise wait for a writer before
// the regular-file check is reached), and the checks judge the opened
// descriptor, never a path a concurrent replacement could change.
func loadKeyWith(path string, open func(string, int, fs.FileMode) (*os.File, error)) (ssh.Signer, error) {
	if path == "" {
		return nil, ErrKey
	}
	f, err := open(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrKey
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > maxKeyFile {
		return nil, ErrKey
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(b) > maxKeyFile {
		return nil, ErrKey
	}
	defer clear(b)
	return parseKey(b)
}

// parseSecretKey parses an inline key with parse and clears the []byte
// copy it made, whatever parse returned, as the engine reader does with
// its TLS key. The signer keeps its own copy of the key material.
func parseSecretKey(k docker.Secret, parse func([]byte) (ssh.Signer, error)) (ssh.Signer, error) {
	b := []byte(k.Reveal())
	defer clear(b)
	return parse(b)
}

// parseKey parses an unencrypted private key of at most maxKeyFile bytes.
func parseKey(b []byte) (ssh.Signer, error) {
	if len(b) == 0 || len(b) > maxKeyFile {
		return nil, ErrKey
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil { // encrypted (*ssh.PassphraseMissingError), malformed or unsupported
		return nil, ErrKey
	}
	return signer, nil
}

// Read runs the forced command once and decodes the listing. The read time
// is taken before dialling, so freshness never overstates. A refused, failed
// or timed-out read is an error, never an empty listing.
func (c *Collector) Read(ctx context.Context) (docker.Observation, error) {
	at := c.clock()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	out, err := c.run(ctx)
	if err != nil {
		// The connection deadline and the context timer fire together;
		// either one having passed makes this a timeout.
		dl, _ := ctx.Deadline()
		if (ctx.Err() != nil || !c.clock().Before(dl)) && !errors.Is(err, ErrHostKey) {
			return docker.Observation{}, ErrTimeout
		}
		return docker.Observation{}, err
	}
	return docker.DecodePS(c.host, bytes.NewReader(out), at)
}

func (c *Collector) run(ctx context.Context) ([]byte, error) {
	out, err := c.exec(ctx, forcedCommand)
	if errors.Is(err, errOutCap) {
		return nil, docker.ErrResponse
	}
	return out, err
}

// errOutCap means the command's standard output passed its cap.
var errOutCap = errors.New("dockerssh: output over its cap")

// session is one authenticated connection; close ends it.
type session struct {
	client *ssh.Client
	abort  func()
	close  func()
}

// connect dials, checks the pinned host key and authenticates. Closing
// the connection is what ends every blocked read or write, on ctx
// cancellation, on the deadline or on an output cap.
func (c *Collector) connect(ctx context.Context) (*session, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, ErrRead
	}
	var once sync.Once
	abort := func() { once.Do(func() { _ = conn.Close() }) }
	stop := context.AfterFunc(ctx, abort)
	fail := func(e error) (*session, error) { stop(); abort(); return nil, e }
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var mismatch atomic.Bool
	cfg := &ssh.ClientConfig{
		User: c.user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(c.signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			sum := sha256.Sum256(key.Marshal())
			if subtle.ConstantTimeCompare(sum[:], c.pin[:]) != 1 {
				mismatch.Store(true)
				return ErrHostKey
			}
			return nil
		},
		HostKeyAlgorithms: c.algos,
		BannerCallback:    func(string) error { return nil },
		Timeout:           c.timeout,
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, c.addr, cfg)
	if err != nil {
		if mismatch.Load() {
			return fail(ErrHostKey)
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return fail(ErrAuth)
		}
		return fail(ErrRead)
	}
	// ssh.NewClient rejects every server-opened channel (no forwarding or
	// agent handler is registered) and refuses every global request.
	client := ssh.NewClient(sc, chans, reqs)
	return &session{client: client, abort: abort, close: func() { _ = client.Close(); stop(); abort() }}, nil
}

// exec runs one command on a new connection and returns its capped
// standard output.
func (c *Collector) exec(ctx context.Context, command string) ([]byte, error) {
	s, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer s.close()
	return s.run(command)
}

// run runs one command in a new session of s.
func (s *session) run(command string) ([]byte, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, ErrRead
	}
	defer sess.Close()
	stdout := &capWriter{max: docker.MaxResponseBytes, keep: true, abort: s.abort}
	stderr := &capWriter{max: maxStderr, abort: s.abort}
	sess.Stdout, sess.Stderr = stdout, stderr
	// No RequestPty, Setenv, RequestSubsystem, Shell or agent request: the
	// session carries one exec of the command and nothing else.
	err = sess.Run(command)
	switch {
	case stdout.over:
		return nil, errOutCap
	case stderr.over:
		return nil, ErrOutput
	case err == nil:
		return stdout.buf.Bytes(), nil
	}
	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	if errors.As(err, &exitErr) || errors.As(err, &missing) {
		return nil, ErrExit
	}
	return nil, ErrRead
}

// capWriter accepts at most max bytes; one more aborts the connection, so a
// hostile server can neither grow memory nor hold the read open.
type capWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	n     int
	max   int
	keep  bool
	over  bool
	abort func()
}

var errCap = errors.New("dockerssh: output cap")

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.over {
		return 0, errCap
	}
	if len(p) > w.max-w.n {
		w.over = true
		w.abort()
		return 0, errCap
	}
	w.n += len(p)
	if w.keep {
		w.buf.Write(p)
	}
	return len(p), nil
}
