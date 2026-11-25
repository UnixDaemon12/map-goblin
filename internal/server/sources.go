package server

// The Sources pages (A2 design 11): the list, one source, adding one, and
// the POSTs that test, save, pause, resume, read now, retry, answer an
// identity change, rotate an SSH key and remove a source.
//
// Security rules every handler here keeps:
//   - secrets are write-only: no page, form, error or log line holds a
//     saved or typed secret; pages say only "set" or "not set";
//   - every typed secret is registered with the log scrubber before it is
//     used, and every saved secret after a save (collect.RegisterSecrets);
//   - the admin's password is asked for every change of a credential,
//     address, pin, transport, key or broad-proxy override, for a removal
//     and for an identity answer (16.3); pause, resume, read-now and retry
//     are password-free; under ATLAS_UI_LOCKDOWN the password-needing ones
//     are refused;
//   - a connection test sends saved secrets only to the saved address and
//     pin unless a new secret is typed or the password is given
//     (sourcecfg.TestPlan);
//   - query strings carry only id or type; an id that is not a source is
//     the unknown-path answer;
//   - errors are fixed sentences: sourcecfg's own (which never hold the
//     value), or a fixed one here; never a remote body or the input.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/collect/types"
	"github.com/UnixDaemon12/atlas/internal/docker/dockerssh"
	"github.com/UnixDaemon12/atlas/internal/docker/engine"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
	"golang.org/x/crypto/ssh"
)

// sourceIDPattern is a source ID as a query or form carries it.
var sourceIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,16}-[0-9]{1,7}$`)

// testTimeout bounds one connection test or probe.
const testTimeout = 30 * time.Second

// Fixed sentences of the Sources pages.
const (
	wrongPassword   = "That password is not right."
	needPassword    = "Type your Atlas password to change a credential, an address, a fingerprint, a transport or a key."
	saveFailed      = "Atlas could not save the source. Its log says why."
	testFailed      = "Atlas could not run the test. Its log says why."
	probeFailed     = "Atlas could not read a fingerprint or host key from that address."
	readNowTooSoon  = "A read was asked less than a minute ago. Try again in a minute."
	noPendingAnswer = "This source has no new identity to record."
	clockNoAnswer   = "The clock needs no answer right now."
	keyMade         = "A new SSH key was made. Put the line below on the host in place of the old one."
	notCollecting   = "Saved. The collector is not running, so the source is not read yet. Atlas's log says why."
	typedNotKept    = "Typed secrets are never shown again: type them again to save."
	notParked       = "This source is not stopped. Read now reads it at once."
	probeNoSecret   = "Atlas read only the fingerprint and sent no secret. Check it, paste it, then type the secret again and test."
	resumedByTest   = "Atlas read the source with its saved settings, so reading resumes now."
	decideFailed    = "Atlas could not record that answer. Its log says why."
	settingSecret   = "A setting holds a secret. Secrets go only in their own fields, which are never shown again."
)

// variant is one form of the Add page: a type and its transport.
type variant struct{ Key, Type, Transport, Title string }

var variants = []variant{
	{"proxmox", sourcecfg.TypeProxmox, sourcecfg.TransportAPI, "Proxmox VE (API token)"},
	{"docker-ssh", sourcecfg.TypeDocker, sourcecfg.TransportSSH, "Docker over SSH (locked-down key)"},
	{"docker-proxy", sourcecfg.TypeDocker, sourcecfg.TransportProxy, "Docker through a read-only socket proxy"},
	{"docker-exporter", sourcecfg.TypeDocker, sourcecfg.TransportExporter, "Docker through the Atlas exporter"},
}

func variantOf(typ, transport string) (variant, bool) {
	for _, v := range variants {
		if v.Type == typ && v.Transport == transport {
			return v, true
		}
	}
	return variant{}, false
}

func variantByKey(k string) (variant, bool) {
	for _, v := range variants {
		if v.Key == k {
			return v, true
		}
	}
	return variant{}, false
}

// typedNames are the secrets a form of a transport may type. The SSH key
// is never typed: Atlas generates it.
func typedNames(typ, transport string) []string {
	switch {
	case typ == sourcecfg.TypeProxmox && transport == sourcecfg.TransportAPI:
		return []string{sourcecfg.SecretToken}
	case typ == sourcecfg.TypeDocker && transport == sourcecfg.TransportProxy:
		return []string{sourcecfg.SecretClientKey}
	case typ == sourcecfg.TypeDocker && transport == sourcecfg.TransportExporter:
		return []string{sourcecfg.SecretExporterToken}
	}
	return nil
}

// secretTitle names a secret on a page.
func secretTitle(name string) string {
	switch name {
	case sourcecfg.SecretToken:
		return "API token secret"
	case sourcecfg.SecretSSHKey:
		return "SSH key"
	case sourcecfg.SecretClientKey:
		return "Client key"
	case sourcecfg.SecretExporterToken:
		return "Exporter token"
	}
	return name
}

// --- views -----------------------------------------------------------------

// secretState is one secret's "set" or "not set".
type secretState struct {
	Name, Title string
	Set         bool
}

// formView is a source form as a page shows it: settings only, never a
// secret, and the address only as its Display.
type formView struct {
	ID, Variant, Type, Transport, Title string
	Label, Interval, Address, Pin       string
	User, SSHFrom, CertPEM              string
	AllowBroad, AllowPlainHTTP          bool
	// KeepAddress: the saved address cannot be shown (a unix socket's path
	// is never shown), so the field is empty and an empty field keeps it.
	KeepAddress bool
	// AddressHidden: the saved address holds a secret the scrubber knows,
	// so it is never shown (C6-1); KeepAddress is set with it.
	AddressHidden bool
	Typed         []secretState // the secret fields this form takes
	Env           bool
	SetupCommands []string
	ProxyPaths    []string
	// ProxyConfig and ProxyCompose are the ready-to-paste HAProxy socket
	// proxy (design 8.2.2): exact-path GET ACLs for ProxyPaths, every
	// other request refused with 403.
	ProxyConfig, ProxyCompose string
	// ExporterSetup are the exporter's setup commands (design 16.1).
	ExporterSetup []string
}

// testView is a connection test's result as shown.
type testView struct {
	OK                bool
	Outcome, Text     string
	Identity          string
	Members, Facets   int
	Codes             []string
	Privileges        []string
	TokenID           string
	Decision          string
	ProbeTLS          string
	ProbeHostKeyLine  string
	ProbeHostKeyPrint string
	ProbeTyped        bool
}

// sourceRow is one source in the list.
type sourceRow struct {
	ID, Label, Type, Transport, Address string
	State, StateClass                   string
	LastGood                            string
	CountsKnown                         bool
	Live, Stale, Missing                int
	Secrets                             []secretState
	Env, Removed, Enabled               bool
	Needs                               int
}

// outcomeRow is one committed outcome.
type outcomeRow struct{ When, Scope, Kind, Reason, Facets, Refused, Took string }

// codeRow is one active code, with its fixed-vocabulary detail.
type codeRow struct {
	Code, Scope, Level, Since, Text, Counts string
	Detail                                  []string
}

// scopeRow is one scope's coverage.
type scopeRow struct {
	Scope, Node      string
	Items            int
	ItemsKnown       bool
	LastOK, Complete string
	StaleSince       string
	// NotRead are the areas the scope's last read could not cover, each
	// with why (design 9.3: coverage "not read (why)").
	NotRead []string
}

// runsOn is the Runs on answer for a Docker engine (design 10.4 step 4):
// the engine facet and the guests it may run on.
type runsOn struct {
	Engine string // "scope|native"
	Guests []guestOption
}

// guestOption is one Proxmox guest a Docker engine may run on.
type guestOption struct{ Key, Label string }

// sourceDetail is the source page's data.
type sourceDetail struct {
	Row             sourceRow
	Parked          string
	ParkedText      string
	RunsOn          *runsOn
	PendingIdentity bool
	HasStatus       bool
	Outcomes        []outcomeRow
	Codes           []codeRow
	Coverage        []scopeRow
	Identity        sourcecfg.Identity
	AuthorizedKeys  string
	Form            formView
	Test            *testView
	Collecting      bool
}

// sourcesList is the list page's data.
type sourcesList struct {
	Available bool
	Rows      []sourceRow
	Variants  []variant
}

// newSourceData is the Add page's data.
type newSourceData struct {
	Available bool
	Variants  []variant
	Form      *formView
	Test      *testView
}

// --- helpers ---------------------------------------------------------------

// sourceOf returns the source a request's id names, or false: a missing or
// malformed id, or one that is not a source, is the unknown-path answer.
func (s *Server) sourceOf(id string) (sourcecfg.Source, bool) {
	if s.deps.Sources == nil || !sourceIDPattern.MatchString(id) {
		return sourcecfg.Source{}, false
	}
	return s.deps.Sources.Source(id)
}

// queryID is the request's single id query value, or "".
func queryID(r *http.Request) string {
	vals := r.URL.Query()["id"]
	if len(vals) != 1 {
		return ""
	}
	return vals[0]
}

// verifyPassword checks the admin password in the form's password field
// under the sign-in throttle, as the Account page does (passwordPost):
// Begin counts the attempt before the slow check, and a right one is
// taken back. It returns "" and 0 when right, else the sentence and status.
func (s *Server) verifyPassword(r *http.Request) (string, int) {
	addr := s.clientAddr(r)
	if ok, wait := s.throttle.Begin(addr); !ok {
		return fmt.Sprintf("Too many failed attempts. Try again in %s.", tryAgainIn(wait)), http.StatusTooManyRequests
	}
	h, st := s.currentHash()
	if st != adminSet || !h.Verify(r.PostFormValue("password")) {
		s.deps.Logf("warn", "wrong password for a source change from %s", addr)
		return wrongPassword, http.StatusUnauthorized
	}
	s.throttle.Succeed(addr)
	return "", 0
}

// registerSecret hands a value to the log scrubber, when one is wired.
func (s *Server) registerSecret(v string) {
	if s.deps.RegisterSecret != nil {
		s.deps.RegisterSecret(v)
	}
}

// registerTyped registers every form of each typed secret (design 7.1)
// before anything uses it.
//
// Only a value that passes its field's check is registered: a refused value
// is never used, and registering it would let a request mask any text it
// chose in the log and on pages (security review of 40d2d26, medium).
func (s *Server) registerTyped(sp sourcecfg.Spec, typed map[string]sourcecfg.Secret) {
	src := sourcecfg.Source{Spec: sp}
	for name, v := range typed {
		if sourcecfg.CheckSecret(name, v) != nil {
			continue
		}
		for _, f := range sourcecfg.ScrubForms(src, name, v) {
			s.registerSecret(f)
		}
	}
}

// maxFreeTyped bounds the distinct valid secrets that connection tests
// without the password may register for masking in one run of Atlas.
const maxFreeTyped = 32

// refusedFreeTyped is the answer once that budget is spent.
const refusedFreeTyped = "Enter your password to test another new secret: too many were tested without it since Atlas started."

// allowFreeTyped spends the password-free budget on the valid typed
// secrets not seen before, all or nothing.
func (s *Server) allowFreeTyped(typed map[string]sourcecfg.Secret) bool {
	var fresh [][32]byte
	s.typedMu.Lock()
	defer s.typedMu.Unlock()
	for name, v := range typed {
		if v.IsZero() || sourcecfg.CheckSecret(name, v) != nil {
			continue
		}
		k := sha256.Sum256(append([]byte(name+"\x00"), v.Reveal()...))
		if !s.freeTyped[k] && !slices.Contains(fresh, k) {
			fresh = append(fresh, k)
		}
	}
	if len(s.freeTyped)+len(fresh) > maxFreeTyped {
		return false
	}
	if s.freeTyped == nil {
		s.freeTyped = map[[32]byte]bool{}
	}
	for _, k := range fresh {
		s.freeTyped[k] = true
	}
	return true
}

// registerSaved registers every saved and environment secret (design 7.1,
// after every save). Its error is logged by kind only.
func (s *Server) registerSaved() {
	if s.deps.Sources == nil || s.deps.RegisterSecret == nil {
		return
	}
	if err := collect.RegisterSecrets(s.deps.Sources, s.deps.RegisterSecret); err != nil {
		s.deps.Logf("error", "a saved source secret does not open (code %s)", collect.CodeSourcesDamaged)
	}
}

// sourceError is the status and sentence a registry error shows. sourcecfg
// errors are fixed sentences that never hold a value; anything else gets a
// fixed sentence here.
func sourceError(err error, fallback string) (int, string) {
	switch {
	case errors.Is(err, sourcecfg.ErrRetype):
		return http.StatusConflict, sourcecfg.RetypeMessage
	case errors.Is(err, sourcecfg.ErrInvalid):
		return http.StatusBadRequest, sentence(err.Error())
	case errors.Is(err, sourcecfg.ErrEnvManaged), errors.Is(err, sourcecfg.ErrRemoved),
		errors.Is(err, sourcecfg.ErrScopeCap), errors.Is(err, sourcecfg.ErrTooMany),
		errors.Is(err, sourcecfg.ErrSecretMissing), errors.Is(err, sourcecfg.ErrAddressChanged):
		return http.StatusConflict, sentence(err.Error())
	case errors.Is(err, sourcecfg.ErrDamaged):
		return http.StatusServiceUnavailable, sentence(sourcecfg.ErrDamaged.Error())
	case errors.Is(err, sourcecfg.ErrOtherKey):
		return http.StatusServiceUnavailable, sentence(sourcecfg.ErrOtherKey.Error())
	}
	return http.StatusInternalServerError, fallback
}

// sentence capitalises a fixed lower-case message and ends it with a stop.
func sentence(m string) string {
	if m == "" {
		return m
	}
	m = strings.ToUpper(m[:1]) + m[1:]
	if !strings.HasSuffix(m, ".") {
		m += "."
	}
	return m
}

// errKind names an error for the log by its kind only: a sentinel's fixed
// text, never anything an error may wrap.
func errKind(err error) string {
	for _, k := range []error{sourcecfg.ErrDamaged, sourcecfg.ErrOtherKey, sourcecfg.ErrNotFound, sourcecfg.ErrRemoved,
		sourcecfg.ErrEnvManaged, sourcecfg.ErrRetype, sourcecfg.ErrScopeCap, sourcecfg.ErrTooMany,
		sourcecfg.ErrSecretMissing, sourcecfg.ErrAddressChanged, sourcecfg.ErrInvalid,
		collect.ErrNotRunning, collect.ErrReadNow, collect.ErrNoPending, collect.ErrConfig, collect.ErrNotParked,
		collect.ErrNoScope} {
		if errors.Is(err, k) {
			return strconv.Quote(k.Error())
		}
	}
	return "an unexpected error"
}

// formSpec reads a source form: its spec, its typed secrets (only the
// fields its transport takes, blank ones left out) and the address as
// typed. The address is parsed here; a bad one is an ErrInvalid sentence.
// An empty address on a saved source's form keeps the saved address (a
// unix socket's path is never shown, so its form holds none). The form
// takes no CA: a proxy pins its certificate (sourcecfg refuses a CA beside
// the pin).
func formSpec(r *http.Request, old *sourcecfg.Source) (sourcecfg.Spec, map[string]sourcecfg.Secret, string, error) {
	f := func(k string) string { return r.PostFormValue(k) }
	sp := sourcecfg.Spec{Type: f("type"), Transport: f("transport"), Label: f("label"),
		Pin: strings.TrimSpace(f("pin")), User: strings.TrimSpace(f("user")), SSHFrom: strings.TrimSpace(f("sshfrom")),
		CertPEM:    strings.TrimSpace(f("certpem")),
		AllowBroad: f("allowbroad") == "1", AllowPlainHTTP: f("allowplainhttp") == "1", Enabled: true}
	if _, ok := variantOf(sp.Type, sp.Transport); !ok {
		return sp, nil, "", fmt.Errorf("%w: the source type is not one Atlas reads", sourcecfg.ErrInvalid)
	}
	if iv := strings.TrimSpace(f("interval")); iv != "" {
		n, err := strconv.Atoi(iv)
		if err != nil || n < 0 {
			return sp, nil, "", fmt.Errorf("%w: the interval must be from 60 to 3600 seconds, or 0 for the default", sourcecfg.ErrInvalid)
		}
		sp.Interval = n
	}
	raw := strings.TrimSpace(f("address"))
	if raw == "" && old != nil && !old.Removed && old.Type == sp.Type && old.Transport == sp.Transport {
		sp.Addr = old.Addr
	} else {
		a, err := sourcecfg.ParseAddress(raw)
		if err != nil {
			return sp, nil, "", err
		}
		sp.Addr = a
	}
	typed := map[string]sourcecfg.Secret{}
	for _, name := range typedNames(sp.Type, sp.Transport) {
		v := strings.TrimSpace(f(name))
		if v == "" {
			continue
		}
		if name == sourcecfg.SecretClientKey {
			v += "\n"
		}
		typed[name] = sourcecfg.NewSecret(v)
	}
	return sp, typed, raw, nil
}

// needsPin says whether a spec's transport and address take a pin.
func needsPin(sp sourcecfg.Spec) bool {
	switch {
	case sp.Type == sourcecfg.TypeProxmox:
		return true
	case sp.Transport == sourcecfg.TransportSSH, sp.Transport == sourcecfg.TransportExporter:
		return true
	case sp.Transport == sourcecfg.TransportProxy:
		return sp.Addr.Scheme() == sourcecfg.SchemeHTTPS
	}
	return false
}

// credentialChange says whether saving sp over old (nil: a new source)
// changes a credential or where one goes (design 7.2): a new source, a
// typed secret, a generated key, another transport, address, pin, token ID
// or client certificate, or the broad-proxy override switched on.
func credentialChange(old *sourcecfg.Source, sp sourcecfg.Spec, typed bool) bool {
	if old == nil || typed {
		return true
	}
	return old.Transport != sp.Transport || !old.Addr.Same(sp.Addr) || old.Pin != sp.Pin || old.User != sp.User ||
		old.CAPEM != sp.CAPEM || old.CertPEM != sp.CertPEM || (sp.AllowBroad && !old.AllowBroad)
}

// echoBase is, per form variant, a spec of documentation values that
// passes sourcecfg.Validate: a typed field is echoed only when this spec
// with that field put in still passes, so the field passes its own rule as
// sourcecfg judges it.
var echoBase = func() map[string]sourcecfg.Spec {
	addr := func(s string) sourcecfg.Address {
		a, err := sourcecfg.ParseAddress(s)
		if err != nil {
			panic("echoBase: " + s)
		}
		return a
	}
	pin := strings.Repeat("0", 64)
	return map[string]sourcecfg.Spec{
		"proxmox": {Type: sourcecfg.TypeProxmox, Transport: sourcecfg.TransportAPI, Addr: addr("https://192.0.2.10:8006"),
			User: "atlas@pve!atlas", Pin: pin},
		"docker-ssh": {Type: sourcecfg.TypeDocker, Transport: sourcecfg.TransportSSH, Addr: addr("ssh://192.0.2.10:22"),
			User: "atlas", Pin: "SHA256:" + strings.Repeat("A", 43)},
		"docker-proxy": {Type: sourcecfg.TypeDocker, Transport: sourcecfg.TransportProxy, Addr: addr("https://192.0.2.10:2376"),
			Pin: pin},
		"docker-exporter": {Type: sourcecfg.TypeDocker, Transport: sourcecfg.TransportExporter,
			Addr: addr("https://192.0.2.10:8486"), Pin: pin},
	}
}()

// fieldOK reports whether a field passes its own rule on a form variant.
func fieldOK(variant string, set func(*sourcecfg.Spec)) bool {
	b, ok := echoBase[variant]
	if !ok {
		return false
	}
	set(&b)
	_, err := sourcecfg.Validate(b)
	return err == nil
}

// secretFields are every secret field a source form may post.
var secretFields = []string{sourcecfg.SecretToken, sourcecfg.SecretSSHKey, sourcecfg.SecretClientKey,
	sourcecfg.SecretExporterToken}

// postedSecrets are every form (design 7.1) of every value posted in any
// secret field, the transport's own or not, at least 8 bytes long: a field
// echo holding one is blanked.
func postedSecrets(r *http.Request, sp sourcecfg.Spec) []string {
	var out []string
	src := sourcecfg.Source{Spec: sp}
	for _, name := range secretFields {
		v := strings.TrimSpace(r.PostFormValue(name))
		if v == "" {
			continue
		}
		for _, f := range sourcecfg.ScrubForms(src, name, sourcecfg.NewSecret(v)) {
			if len(f) >= 8 {
				out = append(out, f)
			}
		}
	}
	return out
}

func holdsAny(v string, forms []string) bool {
	for _, f := range forms {
		if strings.Contains(v, f) {
			return true
		}
	}
	return false
}

// savedAddress is a saved address as an editable field shows it: its
// Display when that is the address itself (scheme, host and port), else
// empty with keep set (a unix socket: its path is never shown, and an
// empty field keeps it).
func savedAddress(a sourcecfg.Address) (string, bool) {
	if a.IsZero() {
		return "", false
	}
	d := a.Display()
	if p, err := sourcecfg.ParseAddress(d); err == nil && p.Same(a) {
		return d, false
	}
	return "", true
}

// echo is a form as typed, for the page that answers it: settings only,
// and only values that pass their own field's rule. A value that fails
// (a secret pasted into the wrong box: a key into Client certificate, a
// token secret into API token ID or Fingerprint) or that holds a typed
// secret is blanked, never echoed: it is not a declared secret, so the
// scrubber does not know it. The address comes back as typed when it
// parsed (it then holds only a scheme, host, port or socket path), or, on
// a saved source's form left empty, as the saved address shows (savedAddress).
func echo(id string, sp sourcecfg.Spec, forms []string, rawAddr string, holds func(string) bool) formView {
	v, _ := variantOf(sp.Type, sp.Transport)
	secret := func(val string) bool { return holdsAny(val, forms) || holds != nil && holds(val) }
	keep := func(val string, set func(*sourcecfg.Spec, string)) string {
		if val == "" || secret(val) || !fieldOK(v.Key, func(b *sourcecfg.Spec) { set(b, val) }) {
			return ""
		}
		return val
	}
	fv := formView{ID: id, Variant: v.Key, Type: sp.Type, Transport: sp.Transport, Title: v.Title,
		AllowBroad: sp.AllowBroad, AllowPlainHTTP: sp.AllowPlainHTTP}
	fv.Label = keep(sp.Label, func(b *sourcecfg.Spec, x string) { b.Label = x })
	fv.User = keep(sp.User, func(b *sourcecfg.Spec, x string) { b.User = x })
	fv.SSHFrom = keep(sp.SSHFrom, func(b *sourcecfg.Spec, x string) { b.SSHFrom = x })
	fv.CertPEM = keep(sp.CertPEM, func(b *sourcecfg.Spec, x string) { b.CertPEM = x })
	fv.Pin = keep(sp.Pin, func(b *sourcecfg.Spec, x string) { b.Pin = x })
	if sp.Interval > 0 {
		fv.Interval = strconv.Itoa(sp.Interval)
	}
	switch {
	case sp.Addr.IsZero():
	case rawAddr != "" && !secret(rawAddr):
		fv.Address = rawAddr
	case rawAddr == "":
		fv.Address, fv.KeepAddress = savedAddress(sp.Addr)
		if fv.Address != "" && secret(fv.Address) {
			fv.Address, fv.KeepAddress, fv.AddressHidden = "", true, true
		}
	}
	for _, n := range typedNames(sp.Type, sp.Transport) {
		fv.Typed = append(fv.Typed, secretState{Name: n, Title: secretTitle(n)})
	}
	fv.help()
	return fv
}

// settingHoldsSecret reports whether a shown setting of sp holds a value
// posted in a secret field or a secret the scrubber knows. The address is
// a setting too (C6-1): the posted text and the address as pages show it
// are checked when one was posted. An address kept from the saved source
// (the field left empty) is not re-checked here: it is hidden when shown
// (addressShown), and other settings stay editable.
func (s *Server) settingHoldsSecret(r *http.Request, sp sourcecfg.Spec, rawAddr string) bool {
	forms := postedSecrets(r, sp)
	vals := []string{sp.Label, sp.User, sp.SSHFrom, sp.Pin, sp.CertPEM}
	if rawAddr != "" {
		vals = append(vals, rawAddr, sp.Addr.Display())
	}
	for _, v := range vals {
		if v != "" && (holdsAny(v, forms) || s.knownSecret(v)) {
			return true
		}
	}
	return false
}

// knownSecret reports whether v holds a secret the scrubber knows.
func (s *Server) knownSecret(v string) bool {
	return v != "" && s.deps.HoldsSecret != nil && s.deps.HoldsSecret(v)
}

// hiddenAddress is what the source list shows for a saved address that
// holds a known secret.
const hiddenAddress = "hidden: it holds a secret"

// addressShown is a saved address as the source list shows it: its
// Display, or hiddenAddress when that holds a known secret (C6-1).
func (s *Server) addressShown(display string) string {
	if s.knownSecret(display) {
		return hiddenAddress
	}
	return display
}

// echo is a posted form's echo: every posted secret value and every
// secret the scrubber knows is kept out of it.
func (s *Server) echo(r *http.Request, id string, sp sourcecfg.Spec, raw string) formView {
	return echo(id, sp, postedSecrets(r, sp), raw, s.deps.HoldsSecret)
}

// help fills a form's setup help: the Proxmox pveum commands for its token
// ID (or a documentation one), the proxy's allowed paths and its HAProxy
// snippet, and the exporter's setup.
func (fv *formView) help() {
	switch fv.Variant {
	case "proxmox":
		id := fv.User
		if !sourcecfg.ValidTokenID(id) {
			id = "atlas@pve!atlas"
		}
		fv.SetupCommands, _ = sourcecfg.ProxmoxSetupCommands(id)
	case "docker-proxy":
		fv.ProxyPaths = engine.ReadPaths()
		fv.ProxyConfig, fv.ProxyCompose = proxySnippet(fv.ProxyPaths)
	case "docker-exporter":
		fv.ExporterSetup = exporterSetup
	}
}

// proxySnippet is the socket proxy Atlas's own host runs (design 8.2.2,
// 16.1): HAProxy on an internal Compose network, answering exactly the
// read paths, GET only, and 403 to everything else, so both self-check
// tiers pass clean (writes and broad reads get 403).
func proxySnippet(paths []string) (cfg, compose string) {
	var b strings.Builder
	b.WriteString(`global
  log stdout format raw local0

defaults
  mode http
  log global
  timeout connect 5s
  timeout client 30s
  timeout server 30s

frontend docker
  bind :2375
  # Exactly Atlas's reads, GET only; anything else answers 403.
  acl atlas_read url -m str`)
	for _, p := range paths {
		b.WriteString(" " + p)
	}
	b.WriteString(`
  http-request deny deny_status 403 unless METH_GET atlas_read
  default_backend engine

backend engine
  server docker /var/run/docker.sock
`)
	compose = `services:
  socket-proxy:
    image: haproxy:3.0-alpine          # pin by digest
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    group_add: ["${DOCKER_GID}"]       # getent group docker | cut -d: -f3
    tmpfs: [/tmp]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro
    networks: [atlas-docker]           # no ports: only Atlas reaches it

  atlas:
    # ... Atlas's own settings ...
    networks: [atlas-docker, default]

networks:
  atlas-docker:
    internal: true
`
	return b.String(), compose
}

// exporterSetup are the exporter's setup commands, from its packaging
// folder (docs/docker-discovery.md, section 3): a token file, the
// container with the socket, its port on one address, and its
// certificate's fingerprint for Atlas to pin.
var exporterSetup = []string{
	"cd packaging/docker-exporter",
	"(umask 077; mkdir -p secrets; openssl rand -hex 32 > secrets/atlas_exporter_token)",
	"cat secrets/atlas_exporter_token   # paste it into Exporter token below",
	"sudo chown 65532 secrets/atlas_exporter_token && sudo chmod 0400 secrets/atlas_exporter_token",
	"DOCKER_GID=$(getent group docker | cut -d: -f3) ATLAS_EXPORTER_BIND=192.0.2.31 docker compose up -d --build",
	"docker compose logs exporter | grep fingerprint   # compare with the one Test shows",
}

// formOf is a saved source's edit form: no setting that holds a secret
// the scrubber knows is shown, the address included (C6-1).
func (s *Server) formOf(src sourcecfg.Source) formView {
	fv := echo(src.ID, src.Spec, nil, "", s.deps.HoldsSecret)
	fv.Env = src.Origin == sourcecfg.OriginEnv
	fv.Typed = nil
	for _, n := range typedNames(src.Type, src.Transport) {
		fv.Typed = append(fv.Typed, secretState{Name: n, Title: secretTitle(n), Set: src.HasSecret(n)})
	}
	return fv
}

// emptyForm is the Add page's form for a variant.
func emptyForm(v variant) formView {
	fv := formView{Variant: v.Key, Type: v.Type, Transport: v.Transport, Title: v.Title}
	for _, n := range typedNames(v.Type, v.Transport) {
		fv.Typed = append(fv.Typed, secretState{Name: n, Title: secretTitle(n)})
	}
	fv.help()
	return fv
}

// stateClass is a status class for a collector state.
func stateClass(state string) string {
	switch state {
	case collect.StateRunning:
		return "ok"
	case collect.StatePaused, collect.StateWaitClock:
		return "warn"
	case collect.StateParked:
		return "fail"
	}
	return "unknown"
}

// scopeOwners maps every scope string the sources own to its source ID and
// node name ("" for a single-scope source).
func scopeOwners(srcs []sourcecfg.Source) map[string][2]string {
	out := map[string][2]string{}
	for _, src := range srcs {
		if src.Type == sourcecfg.TypeProxmox || len(src.NodeScopes) > 0 {
			for node, n := range src.NodeScopes {
				out[scopeString(src.Type, n)] = [2]string{src.ID, node}
			}
			continue
		}
		out[scopeString(src.Type, src.N)] = [2]string{src.ID, ""}
	}
	return out
}

// scopeString is graph.OwnScope(typ, n).String() without the type lookup.
func scopeString(typ string, n int) string { return "atlas." + typ + "." + strconv.Itoa(n) }

// itemCounts counts each source's facets by state: live, stale, and
// missing (missing or tombstoned).
func itemCounts(g *graph.Graph, owners map[string][2]string) map[string][3]int {
	out := map[string][3]int{}
	if g == nil {
		return out
	}
	for i := 0; i < g.NumFacets(); i++ {
		f := g.Facet(i)
		o, ok := owners[f.Key.Scope]
		if !ok {
			continue
		}
		c := out[o[0]]
		switch f.State {
		case graph.StateLive:
			c[0]++
		case graph.StateStale:
			c[1]++
		default:
			c[2]++
		}
		out[o[0]] = c
	}
	return out
}

// when shows a time as UTC and how long ago it was.
func (s *Server) when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC") + " (" + ago(s.now().Sub(t)) + " ago)"
}

// row builds a source's list row.
func (s *Server) row(src sourcecfg.Source, counts map[string][3]int, board []collect.Need) sourceRow {
	v := src.View()
	label := v.Label
	if s.knownSecret(label) {
		label = ""
	}
	r := sourceRow{ID: src.ID, Label: label, Type: src.Type, Transport: src.Transport, Address: s.addressShown(v.Address),
		Env: v.ManagedByEnv, Removed: src.Removed, Enabled: src.Enabled, State: "unknown", StateClass: "unknown"}
	for _, n := range slices.Sorted(func(yield func(string) bool) {
		for k := range v.Secrets {
			if !yield(k) {
				return
			}
		}
	}) {
		r.Secrets = append(r.Secrets, secretState{Name: n, Title: secretTitle(n), Set: v.Secrets[n]})
	}
	if s.deps.Collector != nil {
		if st, ok := s.deps.Collector.Status(src.ID); ok {
			r.State, r.StateClass = st.State, stateClass(st.State)
			r.LastGood = s.when(st.LastGood)
			// Counts are known once a read of this source landed.
			r.CountsKnown = !st.LastGood.IsZero() && s.deps.Store != nil
		}
	}
	if src.Removed {
		r.State, r.StateClass = collect.StateRemoved, "unknown"
	}
	if c, ok := counts[src.ID]; ok && r.CountsKnown {
		r.Live, r.Stale, r.Missing = c[0], c[1], c[2]
	}
	for _, n := range board {
		if n.Source == src.ID {
			r.Needs++
		}
	}
	return r
}

func (s *Server) board() []collect.Need {
	if s.deps.Collector == nil {
		return nil
	}
	return s.deps.Collector.Board()
}

func (s *Server) graphNow() *graph.Graph {
	if s.deps.Store == nil {
		return nil
	}
	return s.deps.Store.Graph()
}

// --- pages -----------------------------------------------------------------

func (s *Server) sourcesPage(w http.ResponseWriter, r *http.Request, v viewer) {
	p := page{Title: "Sources", Nav: "sources", CSRF: v.sess.CSRF}
	data := sourcesList{Available: s.deps.Sources != nil, Variants: variants}
	if s.deps.Sources != nil {
		srcs := s.deps.Sources.Sources()
		counts := itemCounts(s.graphNow(), scopeOwners(srcs))
		board := s.board()
		for _, src := range srcs {
			data.Rows = append(data.Rows, s.row(src, counts, board))
		}
	}
	p.Data = data
	s.render(w, r, "sources", http.StatusOK, p)
}

func (s *Server) sourceNewPage(w http.ResponseWriter, r *http.Request, v viewer) {
	p := page{Title: "Add a source", Nav: "sources", CSRF: v.sess.CSRF}
	data := newSourceData{Available: s.deps.Sources != nil, Variants: variants}
	if vals := r.URL.Query()["type"]; len(vals) == 1 {
		if vr, ok := variantByKey(vals[0]); ok {
			fv := emptyForm(vr)
			data.Form = &fv
		}
	}
	p.Data = data
	s.render(w, r, "source-new", http.StatusOK, p)
}

func (s *Server) sourcePage(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.deps.Sources == nil {
		p := page{Title: "Source", Nav: "sources", CSRF: v.sess.CSRF, Error: refusedNoSources}
		s.render(w, r, "source", http.StatusOK, p)
		return
	}
	src, ok := s.sourceOf(queryID(r))
	if !ok {
		notFound(w, r)
		return
	}
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, "", "")
}

// renderSource renders one source's page, with a form echo (nil: the saved
// settings), a test result, and a flash or error.
func (s *Server) renderSource(w http.ResponseWriter, r *http.Request, v viewer, src sourcecfg.Source, form *formView,
	test *testView, status int, flash, errText string) {
	p := page{Title: "Source " + src.ID, Nav: "sources", CSRF: v.sess.CSRF, Flash: flash, Error: errText}
	srcs := s.deps.Sources.Sources()
	owners := scopeOwners(srcs)
	g := s.graphNow()
	d := sourceDetail{Row: s.row(src, itemCounts(g, owners), s.board()), Identity: src.Identity, Test: test,
		Collecting: s.deps.Collector != nil}
	if form != nil {
		d.Form = *form
	} else {
		d.Form = s.formOf(src)
	}
	if s.deps.Collector != nil {
		if st, ok := s.deps.Collector.Status(src.ID); ok {
			d.HasStatus, d.Parked, d.PendingIdentity = true, st.Parked, st.PendingIdentity
			if st.Parked != "" {
				d.ParkedText = outcomeText(st.Parked)
			}
			for _, o := range st.Outcomes {
				d.Outcomes = append(d.Outcomes, outcomeRow{When: s.when(o.T), Scope: o.Scope, Kind: o.Kind,
					Reason: o.Reason, Facets: strconv.Itoa(o.Facets), Refused: countsText(o.Refused), Took: o.Took.Round(time.Millisecond).String()})
			}
			for _, c := range st.Codes {
				d.Codes = append(d.Codes, codeRow{Code: c.Code, Scope: c.Scope, Level: c.Level, Since: s.when(c.Since),
					Text: codeText(c.Code), Counts: countsText(c.Counts), Detail: codeDetail(c.Code, c.Detail)})
			}
		}
	}
	d.Coverage = coverage(s, g, src, owners)
	if s.deps.Collector != nil {
		if st, ok := s.deps.Collector.Status(src.ID); ok {
			notRead(d.Coverage, src.Type, st.NotRead)
		}
	}
	if !src.Removed && src.Type == sourcecfg.TypeDocker {
		d.RunsOn = runsOnFor(g, src)
	}
	if src.Type == sourcecfg.TypeDocker && src.Transport == sourcecfg.TransportSSH && src.HasSecret(sourcecfg.SecretSSHKey) {
		d.AuthorizedKeys = s.authorizedKeysLine(src)
	}
	p.Data = d
	s.render(w, r, "source", status, p)
}

// coverage lists a source's scopes and what the graph holds of each.
// A scope the graph does not list has unknown items, never zero.
func coverage(s *Server, g *graph.Graph, src sourcecfg.Source, owners map[string][2]string) []scopeRow {
	var rows []scopeRow
	sums := map[string]graph.SourceSummary{}
	if g != nil {
		for _, ss := range g.Sources() {
			sums[ss.Scope] = ss
		}
	}
	for sc, o := range owners {
		if o[0] != src.ID {
			continue
		}
		row := scopeRow{Scope: sc, Node: o[1]}
		if ss, ok := sums[sc]; ok && !ss.State.LastOK.IsZero() {
			row.Items, row.ItemsKnown = ss.Items, true
			row.LastOK = s.when(ss.State.LastOK.Time())
			if !ss.State.CompleteAt.IsZero() {
				row.Complete = s.when(ss.State.CompleteAt.Time())
			}
			if !ss.State.StaleSince.IsZero() {
				row.StaleSince = s.when(ss.State.StaleSince.Time())
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b scopeRow) int { return strings.Compare(a.Scope, b.Scope) })
	return rows
}

// gapPrivilege names the Proxmox privilege an area needs (design 8.1, 16.2).
var gapPrivilege = map[string]string{
	"storage": "Datastore.Audit", "network": "Sys.Audit", "disks": "Sys.Audit", "zfs": "Sys.Audit",
	"zfs-pool": "Sys.Audit", "node": "Sys.Audit", "config/guest": "VM.Audit",
	"agent/guest": "VM.GuestAgent.Audit (PVE 9) or VM.Monitor (PVE 8), which the audit role leaves out",
}

// notRead fills each scope's "not read (why)" from the collector's gaps.
func notRead(rows []scopeRow, typ string, notes []collect.GapNote) {
	for i := range rows {
		for _, n := range notes {
			if n.Scope != rows[i].Scope {
				continue
			}
			why := n.Reason
			if p, ok := gapPrivilege[n.Area]; ok && typ == sourcecfg.TypeProxmox && n.Reason == "forbidden" {
				why += ": needs " + p
			}
			rows[i].NotRead = append(rows[i].NotRead, n.Area+" ("+why+")")
		}
	}
}

// codeDetail is a code's detail as shown: a failed discovery's reason as
// its sentence; anything else as the collector gives it (fixed words).
func codeDetail(code string, detail []string) []string {
	if code == collect.CodeDiscoveryFailed {
		var out []string
		for _, d := range detail {
			out = append(out, outcomeText(d))
		}
		return out
	}
	return detail
}

// maxGuestOptions caps the Runs on choices.
const maxGuestOptions = 500

// facetKeyString is a facet key as a form carries it.
func facetKeyString(k graph.FacetKey) string { return k.Scope + "|" + k.Native }

// nativeBase is a facet native key without its instance number.
func nativeBase(native string) string {
	if i := strings.LastIndexByte(native, '#'); i >= 0 {
		return native[:i]
	}
	return native
}

// isGuestFacet reports whether k is a Proxmox VM or container.
func isGuestFacet(k graph.FacetKey) bool {
	b := nativeBase(k.Native)
	return strings.HasPrefix(k.Scope, "atlas."+types.Proxmox+".") &&
		(strings.HasPrefix(b, types.NativeVM+"/") || strings.HasPrefix(b, types.NativeCT+"/"))
}

// engineOf returns a Docker source's engine facet in its own scope.
func engineOf(g *graph.Graph, src sourcecfg.Source) (graph.FacetKey, bool) {
	if g == nil || src.Type != sourcecfg.TypeDocker {
		return graph.FacetKey{}, false
	}
	sc := scopeString(src.Type, src.N)
	for i := 0; i < g.NumFacets(); i++ {
		f := g.Facet(i)
		if f.Key.Scope == sc && nativeBase(f.Key.Native) == types.NativeEngine {
			return f.Key, true
		}
	}
	return graph.FacetKey{}, false
}

// runsOnFor is the Runs on choice for a Docker source's engine (design
// 10.4 step 4): every Proxmox guest, by label, at most maxGuestOptions;
// nil without an engine or a guest.
func runsOnFor(g *graph.Graph, src sourcecfg.Source) *runsOn {
	ek, ok := engineOf(g, src)
	if !ok {
		return nil
	}
	ro := &runsOn{Engine: facetKeyString(ek)}
	for i := 0; i < g.NumFacets() && len(ro.Guests) < maxGuestOptions; i++ {
		f := g.Facet(i)
		if !isGuestFacet(f.Key) || g.FacetEntity(i) == entityOf(g, ek) {
			continue
		}
		label := f.Label
		if label == "" {
			label = nativeBase(f.Key.Native)
		}
		ro.Guests = append(ro.Guests, guestOption{Key: facetKeyString(f.Key), Label: label})
	}
	if len(ro.Guests) == 0 {
		return nil
	}
	slices.SortFunc(ro.Guests, func(a, b guestOption) int { return strings.Compare(a.Label, b.Label) })
	return ro
}

func entityOf(g *graph.Graph, k graph.FacetKey) int {
	if i, ok := g.FacetIndex(k); ok {
		return g.FacetEntity(i)
	}
	return -1
}

// countsText writes counts as "a 1, b 2", sorted.
func countsText(m map[string]int) string {
	var parts []string
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}) {
		parts = append(parts, k+" "+strconv.Itoa(m[k]))
	}
	return strings.Join(parts, ", ")
}

// authorizedKeysLine is the authorized_keys line for an SSH source's saved
// key: the public half only, built from the private key in memory and
// never kept. "" when the key does not open.
func (s *Server) authorizedKeysLine(src sourcecfg.Source) string {
	sec, err := s.deps.Sources.Secrets(src.ID)
	if err != nil {
		return ""
	}
	k, ok := sec.Get(sourcecfg.SecretSSHKey)
	if !ok {
		return ""
	}
	raw := k.Reveal()
	signer, err := ssh.ParsePrivateKey(raw)
	clear(raw)
	if err != nil {
		return ""
	}
	line, err := dockerssh.AuthorizedKeysLineV2(signer.PublicKey(), src.ID, src.SSHFrom)
	if err != nil {
		return ""
	}
	return line
}

// renderForm answers a test or save: the source page for a saved source,
// else the Add page with the form echo.
func (s *Server) renderForm(w http.ResponseWriter, r *http.Request, v viewer, id string, fv formView, test *testView,
	status int, flash, errText string) {
	if id != "" {
		if src, ok := s.sourceOf(id); ok {
			fv.Env = src.Origin == sourcecfg.OriginEnv
			for i := range fv.Typed {
				fv.Typed[i].Set = src.HasSecret(fv.Typed[i].Name)
			}
			s.renderSource(w, r, v, src, &fv, test, status, flash, errText)
			return
		}
	}
	p := page{Title: "Add a source", Nav: "sources", CSRF: v.sess.CSRF, Flash: flash, Error: errText}
	p.Data = newSourceData{Available: s.deps.Sources != nil, Variants: variants, Form: &fv, Test: test}
	s.render(w, r, "source-new", status, p)
}

// --- POSTs -----------------------------------------------------------------

// formSource reads the form's id: "" for a new source; an id that is
// malformed or not a source is false (the unknown-path answer).
func (s *Server) formSource(r *http.Request) (string, *sourcecfg.Source, bool) {
	id := r.PostFormValue("id")
	if id == "" {
		return "", nil, true
	}
	src, ok := s.sourceOf(id)
	if !ok {
		return "", nil, false
	}
	return id, &src, true
}

func (s *Server) sourceTestPost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.deps.Sources == nil {
		http.Error(w, refusedNoSources, http.StatusServiceUnavailable)
		return
	}
	id, old, ok := s.formSource(r)
	if !ok {
		notFound(w, r)
		return
	}
	var sp sourcecfg.Spec
	var typed map[string]sourcecfg.Secret
	var raw string
	var err error
	env := old != nil && old.Origin == sourcecfg.OriginEnv
	if env {
		// An environment source is tested as the environment sets it.
		sp, typed = old.Spec, nil
	} else {
		sp, typed, raw, err = formSpec(r, old)
	}
	fv := s.echo(r, id, sp, raw)
	if err != nil {
		status, msg := sourceError(err, testFailed)
		s.renderForm(w, r, v, id, fv, nil, status, "", msg)
		return
	}
	// Lockdown refuses a typed secret or the password before anything,
	// the fingerprint probe included, runs (C6-2).
	pwTyped := r.PostFormValue("password") != ""
	if s.cfg.Lockdown && (len(typed) > 0 || pwTyped) {
		http.Error(w, refusedSourceLockdown, http.StatusForbidden)
		return
	}
	// No fingerprint yet: read the one the server offers, sending nothing.
	if !env && sp.Pin == "" && needsPin(sp) {
		s.probe(w, r, v, id, sp, fv, len(typed) > 0)
		return
	}
	passwordOK := false
	if pwTyped {
		if msg, status := s.verifyPassword(r); msg != "" {
			s.renderForm(w, r, v, id, fv, nil, status, "", msg)
			return
		}
		passwordOK = true
	}
	// A password-free test may register only a few new secrets per run, so
	// a session alone cannot grow the masking list without bound.
	if !passwordOK && !s.allowFreeTyped(typed) {
		s.renderForm(w, r, v, id, fv, nil, http.StatusTooManyRequests, "", refusedFreeTyped)
		return
	}
	// Every typed value is masked in the log before anything uses it.
	s.registerTyped(sp, typed)
	sec, decision, err := s.deps.Sources.TestSecrets(id, sp, typed, passwordOK)
	if err != nil {
		status, msg := sourceError(err, testFailed)
		if status == http.StatusInternalServerError {
			s.deps.Logf("error", "source test of %s failed: %s", orNew(id), errKind(err))
		}
		s.renderForm(w, r, v, id, fv, nil, status, "", msg)
		return
	}
	if !env {
		if sp, err = sourcecfg.Validate(sp); err != nil {
			status, msg := sourceError(err, testFailed)
			s.renderForm(w, r, v, id, fv, nil, status, "", msg)
			return
		}
		fv = s.echo(r, id, sp, raw)
	}
	if s.deps.Test == nil {
		s.renderForm(w, r, v, id, fv, nil, http.StatusServiceUnavailable, "", refusedNoCollector)
		return
	}
	src := sourcecfg.Source{ID: "test-0", Spec: sp}
	if old != nil {
		src = *old
		src.Spec = sp
	}
	ctx, cancel := context.WithTimeout(r.Context(), testTimeout)
	defer cancel()
	res := s.deps.Test(ctx, src, sec)
	tv := &testView{OK: res.Outcome == "ok", Outcome: res.Outcome, Text: outcomeText(res.Outcome),
		Identity: res.Identity, Members: res.Members, Facets: res.Facets, Codes: res.Codes, Decision: decision.String(),
		Privileges: res.Privileges}
	if res.Outcome == collect.ReasonExcessPrivilege && sourcecfg.ValidTokenID(sp.User) {
		tv.TokenID = sp.User
	}
	s.deps.Logf("info", "source test of %s: outcome=%s", orNew(id), safeWord(res.Outcome))
	flash := ""
	if len(typed) > 0 {
		flash = typedNotKept
	}
	if tv.OK && s.resumeParked(old, sp, len(typed) > 0) {
		s.deps.Logf("info", "source %s: a good test with its saved settings resumed reading", id)
		flash = resumedByTest
	}
	s.renderForm(w, r, v, id, fv, tv, http.StatusOK, flash, "")
}

// resumeParked unparks a saved source after a good test with exactly its
// saved settings and secrets (design 11 flows: a new SSH source's first
// read is refused until its line is on the host; once a test reads it,
// reading resumes without a separate Retry). An identity change still
// needs the admin's answer.
func (s *Server) resumeParked(old *sourcecfg.Source, sp sourcecfg.Spec, typed bool) bool {
	if old == nil || old.Removed || typed || s.deps.Collector == nil || credentialChange(old, sp, false) {
		return false
	}
	st, ok := s.deps.Collector.Status(old.ID)
	if !ok || st.Parked == "" || st.Parked == collect.ReasonIdentityChanged {
		return false
	}
	return s.deps.Collector.Retry(old.ID) == nil
}

// probe reads the fingerprint or host key at the form's address and shows
// it for the admin to compare and paste. It sends no secret.
func (s *Server) probe(w http.ResponseWriter, r *http.Request, v viewer, id string, sp sourcecfg.Spec, fv formView, typed bool) {
	if s.deps.Probe == nil {
		s.renderForm(w, r, v, id, fv, nil, http.StatusServiceUnavailable, "", probeFailed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), testTimeout)
	defer cancel()
	res, err := s.deps.Probe(ctx, sp)
	if err != nil {
		s.deps.Logf("info", "fingerprint read for %s failed", orNew(id))
		s.renderForm(w, r, v, id, fv, nil, http.StatusBadGateway, "", probeFailed)
		return
	}
	tv := &testView{Outcome: "probe", ProbeTLS: res.TLSPin, ProbeHostKeyLine: res.HostKeyLine, ProbeHostKeyPrint: res.HostKeyFP,
		ProbeTyped: typed}
	flash := ""
	if typed {
		flash = probeNoSecret
	}
	s.renderForm(w, r, v, id, fv, tv, http.StatusOK, flash, "")
}

// orNew names a source in a log line: its ID, or "a new source".
func orNew(id string) string {
	if id == "" {
		return "a new source"
	}
	return id
}

// safeWord is a reason word as the log may hold it: [a-z0-9-], at most 24.
func safeWord(s string) string {
	if len(s) == 0 || len(s) > 24 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return "other"
	}
	return s
}

func (s *Server) sourceSavePost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.deps.Sources == nil {
		http.Error(w, refusedNoSources, http.StatusServiceUnavailable)
		return
	}
	id, old, ok := s.formSource(r)
	if !ok {
		notFound(w, r)
		return
	}
	sp, typed, raw, err := formSpec(r, old)
	fv := s.echo(r, id, sp, raw)
	if err != nil {
		status, msg := sourceError(err, saveFailed)
		s.renderForm(w, r, v, id, fv, nil, status, "", msg)
		return
	}
	if old != nil && old.Origin == sourcecfg.OriginEnv {
		s.renderForm(w, r, v, id, fv, nil, http.StatusConflict, "", sentence(sourcecfg.ErrEnvManaged.Error()))
		return
	}
	if old != nil {
		sp.Enabled = old.Enabled // pause and resume change it, never a save
	}
	valid, err := sourcecfg.Validate(sp)
	if err != nil {
		status, msg := sourceError(err, saveFailed)
		s.renderForm(w, r, v, id, fv, nil, status, "", msg)
		return
	}
	// An SSH source without a key gets one generated now.
	genKey := valid.Transport == sourcecfg.TransportSSH && (old == nil || old.Transport != sourcecfg.TransportSSH || !old.HasSecret(sourcecfg.SecretSSHKey))
	credential := credentialChange(old, valid, len(typed) > 0) || genKey
	passwordOK := false
	if credential {
		if s.cfg.Lockdown {
			http.Error(w, refusedSourceLockdown, http.StatusForbidden)
			return
		}
		if r.PostFormValue("password") == "" {
			s.renderForm(w, r, v, id, fv, nil, http.StatusUnauthorized, "", needPassword)
			return
		}
		if msg, status := s.verifyPassword(r); msg != "" {
			s.renderForm(w, r, v, id, fv, nil, status, "", msg)
			return
		}
		passwordOK = true
	}
	// A setting is shown on every page: one that holds a posted or known
	// secret (pasted into the wrong box) is never saved.
	if s.settingHoldsSecret(r, valid, raw) {
		s.renderForm(w, r, v, id, fv, nil, http.StatusBadRequest, "", settingSecret)
		return
	}
	if genKey {
		key, _, err := sourcecfg.GenerateSSHKey()
		if err != nil {
			s.renderForm(w, r, v, id, fv, nil, http.StatusInternalServerError, "", saveFailed)
			return
		}
		typed[sourcecfg.SecretSSHKey] = key
	}
	s.registerTyped(valid, typed)
	var saved sourcecfg.Source
	if old == nil {
		saved, err = s.deps.Sources.Add(sp, typed)
	} else {
		saved, err = s.deps.Sources.Update(id, sp, typed, passwordOK)
	}
	if err != nil {
		status, msg := sourceError(err, saveFailed)
		s.deps.Logf("warn", "saving %s was refused: %s", orNew(id), errKind(err))
		s.renderForm(w, r, v, id, fv, nil, status, "", msg)
		return
	}
	s.registerSaved()
	s.deps.Logf("info", "source %s saved from %s", saved.ID, s.clientAddr(r))
	flash := "Saved. The first read comes within 30 seconds."
	if genKey {
		flash = "Saved. Put the authorized_keys line below on the host, then Test: reading starts once a test reads the host."
	}
	if s.deps.Collector == nil {
		flash = notCollecting
	} else if err := s.deps.Collector.Reconfigure(saved.ID); err != nil {
		flash = notCollecting
		s.deps.Logf("warn", "source %s was saved but not restarted: %s", saved.ID, errKind(err))
	}
	src, _ := s.deps.Sources.Source(saved.ID)
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, flash, "")
}

// postedSource is the saved source a password-free source POST names; it
// answers the request itself (and returns false) when there is none.
func (s *Server) postedSource(w http.ResponseWriter, r *http.Request) (sourcecfg.Source, bool) {
	if s.deps.Sources == nil {
		http.Error(w, refusedNoSources, http.StatusServiceUnavailable)
		return sourcecfg.Source{}, false
	}
	src, ok := s.sourceOf(r.PostFormValue("id"))
	if !ok {
		notFound(w, r)
		return sourcecfg.Source{}, false
	}
	return src, true
}

// credentialPost is a source POST that always needs the password: refused
// under lockdown before anything else, then without sources, then the
// source and the password.
func (s *Server) credentialPost(w http.ResponseWriter, r *http.Request, v viewer) (sourcecfg.Source, bool) {
	if s.cfg.Lockdown {
		http.Error(w, refusedSourceLockdown, http.StatusForbidden)
		return sourcecfg.Source{}, false
	}
	src, ok := s.postedSource(w, r)
	if !ok {
		return src, false
	}
	if msg, status := s.verifyPassword(r); msg != "" {
		s.renderSource(w, r, v, src, nil, nil, status, "", msg)
		return src, false
	}
	return src, true
}

func (s *Server) sourceSSHKeyPost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.credentialPost(w, r, v)
	if !ok {
		return
	}
	if src.Type != sourcecfg.TypeDocker || src.Transport != sourcecfg.TransportSSH || src.Origin == sourcecfg.OriginEnv || src.Removed {
		s.renderSource(w, r, v, src, nil, nil, http.StatusConflict, "", "Only a saved Docker SSH source has a key Atlas makes.")
		return
	}
	key, _, err := sourcecfg.GenerateSSHKey()
	if err != nil {
		s.renderSource(w, r, v, src, nil, nil, http.StatusInternalServerError, "", saveFailed)
		return
	}
	typed := map[string]sourcecfg.Secret{sourcecfg.SecretSSHKey: key}
	s.registerTyped(src.Spec, typed)
	if _, err := s.deps.Sources.Update(src.ID, src.Spec, typed, true); err != nil {
		status, msg := sourceError(err, saveFailed)
		s.deps.Logf("warn", "a new key for %s was refused: %s", src.ID, errKind(err))
		s.renderSource(w, r, v, src, nil, nil, status, "", msg)
		return
	}
	s.registerSaved()
	s.deps.Logf("info", "a new SSH key for %s was made from %s", src.ID, s.clientAddr(r))
	if s.deps.Collector != nil {
		if err := s.deps.Collector.Reconfigure(src.ID); err != nil {
			s.deps.Logf("warn", "source %s was not restarted: %s", src.ID, errKind(err))
		}
	}
	src, _ = s.deps.Sources.Source(src.ID)
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, keyMade, "")
}

func (s *Server) sourceEnablePost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.postedSource(w, r)
	if !ok {
		return
	}
	on := r.PostFormValue("on") == "1"
	var err error
	switch {
	case s.deps.Collector != nil && on:
		err = s.deps.Collector.Resume(src.ID)
	case s.deps.Collector != nil:
		err = s.deps.Collector.Pause(src.ID)
	default:
		err = s.deps.Sources.SetEnabled(src.ID, on)
	}
	if errors.Is(err, collect.ErrNotRunning) {
		// The collector is built but stopped (a held store): the setting is
		// kept for its next start.
		err = s.deps.Sources.SetEnabled(src.ID, on)
	}
	if err != nil {
		status, msg := sourceError(err, saveFailed)
		s.renderSource(w, r, v, src, nil, nil, status, "", msg)
		return
	}
	s.deps.Logf("info", "source %s %s from %s", src.ID, map[bool]string{true: "resumed", false: "paused"}[on], s.clientAddr(r))
	src, _ = s.deps.Sources.Source(src.ID)
	flash := "Paused. Its items stay, marked stale."
	if on {
		flash = "Resumed. The next read comes within 30 seconds."
	}
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, flash, "")
}

func (s *Server) sourceReadNowPost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.postedSource(w, r)
	if !ok {
		return
	}
	if s.deps.Collector == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	switch err := s.deps.Collector.ReadNow(src.ID); {
	case errors.Is(err, collect.ErrReadNow):
		s.renderSource(w, r, v, src, nil, nil, http.StatusTooManyRequests, "", readNowTooSoon)
	case err != nil:
		s.renderSource(w, r, v, src, nil, nil, http.StatusServiceUnavailable, "", refusedNoCollector)
	default:
		s.renderSource(w, r, v, src, nil, nil, http.StatusOK, "A read was asked for.", "")
	}
}

func (s *Server) sourceRetryPost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.postedSource(w, r)
	if !ok {
		return
	}
	if s.deps.Collector == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	if err := s.deps.Collector.Retry(src.ID); err != nil {
		if errors.Is(err, collect.ErrNotParked) {
			s.renderSource(w, r, v, src, nil, nil, http.StatusConflict, "", notParked)
			return
		}
		s.renderSource(w, r, v, src, nil, nil, http.StatusServiceUnavailable, "", refusedNoCollector)
		return
	}
	s.deps.Logf("info", "source %s retried from %s", src.ID, s.clientAddr(r))
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, "Trying again now.", "")
}

func (s *Server) sourceIdentityPost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.credentialPost(w, r, v)
	if !ok {
		return
	}
	if s.deps.Collector == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	switch r.PostFormValue("answer") {
	case "same":
		switch err := s.deps.Collector.SameMachine(src.ID); {
		case errors.Is(err, collect.ErrNoPending):
			s.renderSource(w, r, v, src, nil, nil, http.StatusConflict, "", noPendingAnswer)
		case err != nil:
			status, msg := sourceError(err, refusedNoCollector)
			s.renderSource(w, r, v, src, nil, nil, status, "", msg)
		default:
			s.deps.Logf("info", "source %s: the new identity was recorded from %s", src.ID, s.clientAddr(r))
			src, _ = s.deps.Sources.Source(src.ID)
			s.renderSource(w, r, v, src, nil, nil, http.StatusOK, "The new identity is recorded. Reading again.", "")
		}
	case "different":
		// Another machine took the address: remove this source, then
		// offer Add with the type, transport and address filled in.
		fv := echo("", src.Spec, nil, "", s.deps.HoldsSecret)
		fv.Pin, fv.KeepAddress, fv.AddressHidden = "", false, false
		if err := s.removeSource(src.ID); err != nil {
			status, msg := sourceError(err, refusedNoCollector)
			s.renderSource(w, r, v, src, nil, nil, status, "", msg)
			return
		}
		s.deps.Logf("info", "source %s was removed as another machine, from %s", src.ID, s.clientAddr(r))
		fv.help()
		p := page{Title: "Add a source", Nav: "sources", CSRF: v.sess.CSRF,
			Flash: "Removed " + src.ID + ". Add the machine now at this address as a new source."}
		p.Data = newSourceData{Available: true, Variants: variants, Form: &fv}
		s.render(w, r, "source-new", http.StatusOK, p)
	default:
		s.renderSource(w, r, v, src, nil, nil, http.StatusBadRequest, "", "Choose same machine or different machine.")
	}
}

// removeSource removes a source through the collector (which commits each
// scope's OutcomeRemoved), or the registry alone when the collector does
// not run (the next start reconciles the scopes).
func (s *Server) removeSource(id string) error {
	if s.deps.Collector != nil {
		err := s.deps.Collector.Remove(id)
		if !errors.Is(err, collect.ErrNotRunning) {
			return err
		}
	}
	return s.deps.Sources.Remove(id)
}

func (s *Server) sourceRemovePost(w http.ResponseWriter, r *http.Request, v viewer) {
	src, ok := s.credentialPost(w, r, v)
	if !ok {
		return
	}
	if err := s.removeSource(src.ID); err != nil {
		status, msg := sourceError(err, saveFailed)
		s.renderSource(w, r, v, src, nil, nil, status, "", msg)
		return
	}
	s.deps.Logf("info", "source %s removed from %s", src.ID, s.clientAddr(r))
	p := page{Title: "Sources", Nav: "sources", CSRF: v.sess.CSRF, Flash: "Removed " + src.ID + ". Its items go stale, then away."}
	data := sourcesList{Available: true, Variants: variants}
	srcs := s.deps.Sources.Sources()
	counts := itemCounts(s.graphNow(), scopeOwners(srcs))
	board := s.board()
	for _, x := range srcs {
		data.Rows = append(data.Rows, s.row(x, counts, board))
	}
	p.Data = data
	s.render(w, r, "sources", http.StatusOK, p)
}
