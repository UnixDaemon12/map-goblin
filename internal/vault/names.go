package vault

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sources are the setting prefixes the UI can set, one per source. Changing
// this slice changes nothing: Allowed, SourceOf, Overlay and FromEnv use
// their own copy.
var Sources = []string{"PROXMOX", "DOCKER", "NPM", "TRAEFIK", "CADDY", "UNIFI", "NAS", "GLUARR"}

// sources is the private copy the functions below use.
var sources = slices.Clone(Sources)

// maxValue is the longest value the UI may set, in bytes.
const maxValue = 4 << 10

// allowed holds every name the web UI may set.
var allowed = func() map[string]bool {
	m := map[string]bool{}
	for _, src := range sources {
		for _, s := range []string{"URL", "API_KEY", "USER", "PASSWORD", "TOKEN"} {
			m["ATLAS_"+src+"_"+s] = true
		}
	}
	for _, name := range []string{"ATLAS_PROXMOX_TOKEN_ID", "ATLAS_PROXMOX_FINGERPRINT", "ATLAS_DOCKER_FINGERPRINT"} {
		m[name] = true
	}
	return m
}()

// Allowed reports whether the web UI may set a setting. Only source
// connection settings: for each prefix in Sources, ATLAS_<SOURCE>_URL,
// _API_KEY, _USER, _PASSWORD and _TOKEN; plus ATLAS_PROXMOX_TOKEN_ID,
// ATLAS_PROXMOX_FINGERPRINT and ATLAS_DOCKER_FINGERPRINT (a certificate pin,
// not secret: A2 design 6.3).
//
// Never any *_FILE name (that would let the UI make Atlas read a file of
// its choosing), nor ATLAS_LISTEN, _TLS_*, _TRUSTED_PROXIES, _ALLOW_HTTP,
// _UI_LOCKDOWN, _DATA_DIR, _READ_TOKEN, _MASTER_KEY_FILE, _LOG_LEVEL or
// anything else: those decide Atlas's own security and stay in the
// environment.
func Allowed(name string) bool {
	return allowed[name] && !strings.HasSuffix(name, "_FILE")
}

// nonSecret are the endings of the only settings that are not secret: a
// URL, a user name, a Proxmox token's ID and a certificate fingerprint. A URL
// with a user, password, query or fragment is refused, but its path can
// still hold a key (a token as a path part, or ";apikey=..."), so Atlas
// never shows a stored URL's path: pages, logs and exports show only its
// scheme, host and port (a rule for the connectors from A2 on).
var nonSecret = []string{"_URL", "_USER", "_TOKEN_ID", "_FINGERPRINT"}

// IsSecret reports whether a setting holds a secret. Every name is secret
// except an allowed one ending in _URL, _USER, _TOKEN_ID or _FINGERPRINT,
// so a secret setting added later, or a name nobody listed, is never shown
// back by mistake. Every setting is encrypted on disk either way; this is
// for the UI, which never shows a secret back.
func IsSecret(name string) bool {
	if !Allowed(name) {
		return true
	}
	for _, s := range nonSecret {
		if strings.HasSuffix(name, s) {
			return false
		}
	}
	return true
}

// SourceOf returns the source a setting belongs to by its prefix:
// "ATLAS_PROXMOX_URL" gives "PROXMOX". It gives "" for a name of no source,
// such as ATLAS_LISTEN.
func SourceOf(name string) string {
	rest, ok := strings.CutPrefix(name, "ATLAS_")
	if !ok {
		return ""
	}
	for _, src := range sources {
		if strings.HasPrefix(rest, src+"_") {
			return src
		}
	}
	return ""
}

// envSuffixes are the setting suffixes Atlas reads for a source, each also
// probed with _FILE. Overlay can only ask getenv about names it knows, so
// this list must cover every ATLAS_<SOURCE>_ name Atlas reads.
var envSuffixes = []string{"URL", "API_KEY", "USER", "PASSWORD", "TOKEN", "TOKEN_ID", "FINGERPRINT", "CA"}

// envSetsSource reports whether getenv has a non-empty value for any known
// setting of src, or for name itself.
func envSetsSource(getenv func(string) string, src, name string) bool {
	if name != "" && getenv(name) != "" {
		return true
	}
	for _, s := range envSuffixes {
		n := "ATLAS_" + src + "_" + s
		if getenv(n) != "" || getenv(n+"_FILE") != "" {
			return true
		}
	}
	return false
}

// Overlay returns a getenv that answers from the environment first and
// from values second, one source at a time: when the environment sets any
// ATLAS_<SOURCE>_ variable (for example ATLAS_PROXMOX_URL or
// ATLAS_PROXMOX_TOKEN_FILE), every setting of that source comes from the
// environment and none from values; otherwise from values. So a URL from
// the UI is never paired with a key from the environment, or the other way
// round. Names that belong to no source always come from the environment.
//
// A variable set to "" counts as unset. values only ever answers for names
// Allowed accepts, so a *_FILE or security setting in values is ignored.
// values is copied: later changes to the map do not show. Overlay asks
// getenv about the names Atlas reads (see envSuffixes), so a variable it
// does not know does not count here; FromEnv also scans the environment.
func Overlay(getenv func(string) string, values map[string]string) func(string) string {
	vals := maps.Clone(values)
	return func(name string) string {
		src := SourceOf(name)
		if src == "" || !Allowed(name) || envSetsSource(getenv, src, name) {
			return getenv(name)
		}
		return vals[name]
	}
}

// FromEnv reports which sources the environment sets (by prefix), so the
// UI can show them as read-only. environ is os.Environ()-style KEY=VALUE
// pairs, used to discover which ATLAS_<SOURCE>_ names exist; the known
// names are also asked of getenv. A name counts only when getenv gives it a
// non-empty value, as in Overlay. Only sources that are set appear in the
// map.
func FromEnv(getenv func(string) string, environ []string) map[string]bool {
	out := map[string]bool{}
	for _, src := range sources {
		if envSetsSource(getenv, src, "") {
			out[src] = true
		}
	}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if src := SourceOf(name); src != "" && getenv(name) != "" {
			out[src] = true
		}
	}
	return out
}

// checkName refuses a name the UI may not set.
func checkName(name string) error {
	if !Allowed(name) {
		return invalid(safeName(name) + " cannot be set from the web UI")
	}
	return nil
}

// CheckValue is the check Apply makes on a value for name (see checkValue),
// for internal/sourcecfg's environment source. Its errors match ErrInvalid,
// name the setting and never hold the value.
func CheckValue(name, v string) error { return checkValue(name, v) }

// ValidURL is the check Apply makes on a _URL value (see validURL).
func ValidURL(v string) bool { return validURL(v) }

// checkValue refuses a value that is not plain one-line text of at most
// 4 KiB, or (for a name ending in _URL) not an http, https, unix or tcp URL.
// Its errors name the setting and never hold the value.
func checkValue(name, v string) error {
	n := safeName(name)
	switch {
	case v == "":
		return invalid(n + " is empty")
	case len(v) > maxValue:
		return invalid(n + " is longer than 4096 bytes")
	case !utf8.ValidString(v):
		return invalid(n + " is not valid UTF-8 text")
	}
	for _, r := range v {
		// Cc: C0, DEL and C1 controls; Cf: invisible format characters such
		// as bidi overrides; Zl and Zp: line and paragraph separators.
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return invalid(n + " has a control character")
		}
	}
	if strings.HasSuffix(name, "_URL") && !validURL(v) {
		return invalid(n + " must be an http, https, unix or tcp URL without a user name, password, query or fragment")
	}
	return nil
}

// validURL accepts http, https and tcp URLs with a host, and unix URLs with
// an absolute socket path. Credentials in a URL are refused: they belong in
// the _USER, _PASSWORD and _API_KEY settings, which the UI never shows back.
// So are a query and a fragment ("?apikey=..."), even an empty one, since a
// _URL is not secret and may be shown.
func validURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.User != nil || u.Opaque != "" || strings.ContainsAny(v, "?#") {
		return false
	}
	switch u.Scheme {
	case "http", "https", "tcp":
		return u.Hostname() != ""
	case "unix":
		return u.Host == "" && strings.HasPrefix(u.Path, "/") && u.RawQuery == "" && u.Fragment == ""
	}
	return false
}

// safeName gives name for an error message when it looks like a setting
// name, and a stand-in otherwise, so error text never echoes arbitrary input.
func safeName(name string) string {
	if name == "" || len(name) > 64 {
		return "a setting name"
	}
	for _, c := range []byte(name) {
		if !('A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_') {
			return "a setting name"
		}
	}
	return name
}
