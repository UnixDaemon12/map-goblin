package sourcecfg

import (
	"errors"
	"fmt"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/vault"
)

// Environment sources (A2 design 6.3). The existing ATLAS_PROXMOX_* and
// ATLAS_DOCKER_* names define one read-only source per type:
//
//	Proxmox: ATLAS_PROXMOX_URL (https), ATLAS_PROXMOX_TOKEN_ID,
//	         ATLAS_PROXMOX_TOKEN (the secret, or "<token ID>=<secret>"),
//	         ATLAS_PROXMOX_FINGERPRINT (required).
//	Docker:  ATLAS_DOCKER_URL unix:///path: a socket proxy;
//	         https://host:port with ATLAS_DOCKER_TOKEN: the exporter;
//	         https://host:port without it: an https proxy;
//	         ATLAS_DOCKER_FINGERPRINT required for https.
//
// SSH, plain HTTP, a CA or a client certificate are set up on the Sources
// page, not in the environment. Any other ATLAS_PROXMOX_ or ATLAS_DOCKER_
// name Atlas knows (USER, PASSWORD, API_KEY, CA, and TOKEN_ID for Docker)
// is refused rather than ignored. Secrets follow the save rules, 16 bytes
// at least. An environment URL may carry a path, which is used to dial and
// never shown.

// envTypes are the types the environment can define, with their prefixes.
var envTypes = []struct{ typ, src string }{{TypeProxmox, "PROXMOX"}, {TypeDocker, "DOCKER"}}

// envConfig reads one type's environment source. getenv answers each name
// with its value, a *_FILE already resolved by the caller (cmd/atlas's
// credential rules). set is false when the environment sets none of the
// type's names. Every error starts with the ATLAS_* setting it is about
// (ATLAS_<TYPE>_* when no one setting is), never its value.
func envConfig(typ, src string, getenv func(string) string) (Spec, map[string]Secret, bool, error) {
	if !vault.FromEnv(getenv, nil)[src] {
		return Spec{}, nil, false, nil
	}
	name := func(s string) string { return "ATLAS_" + src + "_" + s }
	bad := func(msg string) (Spec, map[string]Secret, bool, error) {
		return Spec{}, nil, true, invalid(msg)
	}
	get := func(s string) string { return getenv(name(s)) }
	for _, s := range []string{"USER", "PASSWORD", "API_KEY", "CA"} {
		if get(s) != "" || getenv(name(s)+"_FILE") != "" {
			return bad(name(s) + " is not used by this source; remove it")
		}
	}
	u := get("URL")
	if u == "" {
		return bad(name("URL") + " is not set")
	}
	if err := vault.CheckValue(name("URL"), u); err != nil {
		return bad(name("URL") + " must be a URL without a user name, password, query or fragment")
	}
	a, err := parseEnvAddress(u)
	if err != nil {
		return bad(name("URL") + " is not an address this source takes")
	}
	pin := get("FINGERPRINT")
	if pin != "" {
		if err := vault.CheckValue(name("FINGERPRINT"), pin); err != nil {
			return bad(name("FINGERPRINT") + " must be one line of text")
		}
	}
	sp := Spec{Type: typ, Enabled: true, Addr: a, Pin: pin}
	secrets := map[string]Secret{}
	token := get("TOKEN")
	switch typ {
	case TypeProxmox:
		sp.Transport = TransportAPI
		sp.User = get("TOKEN_ID")
		if sp.User == "" || token == "" || pin == "" {
			return bad(name("URL") + ", " + name("TOKEN_ID") + ", " + name("TOKEN") + " and " + name("FINGERPRINT") + " must all be set")
		}
		token = strings.TrimPrefix(token, sp.User+"=")
		secrets[SecretToken] = NewSecret(token)
	case TypeDocker:
		if get("TOKEN_ID") != "" {
			return bad(name("TOKEN_ID") + " is not used by this source; remove it")
		}
		switch a.Scheme() {
		case SchemeUnix:
			sp.Transport = TransportProxy
			if token != "" || pin != "" {
				return bad(name("URL") + " is a socket, which takes no " + name("TOKEN") + " or " + name("FINGERPRINT"))
			}
		case SchemeHTTPS:
			sp.Transport = TransportProxy
			if token != "" {
				sp.Transport = TransportExporter
				secrets[SecretExporterToken] = NewSecret(token)
			}
		default:
			return bad(name("URL") + " must be unix:// or https://; set up SSH and plain HTTP sources on the Sources page")
		}
	}
	v, err := validate(sp, true)
	if err != nil {
		var ce *cfgError
		if errors.As(err, &ce) {
			return bad(envSetting(src, ce.msg) + ": " + ce.msg)
		}
		return bad(envSetting(src, "") + ": the environment source is not valid")
	}
	for n, s := range secrets {
		if err := CheckSecret(n, s); err != nil {
			return bad(name("TOKEN") + ": " + err.Error())
		}
	}
	return v, secrets, true, nil
}

// envSetting names the environment setting a validation message is about,
// so every envConfig error starts with an ATLAS_* name. A message about no
// one setting names the type's settings as ATLAS_<TYPE>_*.
func envSetting(src, msg string) string {
	name := "ATLAS_" + src + "_"
	switch {
	case strings.Contains(msg, "fingerprint"):
		return name + "FINGERPRINT"
	case strings.Contains(msg, "token ID"):
		return name + "TOKEN_ID"
	case strings.Contains(msg, "address"), strings.Contains(msg, "port"), strings.Contains(msg, "http"):
		return name + "URL"
	}
	return name + "*"
}

// SyncEnv reads the environment sources (see envConfig for the names) and
// keeps them live in the registry. A type seen for the first time gets a
// record with a number from the counter, persisted without settings or
// secrets. A type the environment no longer sets keeps its record, with
// no address, until Remove. Each type is independent: one that is invalid,
// or cannot get a record (ErrTooMany, ErrScopeCap, its counter used up),
// is left out with an error naming its settings, and the others still
// sync, records made earlier included.
func (r *Registry) SyncEnv(getenv func(string) string) error {
	var errs []error
	live := map[string]envLive{}
	for _, t := range envTypes {
		sp, sec, set, err := envConfig(t.typ, t.src, getenv)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if set {
			live[t.typ] = envLive{spec: sp, secrets: sec}
		}
	}
	failed := map[string]error{}
	err := r.mutate(func(d *doc) error {
		changed := false
		for _, t := range envTypes {
			if _, ok := live[t.typ]; !ok {
				continue
			}
			found := false
			for _, s := range d.sources {
				if s.Origin == OriginEnv && !s.Removed && s.Type == t.typ {
					found = true
					break
				}
			}
			if found {
				continue
			}
			if len(d.sources) >= maxRecords {
				failed[t.typ] = ErrTooMany
				continue
			}
			if activeScopes(*d)+1 > store.MaxScopes {
				failed[t.typ] = ErrScopeCap
				continue
			}
			n, err := allocate(d, t.typ)
			if err != nil {
				failed[t.typ] = err
				continue
			}
			d.sources = append(d.sources, Source{ID: sourceID(t.typ, n), N: n, Origin: OriginEnv, Spec: Spec{Type: t.typ, Enabled: true}})
			changed = true
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, t := range envTypes {
		if e, ok := failed[t.typ]; ok {
			delete(live, t.typ)
			errs = append(errs, fmt.Errorf("ATLAS_%s_*: the environment source cannot be recorded: %w", t.src, e))
		}
	}
	r.mu.Lock()
	r.env = live
	r.mu.Unlock()
	return errors.Join(errs...)
}
