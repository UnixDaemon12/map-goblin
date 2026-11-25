package collect

import "github.com/UnixDaemon12/atlas/internal/sourcecfg"

// SecretLister is what RegisterSecrets reads; *sourcecfg.Registry
// satisfies it.
type SecretLister interface {
	EachSecret(fn func(src sourcecfg.Source, name string, s sourcecfg.Secret)) error
	Sources() []sourcecfg.Source
}

// RegisterSecrets hands every saved and environment secret, in every form
// that could reach a log line (sourcecfg.ScrubForms: the value, its URL
// escape, PVEAPIToken=, Bearer, each PEM or OpenSSH line), and each long
// path segment of an environment source's URL (sourcecfg.ScrubAddressForms),
// to add: the log scrubber (design 7.1). serve calls it at load, and the
// Sources page after every save, before any worker or test uses the value.
// It is idempotent. An error (a saved secret that does not open) leaves
// what was registered so far registered.
func RegisterSecrets(r SecretLister, add func(string)) error {
	for _, src := range r.Sources() {
		if src.Origin == sourcecfg.OriginEnv && !src.Removed {
			for _, f := range sourcecfg.ScrubAddressForms(src.Addr) {
				add(f)
			}
		}
	}
	return r.EachSecret(func(src sourcecfg.Source, name string, s sourcecfg.Secret) {
		for _, f := range sourcecfg.ScrubForms(src, name, s) {
			add(f)
		}
	})
}
