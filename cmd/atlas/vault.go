package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/vault"
)

// settingsFile is where source settings saved in the web UI will live,
// sealed with the master key, in the data directory.
const settingsFile = "settings.json"

// openVault loads the master key and the saved settings. A missing key
// file is created when its folder allows it. What goes wrong is logged, not
// a reason to stop: Atlas still runs without the vault. Errors name paths,
// never key material.
func openVault(getenv func(string) string, dataDir string, logf func(string, string, ...any)) *vault.Store {
	_, store := openVaultKey(getenv, dataDir, logf)
	return store
}

// openVaultKey is openVault that also returns the master key, zero when it
// did not load. The key comes back even when settings.json does not open:
// the source registry and the graph store check it on their own.
func openVaultKey(getenv func(string) string, dataDir string, logf func(string, string, ...any)) (vault.Key, *vault.Store) {
	var none vault.Key
	path := getenv("ATLAS_MASTER_KEY_FILE")
	if path == "" {
		logf("info", "no master key set (ATLAS_MASTER_KEY_FILE), so Atlas cannot keep source keys yet")
		return none, nil
	}
	path, shown, err := credentialPath(getenv, "ATLAS_MASTER_KEY", path)
	if err != nil {
		logf("error", "the master key cannot be used (%v)", err)
		return none, nil
	}
	// A key in systemd's credentials folder is made by the installer, never
	// here: that folder is read-only, and a new key would lose every saved
	// setting. Its group says nothing there (root's, with an ACL for the
	// service), so only other users are checked.
	inCreds := inCredentials(path, getenv("CREDENTIALS_DIRECTORY"))
	// A full path there that is not there (the drop-in's %d/master_key when
	// systemd did not hand the key over) is named as the credential it is,
	// as a credential's name is, never as a file "which does not exist":
	// the error it gets says so itself.
	if inCreds && shown != path {
		shown = "the systemd credential ATLAS_MASTER_KEY_FILE names"
	}
	// The vault's errors name the key as "the master key file PATH". With
	// the value hidden (a credential's path ends in it, and a path where
	// nothing is could be a key pasted in by mistake), shown names the file
	// in its place, as a whole: "the systemd credential ... names does not
	// exist", "cannot read the file ... names, which cannot be reached".
	hide := func(err error) string {
		msg := err.Error()
		if shown == path {
			return msg
		}
		msg = strings.ReplaceAll(msg, "the master key file "+path, shown)
		return strings.ReplaceAll(msg, path, shown)
	}
	// The key stays apart from the data, so a backup of the data never
	// holds the key that opens it: a key inside the data folder, named
	// there or reached through a link, is refused and never created. A
	// hard link out of it is refused by LoadKey, which refuses any key file
	// with more than one name. A bind mount from inside the data folder's
	// source on the host, of the key file or of a folder holding it, cannot
	// be told apart here (R5-CLM-B): the key's source must not be inside the
	// data folder's source.
	if inside(path, dataDir) {
		what := "the master key " + path
		if shown != path {
			what = "the master key file ATLAS_MASTER_KEY_FILE names"
		}
		logf("error", "%s is inside the data folder %s; keep it apart from the data (for example in its own folder or volume), so a backup of the data never holds the key", what, dataDir)
		return none, nil
	}
	// A key its group can read is accepted only for Atlas's own groups,
	// decided by inGroup, as for the TLS key.
	key, created, err := vault.LoadKeyWith(path, vault.LoadOptions{Create: !inCreds, AnyGroup: inCreds, MemberOf: inGroup})
	if err != nil {
		if inCreds {
			logf("error", "systemd did not hand Atlas its master key (%s)", hide(err))
		} else {
			logf("error", "the master key cannot be used (%s)", hide(err))
		}
		return none, nil
	}
	if created {
		// Nothing was at the path before (credentialPath found none), so it
		// is never shown, and shown would still say it does not exist.
		logf("info", "created a new master key in the file ATLAS_MASTER_KEY_FILE names; keep it apart from the data directory, and back it up")
	}
	store, err := vault.Open(filepath.Join(dataDir, settingsFile), key)
	switch {
	case errors.Is(err, vault.ErrOtherKey):
		logf("error", "%s was sealed with another master key; put the original key back, or move %s aside to start again", settingsFile, settingsFile)
		return key, nil
	case err != nil:
		logf("error", "the saved settings cannot be opened (%v)", err)
		return key, nil
	}
	return key, store
}

// resolve evaluates every link in an absolute form of p. For a file that
// does not exist yet, it evaluates the folder and keeps the name.
func resolve(p string) (string, bool) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r, true
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", false
	}
	return filepath.Join(dir, filepath.Base(abs)), true
}

// inside reports whether path, with every link evaluated, is dir or lies
// within it. It compares dir with path and each folder above it, up to the
// root, as files (os.SameFile), never as text, so a path that names dir in
// other letters on a case-insensitive file system, or through a second
// mount of it, is inside too. A path whose folder does not exist is not
// inside: the key cannot be read or made there anyway, and LoadKey says why.
func inside(path, dir string) bool {
	p, ok := resolve(path)
	if !ok {
		return false
	}
	d, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for a := p; ; a = filepath.Dir(a) {
		if fi, err := os.Stat(a); err == nil && os.SameFile(fi, d) {
			return true
		}
		if filepath.Dir(a) == a {
			return false
		}
	}
}

// inCredentials reports whether path lies in systemd's credentials folder:
// credsDir ($CREDENTIALS_DIRECTORY) or anything under /run/credentials. It
// is decided as inside decides, on the path with every link evaluated, so
// a path that leaves the folder through ".." or a link is not in it. Only
// when the key's folder does not exist, and nothing can be evaluated, does
// the cleaned absolute path decide.
func inCredentials(path, credsDir string) bool {
	dirs := []string{"/run/credentials"}
	if credsDir != "" {
		dirs = append(dirs, credsDir)
	}
	if _, ok := resolve(path); !ok {
		abs, err := filepath.Abs(path)
		if err != nil {
			return false
		}
		for _, d := range dirs {
			if da, err := filepath.Abs(d); err == nil && strings.HasPrefix(abs, da+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	for _, d := range dirs {
		if inside(path, d) {
			return true
		}
	}
	return false
}

// checkSecretRoles refuses one secret in both roles: the read token is
// handed to every scraper, so it must never be the master key that seals
// the saved settings. install.sh compares the two settings' paths; here
// Atlas compares what it actually reads: the two files as files
// (os.SameFile, which sees every spelling, link and credentials-folder
// path of one file) and the token with the key file's contents (any
// encoding, constant time), which also sees a copy. A key file that does
// not exist yet (Atlas makes a random one) or cannot be read is not
// compared; openVault reports that. Only the settings are named.
func checkSecretRoles(getenv func(string) string, readToken string) error {
	keyValue := getenv("ATLAS_MASTER_KEY_FILE")
	if readToken == "" || keyValue == "" {
		return nil
	}
	keyPath, _, err := credentialPath(getenv, "ATLAS_MASTER_KEY", keyValue)
	if err != nil {
		return nil // openVault refuses it and says why
	}
	tokenName := "ATLAS_READ_TOKEN"
	if tv := getenv("ATLAS_READ_TOKEN_FILE"); tv != "" {
		tokenName = "ATLAS_READ_TOKEN_FILE"
		if tokenPath, _, err := credentialPath(getenv, "ATLAS_READ_TOKEN", tv); err == nil {
			a, aerr := os.Stat(tokenPath)
			b, berr := os.Stat(keyPath)
			if aerr == nil && berr == nil && os.SameFile(a, b) {
				return fmt.Errorf("%s and ATLAS_MASTER_KEY_FILE name the same file: the read token is handed to every scraper, so it must never be the master key; give each its own file", tokenName)
			}
		}
	}
	if same, err := vault.SameAsKey(keyPath, readToken); err == nil && same {
		return fmt.Errorf("the read token (%s) is the master key (ATLAS_MASTER_KEY_FILE): the read token is handed to every scraper, so it must never be the master key; give the read token its own value", tokenName)
	}
	return nil
}
