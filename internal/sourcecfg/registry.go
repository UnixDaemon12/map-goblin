package sourcecfg

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/UnixDaemon12/atlas/internal/graph/store"
	"github.com/UnixDaemon12/atlas/internal/vault"
)

// FileName is the sealed source document's name in the data folder.
const FileName = "sources.sealed"

// File format.
const (
	docVersion  = 1
	docAD       = "atlas sources doc v1"
	secretAD    = "atlas source secret v1"
	nonceSize   = 12
	tagSize     = 16
	padStep     = 256
	maxFile     = 8 << 20
	maxRecords  = 1024
	maxSecrets  = 4
	keyIDLength = 16
)

// Registry errors. Each message is a plain sentence without a secret, a
// path inside an address, or the refused input.
var (
	// ErrDamaged: sources.sealed is damaged, changed outside Atlas, or holds
	// what this Atlas does not accept. It is never overwritten.
	ErrDamaged = errors.New("the sources file is damaged or was changed outside Atlas")
	// ErrOtherKey: sources.sealed was sealed with another master key.
	ErrOtherKey = errors.New("the sources file was sealed with another master key")
	// ErrNotFound: no source has that ID.
	ErrNotFound = errors.New("no such source")
	// ErrRemoved: the source was removed.
	ErrRemoved = errors.New("the source was removed")
	// ErrEnvManaged: the source is managed by the environment and cannot be
	// changed on the Sources page.
	ErrEnvManaged = errors.New("this source is managed by the environment")
	// ErrRetype: a saved secret would go to a new address, pin or transport
	// without a new value or the password (A2 design 6.5).
	// Its text is RetypeMessage without the capital and full stop.
	ErrRetype = errors.New("type the secret again, or confirm with your password, to send it to a new address")
	// ErrScopeCap: one more source would pass the store's scope cap.
	ErrScopeCap = fmt.Errorf("at most %d source scopes can be read at once; remove a source first", store.MaxScopes)
	// ErrTooMany: the file holds as many records as it may; purge removed
	// sources first.
	ErrTooMany = errors.New("the sources file is full; purge removed sources first")
	// ErrSecretMissing: a secret the transport needs is not set.
	ErrSecretMissing = errors.New("a secret this source needs is not set")
)

func pathError(kind error, path, why string) error {
	return &cfgError{kind, fmt.Sprintf("the sources file %s %s", path, why)}
}

// sealedSecret is one secret sealed on its own (A2 design 6.2).
type sealedSecret struct{ nonce, data []byte }

func (s sealedSecret) clone() sealedSecret {
	return sealedSecret{slices.Clone(s.nonce), slices.Clone(s.data)}
}

// String gives "[hidden]".
func (sealedSecret) String() string { return hidden }

// GoString gives "[hidden]".
func (sealedSecret) GoString() string { return hidden }

// Format gives "[hidden]".
func (sealedSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// LogValue gives "[hidden]".
func (sealedSecret) LogValue() slog.Value { return slog.StringValue(hidden) }

// doc is the decoded document.
type doc struct {
	next    map[string]int
	sources []Source
}

func (d doc) clone() doc {
	c := doc{next: maps.Clone(d.next), sources: make([]Source, len(d.sources))}
	for i, s := range d.sources {
		c.sources[i] = s.clone()
	}
	if c.next == nil {
		c.next = map[string]int{}
	}
	return c
}

func (d *doc) find(id string) int {
	return slices.IndexFunc(d.sources, func(s Source) bool { return s.ID == id })
}

// envLive is the environment source of one type as last read.
type envLive struct {
	spec    Spec
	secrets map[string]Secret
}

// Registry is Atlas's sealed source document. It is safe for concurrent
// use. Every change re-reads the file first, so it never overwrites a file
// that is damaged or sealed with another key, and picks up one restored
// meanwhile; then it writes atomically (temporary file, mode 0600, fsync,
// rename, fsync of the folder). On any error nothing changes on disk or in
// memory.
type Registry struct {
	path string
	seal *vault.Sealer

	mu  sync.Mutex
	doc doc
	env map[string]envLive
}

// Open reads sources.sealed at path with the master key's sources subkey.
// A missing file is an empty document. Open always returns a Registry
// (nil only for a key that is not loaded): after an error it holds no
// sources and every change refuses, until the file is fixed or moved away.
func Open(path string, key vault.Key) (*Registry, error) {
	seal, err := key.SourcesAEAD()
	if err != nil {
		return nil, errors.New("set ATLAS_MASTER_KEY_FILE first: sources need the master key")
	}
	r := &Registry{path: path, seal: seal, doc: doc{next: map[string]int{}}, env: map[string]envLive{}}
	d, err := r.load()
	if err != nil {
		return r, err
	}
	r.doc = d
	return r, nil
}

// Sources returns every source, removed ones included, in file order. An
// environment source carries the address and settings last read from the
// environment (none when the environment no longer sets it).
func (r *Registry) Sources() []Source {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Source, 0, len(r.doc.sources))
	for _, s := range r.doc.sources {
		out = append(out, r.withEnv(s.clone()))
	}
	return out
}

// Source returns one source by ID.
func (r *Registry) Source(id string) (Source, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.doc.find(id)
	if i < 0 {
		return Source{}, false
	}
	return r.withEnv(r.doc.sources[i].clone()), true
}

// withEnv fills an environment record with its live settings.
func (r *Registry) withEnv(s Source) Source {
	if s.Origin != OriginEnv || s.Removed {
		return s
	}
	if live, ok := r.env[s.Type]; ok {
		enabled, interval, label := s.Enabled, s.Interval, s.Label
		s.Spec = live.spec
		s.Enabled, s.Interval, s.Label = enabled, interval, label
		s.sealed = map[string]sealedSecret{}
		for n := range live.secrets {
			s.sealed[n] = sealedSecret{} // marks "set"; env secrets are never sealed
		}
	}
	return s
}

// ActiveScopes counts the scopes the sources take: one per Docker source,
// one per Proxmox node (at least one per Proxmox source), including removed
// sources until the store releases them and Purge drops their records.
func (r *Registry) ActiveScopes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return activeScopes(r.doc)
}

func activeScopes(d doc) int {
	n := 0
	for _, s := range d.sources {
		// Legacy removed Proxmox records lost their mappings; reserve the cap until purge.
		if s.LegacyRemoved() {
			n += store.MaxScopes
			continue
		}
		// A removed Proxmox record holds exactly its kept node scopes: none
		// when it never found a node or all were released.
		if s.Removed && s.Type == TypeProxmox {
			n += len(s.NodeScopes)
			continue
		}
		n += max(1, len(s.NodeScopes))
	}
	return n
}

// Add saves a new source from the Sources page with its typed secrets
// (every secret its transport needs). It returns the source with its new
// ID. The number comes from the per-type counter and is never reused.
func (r *Registry) Add(sp Spec, typed map[string]Secret) (Source, error) {
	sp, err := Validate(sp)
	if err != nil {
		return Source{}, err
	}
	sec, err := checkTyped(sp, typed)
	if err != nil {
		return Source{}, err
	}
	var out Source
	err = r.mutate(func(d *doc) error {
		if len(d.sources) >= maxRecords {
			return ErrTooMany
		}
		if activeScopes(*d)+1 > store.MaxScopes {
			return ErrScopeCap
		}
		n, err := allocate(d, sp.Type)
		if err != nil {
			return err
		}
		s := Source{ID: sourceID(sp.Type, n), N: n, Origin: OriginUI, Spec: sp, sealed: map[string]sealedSecret{}}
		for name, v := range sec {
			ss, err := r.sealSecret(s, name, v)
			if err != nil {
				return err
			}
			s.sealed[name] = ss
		}
		if err := needSecrets(s, sec); err != nil {
			return err
		}
		d.sources = append(d.sources, s)
		out = s.clone()
		return nil
	})
	return out, err
}

// Update saves a changed source. The type cannot change. Typed secrets
// replace the saved ones. When the transport, address or pin changes and a
// saved secret this transport takes was not typed again, it is re-bound to
// the new address only when passwordOK (the admin's password was verified
// in this request); otherwise ErrRetype. Saved secrets the new transport
// does not take are dropped.
func (r *Registry) Update(id string, sp Spec, typed map[string]Secret, passwordOK bool) (Source, error) {
	sp, err := Validate(sp)
	if err != nil {
		return Source{}, err
	}
	sec, err := checkTyped(sp, typed)
	if err != nil {
		return Source{}, err
	}
	var out Source
	err = r.mutate(func(d *doc) error {
		i, err := editable(d, id)
		if err != nil {
			return err
		}
		old := d.sources[i]
		if old.Type != sp.Type {
			return invalid("the source type cannot change; remove the source and add a new one")
		}
		next := old.clone()
		next.Spec = sp
		next.sealed = map[string]sealedSecret{}
		moved := !sameTarget(old.Spec, sp)
		for _, name := range secretNames(sp.Type, sp.Transport) {
			if v, ok := sec[name]; ok {
				ss, err := r.sealSecret(next, name, v)
				if err != nil {
					return err
				}
				next.sealed[name] = ss
				continue
			}
			ss, ok := old.sealed[name]
			if !ok {
				continue
			}
			if !moved {
				next.sealed[name] = ss.clone()
				continue
			}
			if !passwordOK {
				return ErrRetype
			}
			v, err := r.openSecret(old, name, ss)
			if err != nil {
				return err
			}
			ns, err := r.sealSecret(next, name, v)
			if err != nil {
				return err
			}
			next.sealed[name] = ns
		}
		// A proxy without a client certificate keeps no client key.
		if sp.Transport == TransportProxy && sp.CertPEM == "" {
			delete(next.sealed, SecretClientKey)
		}
		if err := r.needSecretsSealed(next, sec); err != nil {
			return err
		}
		d.sources[i] = next
		out = next.clone()
		return nil
	})
	return out, err
}

// Remove marks a source removed and drops its secrets and settings. Its
// number stays retired. An environment source can be removed only once the
// environment no longer sets it.
func (r *Registry) Remove(id string) error {
	return r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		s := d.sources[i]
		if s.Removed {
			return ErrRemoved
		}
		if s.Origin == OriginEnv {
			if _, live := r.env[s.Type]; live {
				return ErrEnvManaged
			}
		}
		d.sources[i] = Source{ID: s.ID, N: s.N, Origin: s.Origin, Removed: true, Retained: true, NodeScopes: s.NodeScopes, Spec: Spec{Type: s.Type}}
		return nil
	})
}

// Purge drops a removed source's record. Its numbers stay retired by the
// counter. Call it once the store has released the source's scopes.
func (r *Registry) Purge(id string) error {
	return r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		if !d.sources[i].Removed {
			return invalid("only a removed source can be purged")
		}
		d.sources = slices.Delete(d.sources, i, i+1)
		return nil
	})
}

// ReleaseNode forgets a node reservation after the store has released its scope.
// Its number remains retired by the counter; repeated release is harmless.
func (r *Registry) ReleaseNode(id string, scope int) error {
	return r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		s := &d.sources[i]
		if s.Type != TypeProxmox || scope < 1 || scope > maxScopeN {
			return invalid("a valid Proxmox node scope is required")
		}
		for node, n := range s.NodeScopes {
			if n == scope {
				delete(s.NodeScopes, node)
				return nil
			}
		}
		return errUnchanged
	})
}

// SetEnabled pauses or resumes a source (environment sources too).
func (r *Registry) SetEnabled(id string, on bool) error {
	return r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		if d.sources[i].Removed {
			return ErrRemoved
		}
		d.sources[i].Enabled = on
		return nil
	})
}

// SetIdentity records the identity of a source's first good read, or a new
// one after the admin's "same machine" answer (A2 design 9.6). The zero
// Identity clears it.
func (r *Registry) SetIdentity(id string, ident Identity) error {
	ident = Identity{Name: ident.Name, Members: slices.Clone(ident.Members)}
	if !validIdentity(ident) {
		return invalid("the identity must be a printable name and a sorted list of distinct printable members")
	}
	return r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		if d.sources[i].Removed {
			return ErrRemoved
		}
		d.sources[i].Identity = ident
		return nil
	})
}

// NodeScope returns the scope number of a Proxmox source's node,
// allocating one from the counter the first time the node is seen (lead
// decision 17.1). A new node past the scope cap gives ErrScopeCap.
func (r *Registry) NodeScope(id, node string) (int, error) {
	if !ValidNodeName(node) {
		return 0, invalid("the node name must be [A-Za-z0-9][A-Za-z0-9.-], at most 63 characters")
	}
	var n int
	err := r.mutate(func(d *doc) error {
		i := d.find(id)
		if i < 0 {
			return ErrNotFound
		}
		s := &d.sources[i]
		if s.Removed {
			return ErrRemoved
		}
		if s.Type != TypeProxmox {
			return invalid("only a Proxmox source has node scopes")
		}
		if v, ok := s.NodeScopes[node]; ok {
			n = v
			return errUnchanged
		}
		added := 0 // the first node uses the source's existing reservation
		if len(s.NodeScopes) > 0 {
			added = 1
		}
		if activeScopes(*d)+added > store.MaxScopes {
			return ErrScopeCap
		}
		v, err := allocate(d, TypeProxmox)
		if err != nil {
			return err
		}
		if s.NodeScopes == nil {
			s.NodeScopes = map[string]int{}
		}
		s.NodeScopes[node] = v
		n = v
		return nil
	})
	return n, err
}

// Secrets returns a source's saved secrets, bound to its saved address and
// pin, for its worker. An environment source's come from the environment.
func (r *Registry) Secrets(id string) (Secrets, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.doc.find(id)
	if i < 0 {
		return Secrets{}, ErrNotFound
	}
	s := r.doc.sources[i]
	if s.Removed {
		return Secrets{}, ErrRemoved
	}
	if s.Origin == OriginEnv {
		live, ok := r.env[s.Type]
		if !ok {
			return Secrets{}, ErrNotFound
		}
		return bind(live.spec.Addr, live.spec.Pin, live.secrets), nil
	}
	m, err := r.openAll(s)
	if err != nil {
		return Secrets{}, err
	}
	return bind(s.Addr, s.Pin, m), nil
}

// TestSecrets decides, by TestPlan, which secrets a connection test of the
// form may send, and returns them bound to the form's address and pin. id
// is the saved source ("" for a new one). Typed secrets are checked like a
// save (16 bytes at least). PlanRefused comes with ErrRetype. Nothing is
// saved. An environment source can be tested only as the environment
// sets it, with nothing typed.
func (r *Registry) TestSecrets(id string, form Spec, typed map[string]Secret, passwordOK bool) (Secrets, Decision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var saved *Source
	if id != "" {
		i := r.doc.find(id)
		if i < 0 {
			return Secrets{}, PlanRefused, ErrNotFound
		}
		s := r.doc.sources[i]
		if s.Removed {
			return Secrets{}, PlanRefused, ErrRemoved
		}
		if s.Origin == OriginEnv {
			// As the environment sets it (its URL may carry a path), with
			// nothing typed, and nowhere else.
			live, ok := r.env[s.Type]
			f, err := validate(form, true)
			if !ok || err != nil || anyTyped(typed) || !sameTarget(live.spec, f) {
				return Secrets{}, PlanRefused, ErrEnvManaged
			}
			return bind(live.spec.Addr, live.spec.Pin, live.secrets), PlanSaved, nil
		}
		saved = &s
	}
	form, err := Validate(form)
	if err != nil {
		return Secrets{}, PlanRefused, err
	}
	sec, err := checkTyped(form, typed)
	if err != nil {
		return Secrets{}, PlanRefused, err
	}
	d := TestPlan(saved, form, len(sec) > 0, passwordOK)
	switch d {
	case PlanSaved, PlanRebind:
		m, err := r.openAll(*saved)
		if err != nil {
			return Secrets{}, PlanRefused, err
		}
		for n := range m {
			if !slices.Contains(secretNames(form.Type, form.Transport), n) {
				delete(m, n)
			}
		}
		return bind(form.Addr, form.Pin, m), d, nil
	case PlanTyped:
		return bind(form.Addr, form.Pin, sec), d, nil
	}
	return Secrets{}, PlanRefused, ErrRetype
}

// anyTyped reports whether any typed secret is non-empty.
func anyTyped(typed map[string]Secret) bool {
	for _, v := range typed {
		if !v.IsZero() {
			return true
		}
	}
	return false
}

// EachSecret calls fn with every secret of every source, saved and from
// the environment, for the scrubber at load (A2 design 7.1). A saved
// secret that does not open stops it with ErrDamaged. fn runs with the
// registry locked, so it must not call the Registry.
func (r *Registry) EachSecret(fn func(src Source, name string, s Secret)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.doc.sources {
		if s.Removed {
			continue
		}
		if s.Origin == OriginEnv {
			if live, ok := r.env[s.Type]; ok {
				src := r.withEnv(s.clone())
				for _, n := range slices.Sorted(maps.Keys(live.secrets)) {
					fn(src, n, live.secrets[n])
				}
			}
			continue
		}
		m, err := r.openAll(s)
		if err != nil {
			return err
		}
		for _, n := range slices.Sorted(maps.Keys(m)) {
			fn(s.clone(), n, m[n])
		}
	}
	return nil
}

// errUnchanged ends a mutation that changed nothing, without writing.
var errUnchanged = errors.New("unchanged")

// mutate re-reads the file, applies fn to a copy, and writes it.
func (r *Registry) mutate(fn func(*doc) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	base, err := r.load()
	if err != nil {
		return err
	}
	next := base.clone()
	if err := fn(&next); err != nil {
		if errors.Is(err, errUnchanged) {
			r.doc = base
			return nil
		}
		return err
	}
	raw, err := r.encode(next)
	if err != nil {
		return err
	}
	if err := writeAtomic(r.path, raw); err != nil {
		return err
	}
	r.doc = next
	return nil
}

// editable finds a UI source that may change.
func editable(d *doc, id string) (int, error) {
	i := d.find(id)
	switch {
	case i < 0:
		return 0, ErrNotFound
	case d.sources[i].Removed:
		return 0, ErrRemoved
	case d.sources[i].Origin == OriginEnv:
		return 0, ErrEnvManaged
	}
	return i, nil
}

// allocate takes the next number of typ.
func allocate(d *doc, typ string) (int, error) {
	n := d.next[typ]
	if n == 0 {
		n = 1
	}
	if n > maxScopeN {
		return 0, invalid("this source type has used every source number")
	}
	d.next[typ] = n + 1
	return n, nil
}

// checkTyped keeps the non-empty typed secrets, checks each, and refuses a
// name the transport does not take.
func checkTyped(sp Spec, typed map[string]Secret) (map[string]Secret, error) {
	out := map[string]Secret{}
	names := secretNames(sp.Type, sp.Transport)
	for _, name := range slices.Sorted(maps.Keys(typed)) {
		v := typed[name]
		if v.IsZero() {
			continue
		}
		if !slices.Contains(names, name) {
			return nil, invalid("this transport does not take that secret")
		}
		if err := CheckSecret(name, v); err != nil {
			return nil, err
		}
		out[name] = v
	}
	if v, ok := out[SecretClientKey]; ok {
		if sp.CertPEM == "" {
			return nil, invalid("a client key needs its client certificate")
		}
		if !keyPairMatches(sp.CertPEM, v) {
			return nil, invalid("the client key does not match the client certificate")
		}
	}
	return out, nil
}

// needSecrets checks a new source holds what its transport needs.
func needSecrets(s Source, typed map[string]Secret) error {
	for _, n := range requiredSecrets(s.Spec) {
		if _, ok := typed[n]; !ok {
			return ErrSecretMissing
		}
	}
	return nil
}

// needSecretsSealed checks an updated source holds what its transport
// needs, and that a kept client key still matches a changed certificate.
func (r *Registry) needSecretsSealed(s Source, typed map[string]Secret) error {
	for _, n := range requiredSecrets(s.Spec) {
		if !s.HasSecret(n) {
			return ErrSecretMissing
		}
	}
	if ss, ok := s.sealed[SecretClientKey]; ok {
		if _, fresh := typed[SecretClientKey]; !fresh {
			v, err := r.openSecret(s, SecretClientKey, ss)
			if err != nil {
				return err
			}
			if !keyPairMatches(s.CertPEM, v) {
				return invalid("the saved client key does not match the new client certificate; type the key again")
			}
		}
	}
	return nil
}

func requiredSecrets(sp Spec) []string {
	switch {
	case sp.Type == TypeProxmox:
		return []string{SecretToken}
	case sp.Transport == TransportSSH:
		return []string{SecretSSHKey}
	case sp.Transport == TransportExporter:
		return []string{SecretExporterToken}
	case sp.Transport == TransportProxy && sp.CertPEM != "":
		return []string{SecretClientKey}
	}
	return nil
}

// secretAD binds a secret to its source number, type, transport, canonical
// address, pin and name (A2 design 6.2, with the transport and name added
// so a secret cannot move between transports or slots).
func secretADFor(s Source, name string) []byte {
	var out []byte
	for _, f := range []string{secretAD, strconv.Itoa(s.N), s.Type, s.Transport, s.Addr.canonical(), s.Pin, name} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func (r *Registry) sealSecret(s Source, name string, v Secret) (sealedSecret, error) {
	n, ct, err := r.seal.Seal(secretADFor(s, name), v.bytes())
	if err != nil {
		return sealedSecret{}, err
	}
	return sealedSecret{n, ct}, nil
}

func (r *Registry) openSecret(s Source, name string, ss sealedSecret) (Secret, error) {
	plain, err := r.seal.Open(secretADFor(s, name), ss.nonce, ss.data)
	if err != nil {
		return Secret{}, pathError(ErrDamaged, r.path, "holds a secret that does not open for its address; type it again")
	}
	return newSecretBytes(plain), nil
}

func (r *Registry) openAll(s Source) (map[string]Secret, error) {
	m := map[string]Secret{}
	for name, ss := range s.sealed {
		v, err := r.openSecret(s, name, ss)
		if err != nil {
			return nil, err
		}
		m[name] = v
	}
	return m, nil
}

// The on-disk forms.
type envelope struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	Nonce   string `json:"nonce"`
	Data    string `json:"data"`
}

type wireDoc struct {
	Version int            `json:"version"`
	Next    map[string]int `json:"next"`
	Sources []wireSource   `json:"sources"`
}

type wireSource struct {
	ID        string                `json:"id"`
	Type      string                `json:"type"`
	N         int                   `json:"n"`
	Origin    string                `json:"origin"`
	Removed   bool                  `json:"removed,omitempty"`
	Retained  bool                  `json:"retained,omitempty"`
	Label     string                `json:"label,omitempty"`
	Enabled   bool                  `json:"enabled,omitempty"`
	Interval  int                   `json:"interval,omitempty"`
	Transport string                `json:"transport,omitempty"`
	Addr      string                `json:"addr,omitempty"`
	Pin       string                `json:"pin,omitempty"`
	User      string                `json:"user,omitempty"`
	From      string                `json:"from,omitempty"`
	CA        string                `json:"ca,omitempty"`
	Cert      string                `json:"cert,omitempty"`
	Broad     bool                  `json:"broad,omitempty"`
	Plain     bool                  `json:"plain,omitempty"`
	Identity  *wireIdentity         `json:"identity,omitempty"`
	Nodes     map[string]int        `json:"nodes,omitempty"`
	Secrets   map[string]wireSealed `json:"secrets,omitempty"`
}

type wireIdentity struct {
	Name    string   `json:"name"`
	Members []string `json:"members,omitempty"`
}

type wireSealed struct {
	N string `json:"n"`
	D string `json:"d"`
}

var b64 = base64.StdEncoding

func unb64(s string) ([]byte, bool) {
	b, err := b64.Strict().DecodeString(s)
	if err != nil || b64.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// encode seals d into the file form.
func (r *Registry) encode(d doc) ([]byte, error) {
	w := wireDoc{Version: docVersion, Next: d.next, Sources: make([]wireSource, 0, len(d.sources))}
	for _, s := range d.sources {
		ws := wireSource{ID: s.ID, Type: s.Type, N: s.N, Origin: s.Origin, Removed: s.Removed, Retained: s.Retained}
		if len(s.NodeScopes) > 0 {
			ws.Nodes = s.NodeScopes
		}
		if !s.Removed {
			ws.Label, ws.Enabled, ws.Interval = s.Label, s.Enabled, s.Interval
			if !s.Identity.IsZero() {
				ws.Identity = &wireIdentity{Name: s.Identity.Name, Members: s.Identity.Members}
			}
			if s.Origin == OriginUI {
				ws.Transport, ws.Addr, ws.Pin, ws.User, ws.From = s.Transport, s.Addr.canonical(), s.Pin, s.User, s.SSHFrom
				ws.CA, ws.Cert, ws.Broad, ws.Plain = s.CAPEM, s.CertPEM, s.AllowBroad, s.AllowPlainHTTP
				if len(s.sealed) > 0 {
					ws.Secrets = map[string]wireSealed{}
					for n, ss := range s.sealed {
						ws.Secrets[n] = wireSealed{b64.EncodeToString(ss.nonce), b64.EncodeToString(ss.data)}
					}
				}
			}
		}
		w.Sources = append(w.Sources, ws)
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(w); err != nil {
		return nil, errors.New("cannot encode the sources")
	}
	if rem := plain.Len() % padStep; rem != 0 {
		plain.Write(bytes.Repeat([]byte{' '}, padStep-rem))
	}
	defer clear(plain.Bytes())
	nonce, ct, err := r.seal.Seal([]byte(docAD), plain.Bytes())
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{Version: docVersion, Key: r.seal.KeyID(), Nonce: b64.EncodeToString(nonce), Data: b64.EncodeToString(ct)})
	if err != nil {
		return nil, errors.New("cannot encode the sources")
	}
	raw = append(raw, '\n')
	if len(raw) > maxFile {
		return nil, invalid("the sources would make the sources file larger than 8 MiB")
	}
	return raw, nil
}

// load reads and opens the file; a missing file is an empty document.
func (r *Registry) load() (doc, error) {
	raw, err := readFile(r.path, maxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return doc{next: map[string]int{}}, nil
	case errors.Is(err, errNotRegular):
		return doc{}, pathError(ErrDamaged, r.path, "is not a regular file; move it away")
	case errors.Is(err, errTooLarge):
		return doc{}, pathError(ErrDamaged, r.path, "is larger than 8 MiB; restore it from a backup or move it away")
	case err != nil:
		return doc{}, fmt.Errorf("cannot read the sources file %s", r.path)
	}
	plain, err := r.unseal(raw)
	if err != nil {
		return doc{}, err
	}
	defer clear(plain)
	d, err := decodeDoc(plain)
	if err != nil {
		return doc{}, pathError(ErrDamaged, r.path, "holds sources this Atlas does not accept; restore it from a backup or move it away")
	}
	return d, nil
}

// unseal checks the canonical envelope and opens it.
func (r *Registry) unseal(raw []byte) ([]byte, error) {
	dmg := pathError(ErrDamaged, r.path, "is damaged or was changed outside Atlas; restore it from a backup or move it away")
	var env envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, dmg
	}
	canon, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, append(canon, '\n')) || env.Version != docVersion || !isKeyID(env.Key) {
		return nil, dmg
	}
	nonce, ok1 := unb64(env.Nonce)
	data, ok2 := unb64(env.Data)
	if !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < tagSize {
		return nil, dmg
	}
	plain, err := r.seal.Open([]byte(docAD), nonce, data)
	if err != nil {
		if env.Key != r.seal.KeyID() {
			return nil, &cfgError{ErrOtherKey, fmt.Sprintf("the sources file %s was sealed with another master key (key ID %s, this key is %s)", r.path, env.Key, r.seal.KeyID())}
		}
		return nil, dmg
	}
	if env.Key != r.seal.KeyID() {
		clear(plain)
		return nil, dmg
	}
	return plain, nil
}

func isKeyID(s string) bool {
	return len(s) == keyIDLength && strings.Trim(s, "0123456789abcdef") == ""
}

// decodeDoc decodes and checks the plaintext document. It accepts only
// what encode writes: every record valid, numbers unique and below their
// counters, removed records stripped, environment records without
// settings or secrets.
func decodeDoc(plain []byte) (doc, error) {
	fail := errors.New("bad document")
	var w wireDoc
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return doc{}, fail
	}
	if rest, _ := io.ReadAll(dec.Buffered()); strings.TrimSpace(string(rest)) != "" {
		return doc{}, fail
	}
	if w.Version != docVersion || len(w.Sources) > maxRecords || len(w.Next) > 2 {
		return doc{}, fail
	}
	d := doc{next: map[string]int{}}
	for typ, n := range w.Next {
		if (typ != TypeProxmox && typ != TypeDocker) || n < 2 || n > maxScopeN+1 {
			return doc{}, fail
		}
		d.next[typ] = n
	}
	used := map[string]bool{} // "<type>-<n>" for every number, sources and nodes
	envLiveType := map[string]bool{}
	for _, ws := range w.Sources {
		s, err := decodeSource(ws)
		if err != nil {
			return doc{}, fail
		}
		lim := d.next[s.Type]
		nums := []int{s.N}
		for _, v := range s.NodeScopes {
			nums = append(nums, v)
		}
		for _, n := range nums {
			key := sourceID(s.Type, n)
			if n >= lim || used[key] {
				return doc{}, fail
			}
			used[key] = true
		}
		if s.Origin == OriginEnv && !s.Removed {
			if envLiveType[s.Type] {
				return doc{}, fail
			}
			envLiveType[s.Type] = true
		}
		d.sources = append(d.sources, s)
	}
	// Older writers admitted live sources without counting removed reservations.
	// Keep those files readable; allocation now waits for their retained scopes.
	live := 0
	for _, s := range d.sources {
		if !s.Removed {
			live += max(1, len(s.NodeScopes))
		}
	}
	if live > store.MaxScopes {
		return doc{}, fail
	}
	return d, nil
}

// decodeSource checks one record.
func decodeSource(ws wireSource) (Source, error) {
	fail := errors.New("bad source")
	if (ws.Type != TypeProxmox && ws.Type != TypeDocker) || ws.N < 1 || ws.N > maxScopeN || ws.ID != sourceID(ws.Type, ws.N) {
		return Source{}, fail
	}
	if ws.Origin != OriginUI && ws.Origin != OriginEnv {
		return Source{}, fail
	}
	s := Source{ID: ws.ID, N: ws.N, Origin: ws.Origin, Removed: ws.Removed, Retained: ws.Retained, Spec: Spec{Type: ws.Type}}
	if ws.Retained && !ws.Removed {
		return Source{}, fail
	}
	settings := ws.Transport != "" || ws.Addr != "" || ws.Pin != "" || ws.User != "" || ws.From != "" ||
		ws.CA != "" || ws.Cert != "" || ws.Broad || ws.Plain || len(ws.Secrets) > 0
	if ws.Nodes != nil {
		if ws.Type != TypeProxmox || len(ws.Nodes) == 0 || len(ws.Nodes) > store.MaxScopes {
			return Source{}, fail
		}
		s.NodeScopes = map[string]int{}
		for node, n := range ws.Nodes {
			if !ValidNodeName(node) || n < 1 || n > maxScopeN {
				return Source{}, fail
			}
			s.NodeScopes[node] = n
		}
	}
	if ws.Removed {
		if settings || ws.Label != "" || ws.Enabled || ws.Interval != 0 || ws.Identity != nil {
			return Source{}, fail
		}
		return s, nil
	}
	if ws.Identity != nil {
		s.Identity = Identity{Name: ws.Identity.Name, Members: ws.Identity.Members}
		if s.Identity.IsZero() || !validIdentity(s.Identity) {
			return Source{}, fail
		}
	}
	if ws.Origin == OriginEnv {
		if settings {
			return Source{}, fail
		}
		if err := checkLabel(ws.Label); err != nil {
			return Source{}, fail
		}
		if ws.Interval != 0 && (ws.Interval < MinIntervalSeconds || ws.Interval > MaxIntervalSeconds) {
			return Source{}, fail
		}
		s.Label, s.Enabled, s.Interval = ws.Label, ws.Enabled, ws.Interval
		return s, nil
	}
	a, err := ParseAddress(ws.Addr)
	if err != nil {
		return Source{}, fail
	}
	sp := Spec{Type: ws.Type, Transport: ws.Transport, Label: ws.Label, Enabled: ws.Enabled, Interval: ws.Interval,
		Addr: a, Pin: ws.Pin, User: ws.User, SSHFrom: ws.From, CAPEM: ws.CA, CertPEM: ws.Cert,
		AllowBroad: ws.Broad, AllowPlainHTTP: ws.Plain}
	v, err := Validate(sp)
	// Only what Validate leaves unchanged was written by encode.
	if err != nil || v.Addr.canonical() != ws.Addr || v.Pin != sp.Pin || v.SSHFrom != sp.SSHFrom || v.CertPEM != sp.CertPEM {
		return Source{}, fail
	}
	s.Spec = v
	if len(ws.Secrets) > maxSecrets {
		return Source{}, fail
	}
	s.sealed = map[string]sealedSecret{}
	names := secretNames(v.Type, v.Transport)
	for name, sv := range ws.Secrets {
		nonce, ok1 := unb64(sv.N)
		data, ok2 := unb64(sv.D)
		if !slices.Contains(names, name) || !ok1 || !ok2 || len(nonce) != nonceSize || len(data) < tagSize+MinSecretBytes || len(data) > tagSize+maxKeyBytes {
			return Source{}, fail
		}
		s.sealed[name] = sealedSecret{nonce, data}
	}
	for _, n := range requiredSecrets(v) {
		if !s.HasSecret(n) {
			return Source{}, fail
		}
	}
	if s.HasSecret(SecretClientKey) && v.CertPEM == "" {
		return Source{}, fail
	}
	return s, nil
}

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file too large")
)

// readFile reads a regular file of at most limit bytes, opened without
// blocking, so a FIFO or device is never waited on.
func readFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if st.Size() > limit {
		return nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	return b, nil
}

// writeAtomic replaces path with data, readable only by the owner.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".sources-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write the sources file in %s", dir)
	}
	tmp := f.Name()
	fail := func() error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the sources file in %s", dir)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail()
	}
	if _, err := f.Write(data); err != nil {
		return fail()
	}
	if err := f.Sync(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the sources file in %s", dir)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot write the sources file in %s", dir)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
