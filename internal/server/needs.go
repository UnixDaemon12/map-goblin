package server

// The Needs-you board (A2 design 9.5, 9.7, 11): the store's held and needs
// codes, the collector's codes at level needs or blocking, merge
// suggestions, acknowledgement (in memory until A3 journals it), and the
// password-confirmed answer to a forward clock jump.

import (
	"crypto/rand"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/UnixDaemon12/atlas/internal/collect"
	"github.com/UnixDaemon12/atlas/internal/collect/suggest"
	"github.com/UnixDaemon12/atlas/internal/graph"
	"github.com/UnixDaemon12/atlas/internal/graph/store"
)

// codeTexts says what each code means, in plain words.
var codeTexts = map[string]string{
	collect.CodeHeldRefusal:       "Some values this source read were refused as possibly secret. The counts say which kinds.",
	collect.CodeBlindRefusal:      "This source never completes: three reads in a row held things Atlas refuses.",
	collect.CodeReadNarrowed:      "This source no longer shows an area it showed before. What it showed there is now unknown.",
	collect.CodeClaimScanSlow:     "Checking this source's values took over a second.",
	collect.CodeOverLimit:         "This source holds more things than one scope may. Nothing of it was recorded on the last read.",
	collect.CodeBudget:            "Building this source's read took too long. Nothing of it was recorded.",
	collect.CodeTrimmed:           "Some things carried more identifiers than Atlas keeps; the extra ones were left out.",
	collect.CodeIdentityChanged:   "The system at this address is not the one first read here. Say whether it is the same machine.",
	collect.CodeAuthFailed:        "The credentials were refused. Fix them, then retry.",
	collect.CodePinChanged:        "The server's certificate no longer matches the saved fingerprint. Check it, then save the new one.",
	collect.CodeHostKeyChanged:    "The host's SSH key no longer matches the saved one. Check it, then save the new one.",
	collect.CodeTableRevised:      "Atlas reads less of this source than before; what it no longer reads goes away.",
	collect.CodeSourcesDamaged:    "The sources file is damaged or sealed with another key. Nothing is read until it is fixed.",
	collect.CodeExcessPrivilege:   "The Proxmox token holds more than the audit role. Atlas refuses to read with it.",
	collect.CodeAgentUnavailable:  "The token cannot read guest agent addresses.",
	collect.CodeProxyWritable:     "The Docker proxy lets requests change the engine. Atlas refuses to read through it.",
	collect.CodeProxyBroad:        "The Docker proxy allows more than Atlas reads.",
	collect.CodeSSHUnrestricted:   "The SSH key runs more than Atlas's forced command. Atlas refuses to read with it.",
	collect.CodeEngineIDDuplicate: "Two Docker engines show the same engine ID (a cloned machine). They are kept apart.",
	collect.CodeTransportV1:       "This Docker host runs an older SSH line or exporter. Update it for full coverage.",
	collect.CodeSuggestMerge:      "A Docker engine and a Proxmox guest look like one machine.",
	collect.CodeDiscoveryFailed:   "Atlas could not list this source's members, so none of them is read until it can.",
	store.NeedClockForward:        "The clock jumped forward. Reads wait until you accept the new time.",
	"broken":                      "A write to the graph store failed. Restart Atlas to settle it.",
}

// codeText is a code's plain sentence ("" for one without).
func codeText(code string) string { return codeTexts[code] }

// outcomeTexts say what a test outcome means.
var outcomeTexts = map[string]string{
	"ok":                          "Atlas read the source.",
	collect.ReasonUnreachable:     "Atlas could not reach the address.",
	collect.ReasonAuth:            "The credentials were refused.",
	collect.ReasonTLSPin:          "The certificate does not match the fingerprint.",
	collect.ReasonHostKey:         "The host key does not match.",
	collect.ReasonTimeout:         "The source did not answer in time.",
	collect.ReasonBadResponse:     "The source's answer was not one Atlas accepts.",
	collect.ReasonOverLimit:       "The source holds more than Atlas reads at once.",
	collect.ReasonExcessPrivilege: "The token holds more than the audit role. Remove what is listed below, then test again.",
	collect.ReasonIdentityChanged: "Another system answers at this address. Say whether it is the same machine.",
	collect.ReasonProxyWritable:   "The proxy lets requests change the engine. Atlas will not read through it.",
	collect.ReasonProxyBroad:      "The proxy allows more than Atlas reads. Narrow it, or allow it with your password.",
	collect.ReasonSSHUnrestricted: "The SSH key is not locked to Atlas's forced command.",
	"address-changed":             "The secrets are bound to another address or fingerprint.",
	"secret-missing":              "A secret this source needs is not set.",
	"internal":                    "Atlas could not run the test. Its log says why.",
}

// outcomeText is a test outcome's sentence.
func outcomeText(o string) string {
	if t, ok := outcomeTexts[o]; ok {
		return t
	}
	return "The test failed."
}

// needRow is one Needs-you item as shown.
type needRow struct {
	Key, Code, Source, Scope, Level, Since, Text, Counts string
	Detail                                               []string
	Acked                                                bool
	// AcceptDrop offers the accept-drop answer (design 9.3, 10.6): a
	// source scope that reads less than before.
	AcceptDrop bool
}

// mergeRow is one merge suggestion as shown, with its stable ID for the
// Yes and No answers.
type mergeRow struct {
	ID, Engine, Guest, Node, Reasons string
	Weak                             bool
}

// needsData is the board's data.
type needsData struct {
	StoreOpen   bool
	Collecting  bool
	ClockAnswer bool
	Rows        []needRow
	Acked       []needRow
	Merges      []mergeRow
}

// acks are the acknowledged items, by key, with the first-seen time they
// were acknowledged at: an item raised again later shows as new. They live
// in memory until A3 journals them.
type acks struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// maxAcks caps the acknowledgements kept.
const maxAcks = 1024

func (a *acks) acked(key string, since time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.m[key]
	return ok && t.Equal(since)
}

func (a *acks) add(key string, since time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]time.Time{}
	}
	if _, ok := a.m[key]; !ok && len(a.m) >= maxAcks {
		for k := range a.m { // full: drop an arbitrary one
			delete(a.m, k)
			break
		}
	}
	a.m[key] = since
}

// needKey is one item's key: code, source and scope.
func needKey(n collect.Need) string { return n.Code + "|" + n.Source + "|" + n.Scope }

// needKeyPattern is a key as a form carries it.
var needKeyPattern = regexp.MustCompile(`^[a-z0-9.-]{1,64}\|([a-z0-9-]{1,16}-[0-9]{1,7})?\|([a-z0-9.-]{1,64})?$`)

// suggestKey is a per-process key for merge suggestion IDs: the store does
// not hand out its own, and the IDs are shown nowhere.
var (
	suggestKeyOnce sync.Once
	suggestKey     graph.IDKey
)

func mergeKey() graph.IDKey {
	suggestKeyOnce.Do(func() {
		var k [32]byte
		var id [16]byte
		_, _ = rand.Read(k[:])
		_, _ = rand.Read(id[:])
		suggestKey, _ = graph.NewIDKey(k, id)
	})
	return suggestKey
}

func (s *Server) needsData() needsData {
	d := needsData{StoreOpen: s.deps.Store != nil, Collecting: s.deps.Collector != nil}
	var items []collect.Need
	switch {
	case s.deps.Collector != nil:
		items = s.deps.Collector.Board()
	case s.deps.Store != nil:
		st := s.deps.Store.State()
		if st.Held != "" {
			items = append(items, collect.Need{Code: st.Held, Level: collect.LevelBlocking})
		}
		if st.Broken {
			items = append(items, collect.Need{Code: "broken", Level: collect.LevelBlocking})
		}
		for _, c := range st.Needs {
			items = append(items, collect.Need{Code: c, Level: collect.LevelNeeds})
		}
	}
	if s.deps.Store != nil && slices.Contains(s.deps.Store.State().Needs, store.NeedClockForward) {
		d.ClockAnswer = true
	}
	slices.SortStableFunc(items, func(a, b collect.Need) int {
		if a.Level != b.Level {
			if a.Level == collect.LevelBlocking {
				return -1
			}
			if b.Level == collect.LevelBlocking {
				return 1
			}
		}
		return strings.Compare(needKey(a), needKey(b))
	})
	for _, n := range items {
		row := needRow{Key: needKey(n), Code: n.Code, Source: n.Source, Scope: n.Scope, Level: n.Level,
			Since: s.when(n.Since), Text: codeText(n.Code), Counts: countsText(n.Counts), Detail: codeDetail(n.Code, n.Detail),
			AcceptDrop: acceptDropCode(n)}
		if s.acks.acked(row.Key, n.Since) {
			row.Acked = true
			d.Acked = append(d.Acked, row)
			continue
		}
		d.Rows = append(d.Rows, row)
	}
	for _, m := range s.merges() {
		var rs []string
		for _, r := range m.Reasons {
			rs = append(rs, string(r))
		}
		d.Merges = append(d.Merges, mergeRow{ID: string(m.ID), Engine: m.EngineLabel, Guest: m.GuestLabel, Node: m.NodeLabel,
			Reasons: strings.Join(rs, ", "), Weak: m.Weak})
	}
	return d
}

// acceptDropCode reports whether a board item takes the accept-drop answer.
func acceptDropCode(n collect.Need) bool {
	return n.Source != "" && n.Scope != "" && (n.Code == collect.CodeReadNarrowed || n.Code == collect.CodeTableRevised)
}

// decisionLister is the store's read of its stored decisions;
// *store.Store has it. Without it no decided pair is hidden.
type decisionLister interface{ Decisions() []graph.Decision }

// merges are the current merge suggestions, decided pairs hidden.
func (s *Server) merges() []suggest.Merge {
	g := s.graphNow()
	if g == nil {
		return nil
	}
	var smb map[string]string
	if s.deps.Collector != nil {
		smb = s.deps.Collector.SMBIOS()
	}
	var dec []graph.Decision
	if dl, ok := s.deps.Store.(decisionLister); ok {
		dec = dl.Decisions()
	}
	return suggest.Merges(suggest.Input{Graph: g, Key: mergeKey(), SMBIOS: smb, Decisions: dec})
}

// maxFormKey caps a facet key or suggestion ID a form carries.
const maxFormKey = 600

// decisionPost answers one merge suggestion (design 10.4 step 4): Yes
// commits DecideMerge, No (keep apart) DecideSplit. Password-free and
// allowed under lockdown (design 11). A suggestion that is not current is
// the unknown-path answer.
func (s *Server) decisionPost(merge bool) func(http.ResponseWriter, *http.Request, viewer) {
	return func(w http.ResponseWriter, r *http.Request, v viewer) {
		if s.deps.Collector == nil {
			http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
			return
		}
		id := r.PostFormValue("id")
		if id == "" || len(id) > maxFormKey {
			notFound(w, r)
			return
		}
		var found *suggest.Merge
		for _, m := range s.merges() {
			if string(m.ID) == id {
				found = &m
				break
			}
		}
		if found == nil {
			notFound(w, r)
			return
		}
		d, word, flash := found.SplitDecision(), "keep-apart", "Recorded: they are kept apart."
		if merge {
			d, word, flash = found.MergeDecision(), "merge", "Recorded: they are one machine."
		}
		if err := s.deps.Collector.Decide(d); err != nil {
			s.deps.Logf("warn", "a %s answer was not recorded: %s", word, errKind(err))
			s.renderNeeds(w, r, v, http.StatusConflict, "", decideFailed)
			return
		}
		s.deps.Logf("info", "a %s answer was recorded from %s", word, s.clientAddr(r))
		s.renderNeeds(w, r, v, http.StatusOK, flash, "")
	}
}

// parseFacetKey reads a "scope|native" form value.
func parseFacetKey(v string) (graph.FacetKey, bool) {
	if v == "" || len(v) > maxFormKey {
		return graph.FacetKey{}, false
	}
	sc, native, ok := strings.Cut(v, "|")
	if !ok || sc == "" || native == "" {
		return graph.FacetKey{}, false
	}
	return graph.FacetKey{Scope: sc, Native: native}, true
}

// runsOnPost places a Docker engine on a Proxmox guest (design 10.4 step
// 4, the proxy engine that shares no key): DecideMerge of the source's own
// engine facet and a guest facet, both in the graph now. Password-free
// and allowed under lockdown (design 11).
func (s *Server) runsOnPost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.deps.Collector == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	src, ok := s.sourceOf(r.PostFormValue("id"))
	g := s.graphNow()
	ek, eok := parseFacetKey(r.PostFormValue("engine"))
	gk, gok := parseFacetKey(r.PostFormValue("guest"))
	if !ok || src.Removed || g == nil || !eok || !gok {
		notFound(w, r)
		return
	}
	own, hasEngine := engineOf(g, src)
	if !hasEngine || own != ek || !isGuestFacet(gk) {
		notFound(w, r)
		return
	}
	if _, in := g.FacetIndex(gk); !in {
		notFound(w, r)
		return
	}
	if err := s.deps.Collector.Decide(graph.Decision{Kind: graph.DecideMerge, Facets: []graph.FacetKey{ek, gk}}); err != nil {
		s.deps.Logf("warn", "a runs-on answer for %s was not recorded: %s", src.ID, errKind(err))
		s.renderSource(w, r, v, src, nil, nil, http.StatusConflict, "", decideFailed)
		return
	}
	s.deps.Logf("info", "a runs-on answer for %s was recorded from %s", src.ID, s.clientAddr(r))
	s.renderSource(w, r, v, src, nil, nil, http.StatusOK, "Recorded: the engine runs on that guest.", "")
}

// acceptDropPost accepts a source scope's narrowed read (design 9.3,
// 10.6): DecideAcceptDrop for that scope. Only an item on the board that
// offers it is accepted; anything else is the unknown-path answer.
// Password-free and allowed under lockdown (design 11).
func (s *Server) acceptDropPost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.deps.Collector == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	key := r.PostFormValue("key")
	if !needKeyPattern.MatchString(key) {
		notFound(w, r)
		return
	}
	var found *collect.Need
	for _, n := range s.board() {
		if needKey(n) == key && acceptDropCode(n) {
			found = &n
			break
		}
	}
	if found == nil {
		notFound(w, r)
		return
	}
	switch err := s.deps.Collector.AcceptDrop(found.Source, found.Scope); {
	case errors.Is(err, collect.ErrNoScope):
		notFound(w, r)
		return
	case err != nil:
		s.deps.Logf("warn", "an accept-drop for %s was not recorded: %s", found.Source, errKind(err))
		s.renderNeeds(w, r, v, http.StatusConflict, "", decideFailed)
		return
	}
	s.deps.Logf("info", "an accept-drop for %s was recorded from %s", found.Source, s.clientAddr(r))
	s.renderNeeds(w, r, v, http.StatusOK, "Accepted. What it no longer reads goes away at its next complete read.", "")
}

func (s *Server) needsPage(w http.ResponseWriter, r *http.Request, v viewer) {
	s.renderNeeds(w, r, v, http.StatusOK, "", "")
}

func (s *Server) renderNeeds(w http.ResponseWriter, r *http.Request, v viewer, status int, flash, errText string) {
	p := page{Title: "Needs you", Nav: "needs", CSRF: v.sess.CSRF, Flash: flash, Error: errText}
	p.Data = s.needsData()
	s.render(w, r, "needs", status, p)
}

// needsAckPost acknowledges one item on the board now: password-free. An
// item that is not on the board is the unknown-path answer.
func (s *Server) needsAckPost(w http.ResponseWriter, r *http.Request, v viewer) {
	key := r.PostFormValue("key")
	if !needKeyPattern.MatchString(key) {
		notFound(w, r)
		return
	}
	var found *collect.Need
	for _, n := range s.board() {
		if needKey(n) == key {
			found = &n
			break
		}
	}
	if found == nil {
		notFound(w, r)
		return
	}
	s.acks.add(key, found.Since)
	s.renderNeeds(w, r, v, http.StatusOK, "Acknowledged. It shows again if it is raised again.", "")
}

// acceptClockPost is the answer to a forward clock jump (design 9.5): the
// password, then the store takes the new time and the readers resume.
func (s *Server) acceptClockPost(w http.ResponseWriter, r *http.Request, v viewer) {
	if s.cfg.Lockdown {
		http.Error(w, refusedSourceLockdown, http.StatusForbidden)
		return
	}
	if s.deps.Collector == nil || s.deps.Store == nil {
		http.Error(w, refusedNoCollector, http.StatusServiceUnavailable)
		return
	}
	if !slices.Contains(s.deps.Store.State().Needs, store.NeedClockForward) {
		s.renderNeeds(w, r, v, http.StatusConflict, "", clockNoAnswer)
		return
	}
	if msg, status := s.verifyPassword(r); msg != "" {
		s.renderNeeds(w, r, v, status, "", msg)
		return
	}
	if err := s.deps.Collector.AcceptClock(); err != nil {
		s.renderNeeds(w, r, v, http.StatusServiceUnavailable, "", refusedNoCollector)
		return
	}
	s.deps.Logf("info", "the new clock time was accepted from %s", s.clientAddr(r))
	s.renderNeeds(w, r, v, http.StatusOK, "The new time is accepted. Reads resume.", "")
}
