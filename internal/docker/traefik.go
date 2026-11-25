package docker

import (
	"slices"
	"strings"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

// Traefik labels (A2 design 8.2, model2.go TraefikHosts): only the host
// arguments of router rules and the service port are kept. A rule is
// parsed whole; its other matchers' arguments (headers, queries, paths,
// client IPs) can hold shared secrets and are never kept.

const (
	traefikRouterPrefix  = "traefik.http.routers."
	traefikRuleSuffix    = ".rule"
	traefikServicePrefix = "traefik.http.services."
	traefikPortSuffix    = ".loadbalancer.server.port"
	// maxTraefikRuleBytes caps a rule parsed; a longer one is dropped.
	maxTraefikRuleBytes = 4096
	// maxTraefikDepth caps rule nesting.
	maxTraefikDepth = 32
)

// traefikRouterRule reports whether a label key is
// traefik.http.routers.<name>.rule with a dot-free, non-empty name.
func traefikRouterRule(key string) bool {
	return traefikName(key, traefikRouterPrefix, traefikRuleSuffix)
}

// traefikServicePort reports whether a label key is
// traefik.http.services.<name>.loadbalancer.server.port.
func traefikServicePort(key string) bool {
	return traefikName(key, traefikServicePrefix, traefikPortSuffix)
}

func traefikName(key, prefix, suffix string) bool {
	rest, ok := strings.CutPrefix(key, prefix)
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(rest, suffix)
	if !ok || name == "" || len(name) > 128 {
		return false
	}
	for i := range len(name) {
		if c := name[i]; !alnum(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// normTraefikHost returns a Host or HostSNI argument in canonical form: a
// DNS name or a single label, lower-cased, that redaction leaves alone.
func normTraefikHost(s string) (string, bool) {
	v, err := contract.NormFQDN(s)
	if err != nil {
		if v, err = contract.NormHostname(s); err != nil {
			return "", false
		}
	}
	if v != strings.TrimSuffix(strings.ToLower(s), ".") || redact.Text(v) != v {
		return "", false
	}
	return v, true
}

// traefikRuleHosts parses one router rule and returns the canonical host
// names its Host(...) and HostSNI(...) matchers name. A matcher under any
// negation ("!", directly or around a group, even twice) names a host the
// router does not serve, so its hosts are never kept. ok is false when the
// rule does not parse or keeps no host; the caller then drops the rule
// whole and counts it.
//
// Grammar: expr = term {("&&" | "||") term}; term = "!" term | "(" expr ")"
// | ident "(" [string {"," string}] ")"; a string is `...` or "..." with no
// backslash. Whitespace between tokens is ignored.
func traefikRuleHosts(rule string) (hosts []string, ok bool) {
	if len(rule) == 0 || len(rule) > maxTraefikRuleBytes {
		return nil, false
	}
	p := &ruleParser{s: rule}
	if !p.expr(0, false) {
		return nil, false
	}
	p.space()
	if p.i != len(p.s) || len(p.hosts) == 0 {
		return nil, false
	}
	slices.Sort(p.hosts)
	return slices.Compact(p.hosts), true
}

type ruleParser struct {
	s     string
	i     int
	hosts []string
}

func (p *ruleParser) space() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n' || p.s[p.i] == '\r') {
		p.i++
	}
}

func (p *ruleParser) lit(t string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], t) {
		p.i += len(t)
		return true
	}
	return false
}

// expr and term parse with neg set inside any negation.
func (p *ruleParser) expr(depth int, neg bool) bool {
	if depth > maxTraefikDepth || !p.term(depth, neg) {
		return false
	}
	for p.lit("&&") || p.lit("||") {
		if !p.term(depth, neg) {
			return false
		}
	}
	return true
}

func (p *ruleParser) term(depth int, neg bool) bool {
	if depth > maxTraefikDepth {
		return false
	}
	if p.lit("!") {
		return p.term(depth+1, true)
	}
	if p.lit("(") {
		return p.expr(depth+1, neg) && p.lit(")")
	}
	p.space()
	start := p.i
	for p.i < len(p.s) && alnum(p.s[p.i]) {
		p.i++
	}
	name := p.s[start:p.i]
	if name == "" || !(name[0] >= 'A' && name[0] <= 'Z' || name[0] >= 'a' && name[0] <= 'z') || !p.lit("(") {
		return false
	}
	host := !neg && (name == "Host" || name == "HostSNI")
	if p.lit(")") {
		return true
	}
	for {
		v, ok := p.str()
		if !ok {
			return false
		}
		if host {
			if h, ok := normTraefikHost(v); ok {
				p.hosts = append(p.hosts, h)
			}
		}
		if p.lit(")") {
			return true
		}
		if !p.lit(",") {
			return false
		}
	}
}

func (p *ruleParser) str() (string, bool) {
	p.space()
	if p.i >= len(p.s) || (p.s[p.i] != '`' && p.s[p.i] != '"') {
		return "", false
	}
	q := p.s[p.i]
	end := strings.IndexByte(p.s[p.i+1:], q)
	if end < 0 {
		return "", false
	}
	v := p.s[p.i+1 : p.i+1+end]
	if strings.IndexByte(v, '\\') >= 0 {
		return "", false
	}
	p.i += end + 2
	return v, true
}

// traefikLabels gathers the Traefik values of one container's labels:
// rules maps nothing (each rule is parsed as it is read) and only the
// result is kept.
type traefikLabels struct {
	hosts   []string
	rules   int // rules kept so far
	ports   []string
	dropped int
}

// rule parses and keeps one router rule's hosts, or counts it dropped.
func (t *traefikLabels) rule(v string) {
	h, ok := traefikRuleHosts(v)
	if !ok {
		t.dropped++
		return
	}
	t.hosts = append(t.hosts, h...)
	t.rules++
}

// port keeps one service port label, or counts it dropped.
func (t *traefikLabels) port(v string) {
	if _, ok := decPort(v); !ok {
		t.dropped++
		return
	}
	t.ports = append(t.ports, v)
}

// finish returns the kept hosts (sorted, unique) and the port: the one
// value all port labels agree on, else "" and counted. More than
// MaxTraefikHosts hosts is never cut to a partial list (design 8.2): every
// kept rule of the container is dropped whole and counted, and no host is
// kept.
func (t *traefikLabels) finish() (hosts []string, port string, dropped int) {
	slices.Sort(t.hosts)
	hosts = slices.Compact(t.hosts)
	if len(hosts) > MaxTraefikHosts {
		t.dropped += t.rules
		hosts = nil
	}
	slices.Sort(t.ports)
	ports := slices.Compact(t.ports)
	switch len(ports) {
	case 0:
	case 1:
		port = ports[0]
	default:
		t.dropped += len(ports)
	}
	if hosts == nil {
		hosts = []string{}
	}
	return hosts, port, t.dropped
}
