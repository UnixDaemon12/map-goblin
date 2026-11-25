package docker

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"
)

// readBounded reads at most limit+1 bytes and refuses anything longer.
func readBounded(r io.Reader, limit int) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, false
	}
	return b, true
}

// preflight checks the host and read time shared by every decoder.
func preflight(host string, at time.Time) error {
	if !ValidHost(host) {
		return ErrHost
	}
	if at.IsZero() {
		return ErrResponse
	}
	return nil
}

// stream reads one JSON text token by token through a single decoder, so
// each input byte is parsed once: no level re-parses a raw copy of the
// level below, and an array is counted while it is read, so one over its
// cap is refused before the extra element is decoded. Object keys are
// matched exactly, never folded, and a repeated key refuses the object.
type stream struct {
	d    *json.Decoder
	skip json.RawMessage // reused for ignored members
	over bool            // a count cap refused the input (v2 decoders report ErrOverLimit)
}

func newStream(b []byte) *stream {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber() // numbers arrive as their literal text, for port16
	return &stream{d: d}
}

func (s *stream) token() (json.Token, bool) {
	t, err := s.d.Token()
	return t, err == nil
}

// open reads the opening delimiter of an object ('{') or array ('['). A
// JSON null is accepted (and reported) only when nullOK.
func (s *stream) open(delim json.Delim, nullOK bool) (isNull, ok bool) {
	t, ok := s.token()
	if !ok {
		return false, false
	}
	if t == nil {
		return true, nullOK
	}
	return false, t == delim
}

// members reads the members of an object whose '{' was read, calling member
// for each key in input order; member must read the value.
func (s *stream) members(member func(key string) bool) bool {
	var seen keySet
	for s.d.More() {
		t, ok := s.token()
		key, isKey := t.(string)
		if !ok || !isKey || !seen.add(key) || !member(key) {
			return false
		}
	}
	t, ok := s.token()
	return ok && t == json.Delim('}')
}

// elements reads the elements of an array whose '[' was read, calling elem
// for each; elem must read the value. More than limit elements are refused
// before the extra one is read.
func (s *stream) elements(limit int, elem func() bool) bool {
	for n := 0; s.d.More(); n++ {
		if n == limit {
			s.over = true
			return false
		}
		if !elem() {
			return false
		}
	}
	t, ok := s.token()
	return ok && t == json.Delim(']')
}

// str reads a JSON string; anything else (null included) is refused.
func (s *stream) str() (string, bool) {
	t, ok := s.token()
	v, isStr := t.(string)
	return v, ok && isStr
}

// optStr reads an optional JSON string: null is "", a non-string is
// refused. An absent member is never read, so it stays "".
func (s *stream) optStr() (string, bool) {
	t, ok := s.token()
	if !ok {
		return "", false
	}
	if t == nil {
		return "", true
	}
	v, isStr := t.(string)
	return v, isStr
}

// port reads a JSON number as port16 judges it; null is refused unless
// nullOK, and then reads as 0.
func (s *stream) port(nullOK bool) (uint16, bool) {
	t, ok := s.token()
	if !ok {
		return 0, false
	}
	if t == nil {
		return 0, nullOK
	}
	n, isNum := t.(json.Number)
	if !isNum {
		return 0, false
	}
	return port16(n)
}

// number reads the literal text of a JSON number.
func (s *stream) number() (json.Number, bool) {
	t, ok := s.token()
	n, isNum := t.(json.Number)
	return n, ok && isNum
}

// skipValue reads and drops one well-formed value of any kind.
func (s *stream) skipValue() bool { return s.d.Decode(&s.skip) == nil }

// end reports whether nothing but whitespace follows the value read.
func (s *stream) end() bool {
	_, err := s.d.Token()
	return err == io.EOF
}

// keySet holds the keys of one object, a few inline and the rest in a map,
// so a repeated key is found without quadratic work.
type keySet struct {
	few  [8]string
	n    int
	many map[string]struct{}
}

// add records key and reports false if it was already there.
func (k *keySet) add(key string) bool {
	if k.many != nil {
		if _, dup := k.many[key]; dup {
			return false
		}
		k.many[key] = struct{}{}
		return true
	}
	for _, x := range k.few[:k.n] {
		if x == key {
			return false
		}
	}
	if k.n < len(k.few) {
		k.few[k.n] = key
		k.n++
		return true
	}
	k.many = make(map[string]struct{}, 2*len(k.few))
	for _, x := range k.few {
		k.many[x] = struct{}{}
	}
	k.many[key] = struct{}{}
	return true
}

// port16 decodes a JSON integer in 0..65535 from its literal text. Strings,
// fractions, exponents and negatives are refused.
func port16[T ~string | ~[]byte](raw T) (uint16, bool) {
	if len(raw) == 0 || len(raw) > 5 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if (raw[0] == '0' && len(raw) > 1) || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

// pickName applies the name rule to candidate names: strip one leading "/",
// then take the first entry with no "/" left (legacy link aliases contain
// one). The chosen entry must be a valid name.
func pickName(names []string) (string, bool) {
	for _, n := range names {
		n = strings.TrimPrefix(n, "/")
		if !strings.Contains(n, "/") {
			return n, validName(n)
		}
	}
	return "", false
}

// ---- docker ps (forced command) ----

var psKeys = []string{"name", "image", "state", "ports", "networks", "project", "service"}

// DecodePS decodes the newline-separated JSON objects printed by the SSH
// forced command for host, read at at. Each line has exactly the members
// name, image, state, ports, networks, project and service, all strings.
// Empty input is an empty listing; a blank line inside the data, an unknown
// member or anything unexpected refuses the whole input.
func DecodePS(host string, r io.Reader, at time.Time) (Observation, error) {
	if err := preflight(host, at); err != nil {
		return Observation{}, err
	}
	b, ok := readBounded(r, MaxResponseBytes)
	if !ok {
		return Observation{}, ErrResponse
	}
	cs := []Container{}
	if len(b) > 0 {
		b = bytes.TrimSuffix(b, []byte("\n"))
		// Count the lines before splitting, so a listing over the cap is
		// refused before anything is built for it.
		if bytes.Count(b, []byte("\n")) >= MaxContainers {
			return Observation{}, ErrResponse
		}
		lines := bytes.Split(b, []byte("\n"))
		cs = make([]Container, 0, len(lines))
		for _, line := range lines {
			c, ok := psContainer(line)
			if !ok {
				return Observation{}, ErrResponse
			}
			cs = append(cs, c)
		}
	}
	return finishObservation(host, SourceSSH, cs, at)
}

// psContainer decodes one line: an object with exactly the psKeys members,
// each a string, and nothing after it.
func psContainer(line []byte) (Container, bool) {
	var c Container
	var v [7]string // in psKeys order
	seen := 0
	st := newStream(line)
	if _, ok := st.open('{', false); !ok {
		return c, false
	}
	ok := st.members(func(key string) bool {
		i := slices.Index(psKeys, key)
		if i < 0 {
			return false
		}
		var ok bool
		v[i], ok = st.str()
		seen |= 1 << i
		return ok
	})
	if !ok || seen != 1<<len(psKeys)-1 || !st.end() {
		return c, false
	}
	name, image, state, ports, networks, project, service := v[0], v[1], v[2], v[3], v[4], v[5], v[6]
	if c.Name, ok = pickName(strings.Split(name, ",")); !ok {
		return c, false
	}
	if c.Image, ok = cleanImage(image); !ok {
		return c, false
	}
	c.State = parseState(state)
	if c.Ports, ok = parsePSPorts(ports); !ok {
		return c, false
	}
	if networks != "" {
		if strings.Count(networks, ",") >= MaxNetworks {
			return c, false
		}
		c.Networks = strings.Split(networks, ",")
	}
	c.Project, c.Service = cleanLabel(project), cleanLabel(service)
	return c, finishContainer(&c)
}

// parsePSPorts parses docker ps's port text: entries separated by ", ",
// each "[hostIP:hostPort->]containerPort/proto", where either port may be a
// range "lo-hi" of the same length. Ranges are expanded; the raw total is
// capped at maxRawPorts here and at MaxPorts once de-duplicated.
func parsePSPorts(s string) ([]Port, bool) {
	if s == "" {
		return nil, true
	}
	var out []Port
	for _, e := range strings.Split(s, ", ") {
		var hostIP, hostPart string
		target := e
		if i := strings.Index(e, "->"); i >= 0 {
			hostPart, target = e[:i], e[i+2:]
			j := strings.LastIndexByte(hostPart, ':')
			if j < 0 {
				return nil, false
			}
			hostIP, hostPart = hostPart[:j], hostPart[j+1:]
			if strings.HasPrefix(hostIP, "[") && strings.HasSuffix(hostIP, "]") {
				hostIP = hostIP[1 : len(hostIP)-1]
			}
			var ok bool
			if hostIP, ok = canonicalHostIP(hostIP); !ok || hostIP == "" {
				return nil, false
			}
		}
		slash := strings.IndexByte(target, '/')
		if slash < 0 {
			return nil, false
		}
		proto := target[slash+1:]
		if !validProto(proto) {
			return nil, false
		}
		clo, chi, ok := portRange(target[:slash])
		if !ok {
			return nil, false
		}
		n := int(chi) - int(clo) + 1
		if len(out)+n > maxRawPorts {
			return nil, false
		}
		var hlo uint16
		if hostPart != "" || hostIP != "" {
			lo, hi, ok := portRange(hostPart)
			if !ok || int(hi)-int(lo)+1 != n {
				return nil, false
			}
			hlo = lo
		}
		for k := range n {
			p := Port{HostIP: hostIP, ContainerPort: clo + uint16(k), Proto: proto}
			if hlo != 0 {
				p.HostPort = hlo + uint16(k)
			}
			out = append(out, p)
		}
	}
	return out, true
}

// portRange parses "p" or "lo-hi" with lo < hi, each a decimal port 1..65535
// without leading zeros or signs.
func portRange(s string) (lo, hi uint16, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	if lo, ok = decPort(a); !ok {
		return 0, 0, false
	}
	if !isRange {
		return lo, lo, true
	}
	if hi, ok = decPort(b); !ok || hi <= lo {
		return 0, 0, false
	}
	return lo, hi, true
}

func decPort(s string) (uint16, bool) {
	p, ok := port16(s)
	return p, ok && p != 0
}

// ---- Engine API /containers/json?all=1 ----

const (
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
)

// DecodeEngineList decodes the Engine API array from
// GET /containers/json?all=1 for host, read at at. Only Names, Image,
// State, Ports, the two Compose labels and the keys of
// NetworkSettings.Networks are read; every other member is ignored and
// never retained. Anything malformed, oversize, duplicated or ambiguous
// refuses the whole input.
func DecodeEngineList(host string, r io.Reader, at time.Time) (Observation, error) {
	if err := preflight(host, at); err != nil {
		return Observation{}, err
	}
	b, ok := readBounded(r, MaxResponseBytes)
	if !ok {
		return Observation{}, ErrResponse
	}
	st := newStream(bytes.TrimSpace(b))
	cs := []Container{}
	if _, ok := st.open('[', false); !ok {
		return Observation{}, ErrResponse
	}
	ok = st.elements(MaxContainers, func() bool {
		c, ok := st.engineContainer()
		cs = append(cs, c)
		return ok
	})
	if !ok || !st.end() {
		return Observation{}, ErrResponse
	}
	return finishObservation(host, SourceProxy, cs, at)
}

// engineContainer reads one row. Names (a non-empty array of strings) and
// Image (a string) are required; State, Ports, Labels and NetworkSettings
// may be absent or null; every other member is read, checked for form and
// dropped.
func (s *stream) engineContainer() (Container, bool) {
	var c Container
	var names []string
	var image, state string
	haveImage := false
	if _, ok := s.open('{', false); !ok {
		return c, false
	}
	ok := s.members(func(key string) bool {
		var ok bool
		switch key {
		case "Names":
			if _, ok = s.open('[', false); ok {
				ok = s.elements(MaxContainers, func() bool {
					n, ok := s.str()
					names = append(names, n)
					return ok
				})
			}
		case "Image":
			image, ok = s.str()
			haveImage = true
		case "State":
			state, ok = s.optStr()
		case "Ports":
			c.Ports, ok = s.enginePorts()
		case "Labels":
			c.Project, c.Service, ok = s.engineLabels()
		case "NetworkSettings":
			c.Networks, ok = s.engineNetworks()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok || len(names) == 0 || !haveImage {
		return c, false
	}
	if c.Name, ok = pickName(names); !ok {
		return c, false
	}
	if c.Image, ok = cleanImage(image); !ok {
		return c, false
	}
	c.State = parseState(state)
	return c, finishContainer(&c)
}

// enginePorts reads Ports: null, or an array of at most maxRawPorts
// objects with PrivatePort (1..65535) and Type required, IP and PublicPort
// optional (null allowed) and other members dropped.
func (s *stream) enginePorts() ([]Port, bool) {
	isNull, ok := s.open('[', true)
	if !ok || isNull {
		return nil, ok
	}
	var out []Port
	ok = s.elements(maxRawPorts, func() bool {
		var p Port
		var ip string
		havePrivate, haveType := false, false
		if _, ok := s.open('{', false); !ok {
			return false
		}
		ok := s.members(func(key string) bool {
			var ok bool
			switch key {
			case "IP":
				ip, ok = s.optStr()
			case "PrivatePort":
				p.ContainerPort, ok = s.port(false)
				havePrivate = true
			case "PublicPort":
				p.HostPort, ok = s.port(true)
			case "Type":
				p.Proto, ok = s.str()
				haveType = true
			default:
				ok = s.skipValue()
			}
			return ok
		})
		if !ok || !havePrivate || p.ContainerPort == 0 || !haveType || !validProto(p.Proto) {
			return false
		}
		if p.HostIP, ok = canonicalHostIP(ip); !ok {
			return false
		}
		out = append(out, p)
		return true
	})
	if !ok {
		return nil, false
	}
	if out == nil {
		out = []Port{}
	}
	return out, true
}

// engineLabels reads Labels: null, or an object whose two Compose labels,
// if present, are strings or null. Unsafe values are dropped to "".
func (s *stream) engineLabels() (project, service string, ok bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return "", "", ok
	}
	ok = s.members(func(key string) bool {
		var ok bool
		switch key {
		case labelProject:
			project, ok = s.optStr()
		case labelService:
			service, ok = s.optStr()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok {
		return "", "", false
	}
	return cleanLabel(project), cleanLabel(service), true
}

// engineNetworks reads NetworkSettings: null, or an object whose Networks
// member, if present and not null, is an object of at most MaxNetworks
// members. Only the member names are kept.
func (s *stream) engineNetworks() ([]string, bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return nil, ok
	}
	var out []string
	ok = s.members(func(key string) bool {
		if key != "Networks" {
			return s.skipValue()
		}
		isNull, ok := s.open('{', true)
		if !ok || isNull {
			return ok
		}
		out = []string{}
		return s.members(func(name string) bool {
			if len(out) == MaxNetworks {
				return false
			}
			out = append(out, name)
			return s.skipValue()
		})
	})
	if !ok {
		return nil, false
	}
	return out, true
}
