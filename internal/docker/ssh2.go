package docker

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"time"
)

// SSH forced command v2 output (A2 design 8.2.3): framed sections, in this
// order, each line one JSON object built on the Docker host by explicit Go
// templates (never {{json .}}):
//
//	{"id":..,"name":..,"os":..}          one line, docker info
//	#ps      {"name","image","state","ports","project","service"} per container
//	#net     {"net","driver","internal","subnets"} per network, each followed
//	         by {"net","ctr","ip","ip6","mac"} per attached container
//	#vol     {"name","driver"} per volume
//	#mnt     {"ctr","vols":[..,""]} per container (named volumes only)
//	#mac     one host interface address per line
//	#end
//
// The whole answer and every section are capped. A missing or misplaced
// marker, a blank line, an over-cap section, an unknown member or anything
// else unexpected refuses the whole answer: a truncated stream is never
// partly decoded.

// SSH v2 section caps.
const (
	SSHInfoBytes = 16 << 10
	SSHPSBytes   = MaxResponseBytes
	SSHNetBytes  = 512 << 10
	SSHVolBytes  = 512 << 10
	SSHMntBytes  = 512 << 10
	SSHMACBytes  = 16 << 10
)

// sshSections are the markers after the info line, in order, with the
// byte cap of the section each one opens.
var sshSections = []struct {
	marker string
	cap    int
}{{"#ps", SSHPSBytes}, {"#net", SSHNetBytes}, {"#vol", SSHVolBytes}, {"#mnt", SSHMntBytes}, {"#mac", SSHMACBytes}}

const sshEnd = "#end"

// SSHV2Framed reports whether an answer ends with the v2 end marker, so a
// caller can tell a v2 answer (decoded with DecodeSSHV2, whole or not at
// all) from a v1 line's listing.
func SSHV2Framed(b []byte) bool { return bytes.HasSuffix(b, []byte("\n"+sshEnd+"\n")) }

// DecodeSSHV2 decodes the v2 forced command's answer for host, read at at.
// Caps: Engine, NetAttach, Networks, Volumes, Mounts and HostMACs (volume
// shares are never read over SSH). Attachments and mounts of a container
// the #ps section did not list (one created between the two listings) are
// dropped. A listed container with no #mnt line (removed between the
// listings, or its inspect failed) has unknown mounts, never "no volumes":
// the answer then reports mounts as a gap (Caps.Mounts false, Gap mounts
// failed, no container's mounts kept) and keeps the rest.
func DecodeSSHV2(host string, r io.Reader, at time.Time) (ObservationV2, Stats, error) {
	if err := preflight(host, at); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	b, err := readBoundedV2(r, MaxResponseBytes)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	if !SSHV2Framed(b) {
		return ObservationV2{}, Stats{}, ErrResponse
	}
	b = b[:len(b)-len(sshEnd)-2] // drop "\n#end\n"
	info, sec, err := splitSSHSections(b)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	o := ObservationV2{Host: host, Source: SourceSSH, At: at,
		Caps: Caps{Engine: true, NetAttach: true, Networks: true, Volumes: true, Mounts: true, HostMACs: true}}
	if o.Engine, err = sshInfo(info); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	if o.Containers, err = sshPS(sec[0]); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	idx := make(map[string]int, len(o.Containers))
	for i, c := range o.Containers {
		if _, dup := idx[c.Name]; dup {
			return ObservationV2{}, Stats{}, ErrResponse
		}
		idx[c.Name] = i
	}
	if o.Networks, err = sshNet(sec[1], o.Containers, idx); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	if o.Volumes, err = sshVol(sec[2]); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	complete, err := sshMnt(sec[3], o.Containers, idx)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	if !complete {
		o.Caps.Mounts = false
		for i := range o.Containers {
			o.Containers[i].Vols = nil
		}
		o.Gaps = append(o.Gaps, Gap{What: GapMounts, Reason: GapFailed})
	}
	if o.Engine.HostMACs, err = parseHostMACs(joinLines(sec[4])); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	fo, err := FinishObservationV2(o)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	return fo, Stats{}, nil
}

// splitSSHSections splits an answer (ending "\n#end\n" removed) into the
// info line and the lines of the five sections, checking the markers'
// order and each section's byte cap. No data line can be taken for a
// marker: JSON lines start with '{' and address lines with a hex digit; a
// stray line starting with '#', or a blank line, refuses the answer.
func splitSSHSections(b []byte) (info []byte, secs [5][][]byte, err error) {
	lines := bytes.Split(b, []byte("\n"))
	if len(lines[0]) == 0 || lines[0][0] != '{' {
		return nil, secs, ErrResponse
	}
	if len(lines[0]) > SSHInfoBytes {
		return nil, secs, ErrOverLimit
	}
	cur, size := -1, 0
	for _, l := range lines[1:] {
		if cur+1 < len(sshSections) && string(l) == sshSections[cur+1].marker {
			cur, size = cur+1, 0
			continue
		}
		// An interface with no hardware address (tun, wireguard) prints
		// an empty line in #mac; a blank line anywhere else refuses.
		if cur < 0 || (len(l) == 0 && cur != 4) || (len(l) > 0 && l[0] == '#') {
			return nil, secs, ErrResponse
		}
		if size += len(l) + 1; size > sshSections[cur].cap {
			return nil, secs, ErrOverLimit
		}
		if cur != 4 && l[0] != '{' {
			return nil, secs, ErrResponse
		}
		secs[cur] = append(secs[cur], l)
	}
	if cur != len(sshSections)-1 {
		return nil, secs, ErrResponse
	}
	return lines[0], secs, nil
}

// sshObject decodes one line: an object of exactly the members keys, each
// read by read, and nothing after it.
func sshObject(line []byte, keys []string, read func(st *stream, key string) bool) bool {
	st := newStream(line)
	seen := 0
	if _, ok := st.open('{', false); !ok {
		return false
	}
	ok := st.members(func(key string) bool {
		i := slices.Index(keys, key)
		if i < 0 {
			return false
		}
		seen |= 1 << i
		return read(st, key)
	})
	return ok && seen == 1<<len(keys)-1 && st.end()
}

var sshInfoKeys = []string{"id", "name", "os"}

func sshInfo(line []byte) (Engine, error) {
	var id, name, os string
	ok := sshObject(line, sshInfoKeys, func(st *stream, key string) bool {
		var ok bool
		switch key {
		case "id":
			id, ok = st.str()
		case "name":
			name, ok = st.str()
		case "os":
			os, ok = st.str()
		}
		return ok
	})
	if !ok {
		return Engine{}, ErrResponse
	}
	nid, ok := normEngineID(id)
	if !ok {
		return Engine{}, ErrResponse
	}
	return Engine{ID: nid, Name: normEngineName(name), OS: normEngineOS(os)}, nil
}

var sshPSKeys = []string{"name", "image", "state", "ports", "project", "service"}

func sshPS(lines [][]byte) ([]ContainerV2, error) {
	if len(lines) > MaxContainers {
		return nil, ErrOverLimit
	}
	out := make([]ContainerV2, 0, len(lines))
	for _, line := range lines {
		var v [6]string
		ok := sshObject(line, sshPSKeys, func(st *stream, key string) bool {
			var ok bool
			v[slices.Index(sshPSKeys, key)], ok = st.str()
			return ok
		})
		if !ok {
			return nil, ErrResponse
		}
		var c ContainerV2
		if c.Name, ok = pickName(strings.Split(v[0], ",")); !ok {
			return nil, ErrResponse
		}
		if c.Image, ok = cleanImage(v[1]); !ok {
			return nil, ErrResponse
		}
		c.State = parseState(v[2])
		if c.Ports, ok = parsePSPorts(v[3]); !ok {
			return nil, ErrResponse
		}
		c.Project, c.Service = cleanLabel(v[4]), cleanLabel(v[5])
		out = append(out, c)
	}
	return out, nil
}

var (
	sshNetKeys    = []string{"net", "driver", "internal", "subnets"}
	sshAttachKeys = []string{"net", "ctr", "ip", "ip6", "mac"}
)

// sshNet decodes the networks and fills each listed container's
// attachments.
func sshNet(lines [][]byte, cs []ContainerV2, idx map[string]int) ([]Network, error) {
	out := []Network{}
	cur := ""
	for _, line := range lines {
		var v [5]string
		if sshObject(line, sshAttachKeys, func(st *stream, key string) bool {
			var ok bool
			v[slices.Index(sshAttachKeys, key)], ok = st.str()
			return ok
		}) {
			if cur == "" || v[0] != cur {
				return nil, ErrResponse
			}
			name := strings.TrimPrefix(v[1], "/")
			ip, ok1 := normAttachIP(v[2], true)
			ip6, ok2 := normAttachIP(v[3], false)
			mac, ok3 := normAttachMAC(v[4])
			if !validName(name) || !ok1 || !ok2 || !ok3 {
				return nil, ErrResponse
			}
			i, listed := idx[name]
			if !listed {
				continue
			}
			c := &cs[i]
			for _, a := range c.Nets {
				if a.Name == cur {
					return nil, ErrResponse
				}
			}
			if len(c.Nets) == MaxNetworks {
				return nil, ErrOverLimit
			}
			c.Nets = append(c.Nets, NetAttach{Name: cur, IP: ip, IP6: ip6, MAC: mac})
			continue
		}
		var n Network
		var subnets []string
		subOver := false
		ok := sshObject(line, sshNetKeys, func(st *stream, key string) bool {
			var ok bool
			switch key {
			case "net":
				n.Name, ok = st.str()
			case "driver":
				n.Driver, ok = st.str()
			case "internal":
				t, tok := st.token()
				b, isBool := t.(bool)
				n.Internal = b
				return tok && isBool
			case "subnets":
				if _, ok = st.open('[', false); ok {
					ok = st.elements(MaxSubnets, func() bool {
						s, ok := st.str()
						if !ok {
							return false
						}
						if s == "" {
							return true
						}
						p, ok := normPrefix(s)
						subnets = append(subnets, p)
						return ok
					})
					subOver = subOver || st.over
				}
			}
			return ok
		})
		if subOver {
			return nil, ErrOverLimit
		}
		if !ok {
			return nil, ErrResponse
		}
		if !validToken(n.Name) || (n.Driver != "" && !validDriver(n.Driver)) {
			return nil, ErrResponse
		}
		if len(out) == MaxEngineNetworks {
			return nil, ErrOverLimit
		}
		slices.Sort(subnets)
		n.Subnets = slices.Compact(subnets)
		if n.Subnets == nil {
			n.Subnets = []string{}
		}
		out = append(out, n)
		cur = n.Name
	}
	return out, nil
}

// joinLines joins lines with a trailing newline each.
func joinLines(lines [][]byte) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

var sshVolKeys = []string{"name", "driver"}

func sshVol(lines [][]byte) ([]Volume, error) {
	if len(lines) > 4*MaxVolumes {
		return nil, ErrOverLimit
	}
	out := []Volume{}
	for _, line := range lines {
		var v Volume
		ok := sshObject(line, sshVolKeys, func(st *stream, key string) bool {
			var ok bool
			if key == "name" {
				v.Name, ok = st.str()
			} else {
				v.Driver, ok = st.str()
			}
			return ok
		})
		if !ok || (v.Driver != "" && !validDriver(v.Driver)) {
			return nil, ErrResponse
		}
		if anonymousVolume(v.Name) {
			continue
		}
		if !validName(v.Name) {
			return nil, ErrResponse
		}
		out = append(out, v)
	}
	if len(out) > MaxVolumes {
		return nil, ErrOverLimit
	}
	return out, nil
}

var sshMntKeys = []string{"ctr", "vols"}

// sshMnt fills each listed container's named-volume mounts. The vols array
// ends with the template's "" sentinel, exactly once, last. complete is
// false when a listed container has no line.
func sshMnt(lines [][]byte, cs []ContainerV2, idx map[string]int) (complete bool, err error) {
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		var ctr string
		var vols []string
		over := false
		ok := sshObject(line, sshMntKeys, func(st *stream, key string) bool {
			var ok bool
			if key == "ctr" {
				ctr, ok = st.str()
				return ok
			}
			if _, ok = st.open('[', false); !ok {
				return false
			}
			ok = st.elements(maxRawMounts+1, func() bool {
				v, ok := st.str()
				vols = append(vols, v)
				return ok
			})
			over = st.over
			return ok
		})
		if over {
			return false, ErrOverLimit
		}
		if !ok || len(vols) == 0 || vols[len(vols)-1] != "" {
			return false, ErrResponse
		}
		vols = vols[:len(vols)-1]
		name := strings.TrimPrefix(ctr, "/")
		if !validName(name) || seen[name] {
			return false, ErrResponse
		}
		seen[name] = true
		var kept []string
		for _, v := range vols {
			if anonymousVolume(v) {
				continue
			}
			if !validName(v) {
				return false, ErrResponse
			}
			kept = append(kept, v)
		}
		slices.Sort(kept)
		kept = slices.Compact(kept)
		if len(kept) > MaxMountsPerContainer {
			return false, ErrOverLimit
		}
		if i, listed := idx[name]; listed {
			cs[i].Vols = kept
		}
	}
	for _, c := range cs {
		if !seen[c.Name] {
			return false, nil
		}
	}
	return true, nil
}
