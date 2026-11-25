package docker

import (
	"bytes"
	"io"
	"slices"
)

// Engine API v2 decoders (A2 design 8.2.1): one per allowlisted GET. Each
// reads only the members the model keeps; every other member is parsed for
// form and dropped. Anything malformed, duplicated or ambiguous refuses the
// whole answer (ErrResponse); a count or size over a cap refuses it with
// ErrOverLimit. Errors never carry input.

// readBoundedV2 reads at most limit bytes: more is ErrOverLimit, a read
// failure ErrResponse.
func readBoundedV2(r io.Reader, limit int) ([]byte, error) {
	if r == nil {
		return nil, ErrResponse
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, ErrResponse
	}
	if len(b) > limit {
		return nil, ErrOverLimit
	}
	return b, nil
}

// fail returns the error a refused stream stands for.
func (s *stream) fail() error {
	if s.over {
		return ErrOverLimit
	}
	return ErrResponse
}

// DecodeInfo decodes GET /info: only ID, Name and OSType are read (HTTP
// proxy settings, registry configuration, labels, swarm and plugins are
// skipped and never kept). ID must be a valid engine ID; an unsafe Name or
// an unknown OSType is dropped to "".
func DecodeInfo(r io.Reader) (Engine, error) {
	b, err := readBoundedV2(r, MaxResponseBytes)
	if err != nil {
		return Engine{}, err
	}
	st := newStream(bytes.TrimSpace(b))
	var id, name, os string
	haveID := false
	if _, ok := st.open('{', false); !ok {
		return Engine{}, ErrResponse
	}
	ok := st.members(func(key string) bool {
		var ok bool
		switch key {
		case "ID":
			id, ok = st.str()
			haveID = true
		case "Name":
			name, ok = st.optStr()
		case "OSType":
			os, ok = st.optStr()
		default:
			ok = st.skipValue()
		}
		return ok
	})
	if !ok || !st.end() || !haveID {
		return Engine{}, st.fail()
	}
	nid, ok := normEngineID(id)
	if !ok {
		return Engine{}, ErrResponse
	}
	return Engine{ID: nid, Name: normEngineName(name), OS: normEngineOS(os)}, nil
}

// DecodeContainersV2 decodes GET /containers/json?all=1 into the v2 view:
// name, image, state, ports, the per-network IP, IPv6 and MAC, the named
// volume mounts (bind and anonymous mounts dropped, their sources never
// read), the two Compose labels and the Traefik host names and port. Env,
// commands, other labels, IDs, sizes and timestamps are skipped.
func DecodeContainersV2(r io.Reader) ([]ContainerV2, Stats, error) {
	b, err := readBoundedV2(r, MaxResponseBytes)
	if err != nil {
		return nil, Stats{}, err
	}
	st := newStream(bytes.TrimSpace(b))
	cs := []ContainerV2{}
	var stats Stats
	if _, ok := st.open('[', false); !ok {
		return nil, Stats{}, ErrResponse
	}
	ok := st.elements(MaxContainers, func() bool {
		c, n, ok := st.engineContainerV2()
		cs = append(cs, c)
		stats.TraefikDropped += n
		return ok
	})
	if !ok || !st.end() {
		return nil, Stats{}, st.fail()
	}
	return cs, stats, nil
}

// engineContainerV2 reads one row. Names and Image are required.
func (s *stream) engineContainerV2() (ContainerV2, int, bool) {
	var c ContainerV2
	var names []string
	var image, state string
	haveImage := false
	tr := &traefikLabels{}
	if _, ok := s.open('{', false); !ok {
		return c, 0, false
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
			c.Project, c.Service, ok = s.engineLabelsV2(tr)
		case "NetworkSettings":
			c.Nets, ok = s.engineAttachments()
		case "Mounts":
			c.Vols, ok = s.engineMounts()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok || len(names) == 0 || !haveImage {
		return c, 0, false
	}
	if c.Name, ok = pickName(names); !ok {
		return c, 0, false
	}
	if c.Image, ok = cleanImage(image); !ok {
		return c, 0, false
	}
	c.State = parseState(state)
	var dropped int
	c.TraefikHosts, c.TraefikPort, dropped = tr.finish()
	return c, dropped, true
}

// engineLabelsV2 reads Labels: null, or an object. The two Compose labels
// are kept when safe; Traefik router rules and service ports go to tr;
// every other label is skipped.
func (s *stream) engineLabelsV2(tr *traefikLabels) (project, service string, ok bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return "", "", ok
	}
	ok = s.members(func(key string) bool {
		var ok bool
		switch {
		case key == labelProject:
			project, ok = s.optStr()
		case key == labelService:
			service, ok = s.optStr()
		case traefikRouterRule(key):
			var v string
			if v, ok = s.optStr(); ok {
				tr.rule(v)
			}
		case traefikServicePort(key):
			var v string
			if v, ok = s.optStr(); ok {
				tr.port(v)
			}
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

// engineAttachments reads NetworkSettings: null, or an object whose
// Networks member maps a network name to its endpoint (IPAddress,
// GlobalIPv6Address and MacAddress kept; the rest skipped). At most
// MaxNetworks networks.
func (s *stream) engineAttachments() ([]NetAttach, bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return nil, ok
	}
	var out []NetAttach
	ok = s.members(func(key string) bool {
		if key != "Networks" {
			return s.skipValue()
		}
		isNull, ok := s.open('{', true)
		if !ok || isNull {
			return ok
		}
		return s.members(func(name string) bool {
			if len(out) == MaxNetworks {
				s.over = true
				return false
			}
			a, ok := s.endpoint(name)
			out = append(out, a)
			return ok
		})
	})
	if !ok {
		return nil, false
	}
	slices.SortFunc(out, func(a, b NetAttach) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out, true
}

// endpoint reads one endpoint object (or null) of network name.
func (s *stream) endpoint(name string) (NetAttach, bool) {
	a := NetAttach{Name: name}
	if !validToken(name) {
		return a, false
	}
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return a, ok
	}
	var ip, ip6, mac string
	ok = s.members(func(key string) bool {
		var ok bool
		switch key {
		case "IPAddress":
			ip, ok = s.optStr()
		case "GlobalIPv6Address":
			ip6, ok = s.optStr()
		case "MacAddress":
			mac, ok = s.optStr()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok {
		return a, false
	}
	var ok1, ok2, ok3 bool
	a.IP, ok1 = normAttachIP(ip, true)
	a.IP6, ok2 = normAttachIP(ip6, false)
	a.MAC, ok3 = normAttachMAC(mac)
	return a, ok1 && ok2 && ok3
}

// engineMounts reads Mounts: null, or an array of at most maxRawMounts
// objects. Only a "volume" mount's Name is read, and kept unless it is an
// anonymous volume; Source (the host path), Destination and the rest are
// skipped. A volume mounted twice is kept once; more than
// MaxMountsPerContainer named volumes is over-limit.
func (s *stream) engineMounts() ([]string, bool) {
	isNull, ok := s.open('[', true)
	if !ok || isNull {
		return nil, ok
	}
	var out []string
	ok = s.elements(maxRawMounts, func() bool {
		var typ, name string
		if _, ok := s.open('{', false); !ok {
			return false
		}
		ok := s.members(func(key string) bool {
			var ok bool
			switch key {
			case "Type":
				typ, ok = s.optStr()
			case "Name":
				name, ok = s.optStr()
			default:
				ok = s.skipValue()
			}
			return ok
		})
		if !ok {
			return false
		}
		if typ != "volume" || anonymousVolume(name) {
			return true
		}
		if !validName(name) {
			return false
		}
		out = append(out, name)
		return true
	})
	if !ok {
		return nil, false
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxMountsPerContainer {
		s.over = true
		return nil, false
	}
	return out, true
}

// DecodeNetworks decodes GET /networks: Name, Driver, Internal and the
// IPAM subnets are kept; options, labels, IDs and containers are skipped.
// At most MaxEngineNetworks networks and MaxSubnets subnets each.
func DecodeNetworks(r io.Reader) ([]Network, error) {
	b, err := readBoundedV2(r, MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	st := newStream(bytes.TrimSpace(b))
	out := []Network{}
	if _, ok := st.open('[', false); !ok {
		return nil, ErrResponse
	}
	ok := st.elements(MaxEngineNetworks, func() bool {
		n, ok := st.network()
		out = append(out, n)
		return ok
	})
	if !ok || !st.end() {
		return nil, st.fail()
	}
	return out, nil
}

func (s *stream) network() (Network, bool) {
	var n Network
	haveName := false
	if _, ok := s.open('{', false); !ok {
		return n, false
	}
	ok := s.members(func(key string) bool {
		var ok bool
		switch key {
		case "Name":
			n.Name, ok = s.str()
			haveName = true
		case "Driver":
			n.Driver, ok = s.optStr()
		case "Internal":
			var t any
			if t, ok = s.token(); ok {
				switch v := t.(type) {
				case bool:
					n.Internal = v
				case nil:
				default:
					ok = false
				}
			}
		case "IPAM":
			n.Subnets, ok = s.ipam()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok || !haveName || !validToken(n.Name) || (n.Driver != "" && !validDriver(n.Driver)) {
		return n, false
	}
	if n.Subnets == nil {
		n.Subnets = []string{}
	}
	return n, true
}

// ipam reads IPAM: null, or an object whose Config is null or an array of
// objects; only each Subnet (a CIDR, or empty) is kept.
func (s *stream) ipam() ([]string, bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return nil, ok
	}
	var out []string
	ok = s.members(func(key string) bool {
		if key != "Config" {
			return s.skipValue()
		}
		isNull, ok := s.open('[', true)
		if !ok || isNull {
			return ok
		}
		return s.elements(MaxSubnets, func() bool {
			isNull, ok := s.open('{', true)
			if !ok || isNull {
				return ok
			}
			var sub string
			ok = s.members(func(key string) bool {
				if key != "Subnet" {
					return s.skipValue()
				}
				var ok bool
				sub, ok = s.optStr()
				return ok
			})
			if !ok {
				return false
			}
			if sub == "" {
				return true
			}
			p, ok := normPrefix(sub)
			out = append(out, p)
			return ok
		})
	})
	if !ok {
		return nil, false
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

// DecodeVolumes decodes GET /volumes: {"Volumes":[...],"Warnings":...}.
// Name and Driver are kept, and from Options only type, device and the
// addr= token of o, to derive an NFS or CIFS share (design 8.2.4); o is
// never kept and no other option is read. Anonymous volumes are dropped.
func DecodeVolumes(r io.Reader) ([]Volume, error) {
	b, err := readBoundedV2(r, MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	st := newStream(bytes.TrimSpace(b))
	out := []Volume{}
	haveVolumes := false
	if _, ok := st.open('{', false); !ok {
		return nil, ErrResponse
	}
	ok := st.members(func(key string) bool {
		if key != "Volumes" {
			return st.skipValue()
		}
		haveVolumes = true
		isNull, ok := st.open('[', true)
		if !ok || isNull {
			return ok
		}
		return st.elements(4*MaxVolumes, func() bool {
			v, ok := st.volume()
			if ok && !anonymousVolume(v.Name) {
				out = append(out, v)
			}
			return ok
		})
	})
	if !ok || !st.end() || !haveVolumes {
		return nil, st.fail()
	}
	if len(out) > MaxVolumes {
		return nil, ErrOverLimit
	}
	return out, nil
}

func (s *stream) volume() (Volume, bool) {
	var v Volume
	var typ, device, o string
	haveName := false
	if _, ok := s.open('{', false); !ok {
		return v, false
	}
	ok := s.members(func(key string) bool {
		var ok bool
		switch key {
		case "Name":
			v.Name, ok = s.str()
			haveName = true
		case "Driver":
			v.Driver, ok = s.optStr()
		case "Options":
			typ, device, o, ok = s.volumeOptions()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	if !ok || !haveName || (v.Driver != "" && !validDriver(v.Driver)) {
		return v, false
	}
	if anonymousVolume(v.Name) {
		return v, true
	}
	if !validName(v.Name) {
		return v, false
	}
	v.Share = volumeShare(v.Driver, typ, device, o)
	return v, true
}

// volumeOptions reads Options: null, or an object of strings; only type,
// device and o are returned, every other option is skipped unread.
func (s *stream) volumeOptions() (typ, device, o string, ok bool) {
	isNull, ok := s.open('{', true)
	if !ok || isNull {
		return "", "", "", ok
	}
	ok = s.members(func(key string) bool {
		var ok bool
		switch key {
		case "type":
			typ, ok = s.optStr()
		case "device":
			device, ok = s.optStr()
		case "o":
			o, ok = s.optStr()
		default:
			ok = s.skipValue()
		}
		return ok
	})
	return typ, device, o, ok
}
