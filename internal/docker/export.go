package docker

import (
	"cmp"
	"encoding/json"
	"io"
	"slices"
	"time"
)

const (
	// MaxExportBytes caps an exporter document, written or read. The export
	// form of a container list is larger than the Engine answer it comes
	// from, so the exporter must be able to emit whatever DecodeEngineList
	// accepts. Per item, against the least the Engine can send for it:
	// an unpublished port is at most 62 bytes against 31
	// ({"host_ip":"","host_port":0,"container_port":N,"proto":"sctp"}, vs
	// {"PrivatePort":N,"Type":"sctp"}); a published one, at most twice its
	// Engine form too; a network name, a kept label, the name and the image
	// are no longer than in the Engine form; and a container's fixed members
	// add at most 40 bytes over twice its least Engine form. De-duplication
	// only removes output. So a document is at most twice MaxResponseBytes,
	// plus MaxContainers*40 bytes and the document's own wrapper, which the
	// spare 1 MiB covers. TestExportFitsWhatEngineAccepts checks the worst
	// shapes at the caps.
	MaxExportBytes = 2*MaxResponseBytes + 1<<20
	// ExportFormat names the exporter's document format.
	ExportFormat = "map-goblin-docker"
	// ExportVersion is the only accepted format version.
	ExportVersion = 1
)

type exportDoc struct {
	Format     string            `json:"format"`
	Version    int               `json:"version"`
	Containers []exportContainer `json:"containers"`
}

type exportContainer struct {
	Name     string       `json:"name"`
	Image    string       `json:"image"`
	State    string       `json:"state"`
	Ports    []exportPort `json:"ports"`
	Networks []string     `json:"networks"`
	Project  string       `json:"project"`
	Service  string       `json:"service"`
}

type exportPort struct {
	HostIP        string `json:"host_ip"`
	HostPort      uint16 `json:"host_port"`
	ContainerPort uint16 `json:"container_port"`
	Proto         string `json:"proto"`
}

// EncodeExport validates cs and produces the exporter's document:
// {"format":"map-goblin-docker","version":1,"containers":[...]}. Containers
// are sorted by name, ports sorted and de-duplicated, networks sorted. A
// container that would not decode, a duplicate name or a set over a cap is
// refused whole with ErrContainer, and so is a document over
// MaxExportBytes. The input is not modified.
func EncodeExport(cs []Container) ([]byte, error) {
	if len(cs) > MaxContainers {
		return nil, ErrContainer
	}
	work := make([]Container, len(cs))
	for i, c := range cs {
		c.Ports = slices.Clone(c.Ports)
		c.Networks = slices.Clone(c.Networks)
		if !finishContainer(&c) {
			return nil, ErrContainer
		}
		work[i] = c
	}
	slices.SortFunc(work, func(a, b Container) int { return cmp.Compare(a.Name, b.Name) })
	doc := exportDoc{Format: ExportFormat, Version: ExportVersion, Containers: make([]exportContainer, 0, len(work))}
	for i, c := range work {
		if i > 0 && work[i-1].Name == c.Name {
			return nil, ErrContainer
		}
		ec := exportContainer{Name: c.Name, Image: c.Image, State: string(c.State), Ports: make([]exportPort, 0, len(c.Ports)),
			Networks: c.Networks, Project: c.Project, Service: c.Service}
		for _, p := range c.Ports {
			ec.Ports = append(ec.Ports, exportPort(p))
		}
		doc.Containers = append(doc.Containers, ec)
	}
	b, err := json.Marshal(doc)
	if err != nil || len(b) > MaxExportBytes {
		return nil, ErrContainer
	}
	return b, nil
}

// exportContainerKeys are the members of one exported container; the
// document has format, version and containers, and a port host_ip,
// host_port, container_port and proto, all required and nothing else.
var exportContainerKeys = []string{"name", "image", "state", "ports", "networks", "project", "service"}

// DecodeExport decodes an exporter document for host, read at at. Unknown
// members are refused at every level, the format and version must match
// exactly, and every value must already be in canonical form (a label that
// is not safe, a digest, a duplicate port or network is refused, not
// cleaned). Anything doubtful refuses the whole input.
func DecodeExport(host string, r io.Reader, at time.Time) (Observation, error) {
	if err := preflight(host, at); err != nil {
		return Observation{}, err
	}
	b, ok := readBounded(r, MaxExportBytes)
	if !ok {
		return Observation{}, ErrResponse
	}
	st := newStream(b)
	cs := []Container{}
	seen := 0
	if _, ok := st.open('{', false); !ok {
		return Observation{}, ErrResponse
	}
	ok = st.members(func(key string) bool {
		switch key {
		case "format":
			seen |= 1
			f, ok := st.str()
			return ok && f == ExportFormat
		case "version":
			seen |= 2
			v, ok := st.number()
			return ok && v == "1"
		case "containers":
			seen |= 4
			if _, ok := st.open('[', false); !ok {
				return false
			}
			return st.elements(MaxContainers, func() bool {
				c, ok := st.exportRow()
				cs = append(cs, c)
				return ok
			})
		}
		return false
	})
	if !ok || seen != 7 || !st.end() {
		return Observation{}, ErrResponse
	}
	return finishObservation(host, SourceExporter, cs, at)
}

// exportRow reads one container: exactly the exportContainerKeys members,
// in canonical form.
func (s *stream) exportRow() (Container, bool) {
	var c Container
	var state string
	seen := 0
	if _, ok := s.open('{', false); !ok {
		return c, false
	}
	ok := s.members(func(key string) bool {
		i := slices.Index(exportContainerKeys, key)
		if i < 0 {
			return false
		}
		seen |= 1 << i
		var ok bool
		switch key {
		case "name":
			c.Name, ok = s.str()
		case "image":
			c.Image, ok = s.str()
		case "state":
			state, ok = s.str()
		case "project":
			c.Project, ok = s.str()
		case "service":
			c.Service, ok = s.str()
		case "ports":
			if _, ok = s.open('[', false); ok {
				ok = s.elements(MaxPorts, func() bool {
					p, ok := s.exportPort()
					c.Ports = append(c.Ports, p)
					return ok
				})
			}
		case "networks":
			if _, ok = s.open('[', false); ok {
				ok = s.elements(MaxNetworks, func() bool {
					n, ok := s.str()
					c.Networks = append(c.Networks, n)
					return ok
				})
			}
		}
		return ok
	})
	if !ok || seen != 1<<len(exportContainerKeys)-1 {
		return c, false
	}
	// The state must be one of the known values verbatim; the exporter
	// already mapped anything else to "unknown".
	c.State = State(state)
	n := len(c.Ports)
	if !finishContainer(&c) || len(c.Ports) != n {
		return c, false // a duplicate port is not canonical
	}
	return c, true
}

// exportPort reads one port: exactly the exportPortKeys members.
func (s *stream) exportPort() (Port, bool) {
	var p Port
	seen := 0
	if _, ok := s.open('{', false); !ok {
		return p, false
	}
	ok := s.members(func(key string) bool {
		var ok bool
		switch key {
		case "host_ip":
			seen |= 1
			p.HostIP, ok = s.str()
		case "host_port":
			seen |= 2
			p.HostPort, ok = s.port(false)
		case "container_port":
			seen |= 4
			p.ContainerPort, ok = s.port(false)
		case "proto":
			seen |= 8
			p.Proto, ok = s.str()
		}
		return ok
	})
	return p, ok && seen == 15
}
