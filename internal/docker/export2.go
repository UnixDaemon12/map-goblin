package docker

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

// Exporter document v2 (A2 design 8.2.5): GET /v2/inventory returns one
// ObservationV2 in this form, built by the exporter through the same v2
// decoders and FinishObservationV2, and decoded again in Atlas. Every
// member is required, unknown members are refused at every level, every
// array is capped while it is read, and the document must be exactly the
// canonical encoding of what it decodes to (sorted, unique, no repeated or
// re-cased keys): anything else refuses the whole document.

const (
	// ExportVersionV2 is the exporter document version of /v2/inventory.
	ExportVersionV2 = 2
	// MaxExportV2Bytes caps a v2 exporter document, written or read.
	MaxExportV2Bytes = 16 << 20
	// maxExportDepth caps the document's nesting.
	maxExportDepth = 6
	// maxTraefikDroppedCount caps the dropped count a document may carry.
	maxTraefikDroppedCount = 1 << 20
)

type exportDocV2 struct {
	Format         string              `json:"format"`
	Version        int                 `json:"version"`
	Caps           exportCaps          `json:"caps"`
	Engine         exportEngine        `json:"engine"`
	Containers     []exportContainerV2 `json:"containers"`
	Networks       []exportNetwork     `json:"networks"`
	Volumes        []exportVolume      `json:"volumes"`
	Gaps           []exportGap         `json:"gaps"`
	SMBIOS         string              `json:"smbios"`
	TraefikDropped int                 `json:"traefik_dropped"`
}

type exportCaps struct {
	Engine    bool `json:"engine"`
	NetAttach bool `json:"net_attach"`
	Networks  bool `json:"networks"`
	Volumes   bool `json:"volumes"`
	Mounts    bool `json:"mounts"`
	Shares    bool `json:"shares"`
	HostMACs  bool `json:"host_macs"`
}

type exportEngine struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	HostMACs []string `json:"host_macs"`
}

type exportContainerV2 struct {
	Name         string       `json:"name"`
	Image        string       `json:"image"`
	State        string       `json:"state"`
	Ports        []exportPort `json:"ports"`
	Nets         []exportNet  `json:"nets"`
	Vols         []string     `json:"vols"`
	Project      string       `json:"project"`
	Service      string       `json:"service"`
	TraefikHosts []string     `json:"traefik_hosts"`
	TraefikPort  string       `json:"traefik_port"`
}

type exportNet struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	IP6  string `json:"ip6"`
	MAC  string `json:"mac"`
}

type exportNetwork struct {
	Name     string   `json:"name"`
	Driver   string   `json:"driver"`
	Subnets  []string `json:"subnets"`
	Internal bool     `json:"internal"`
}

type exportVolume struct {
	Name   string       `json:"name"`
	Driver string       `json:"driver"`
	Share  *exportShare `json:"share"`
}

type exportShare struct {
	Proto  string `json:"proto"`
	Server string `json:"server"`
	Path   string `json:"path"`
}

type exportGap struct {
	What   string `json:"what"`
	Reason string `json:"reason"`
}

// exportArrayCaps caps every array of the v2 document by member name.
var exportArrayCaps = map[string]int{
	"containers": MaxContainers, "ports": MaxPorts, "nets": MaxNetworks, "vols": MaxMountsPerContainer,
	"traefik_hosts": MaxTraefikHosts, "networks": MaxEngineNetworks, "subnets": MaxSubnets, "volumes": MaxVolumes,
	"host_macs": MaxHostMACs, "gaps": maxGaps,
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// EncodeExportV2 validates o (FinishObservationV2) and produces the v2
// exporter document, carrying st's counts. Anything FinishObservationV2
// refuses, or a document over MaxExportV2Bytes, is refused whole with
// ErrContainer (ErrOverLimit for a cap). The input is not modified.
func EncodeExportV2(o ObservationV2, st Stats) ([]byte, error) {
	f, err := FinishObservationV2(o)
	if err != nil {
		if err == ErrOverLimit {
			return nil, ErrOverLimit
		}
		return nil, ErrContainer
	}
	if st.TraefikDropped < 0 || st.TraefikDropped > maxTraefikDroppedCount {
		return nil, ErrContainer
	}
	b, err := json.Marshal(exportV2(f, st))
	if err != nil {
		return nil, ErrContainer
	}
	if len(b) > MaxExportV2Bytes {
		return nil, ErrOverLimit
	}
	return b, nil
}

func exportV2(f ObservationV2, st Stats) exportDocV2 {
	c := f.Caps
	doc := exportDocV2{Format: ExportFormat, Version: ExportVersionV2,
		Caps:       exportCaps(c),
		Engine:     exportEngine{ID: f.Engine.ID, Name: f.Engine.Name, OS: f.Engine.OS, HostMACs: nonNil(f.Engine.HostMACs)},
		Containers: make([]exportContainerV2, 0, len(f.Containers)), Networks: make([]exportNetwork, 0, len(f.Networks)),
		Volumes: make([]exportVolume, 0, len(f.Volumes)), Gaps: make([]exportGap, 0, len(f.Gaps)),
		SMBIOS: f.SMBIOS, TraefikDropped: st.TraefikDropped}
	for _, x := range f.Containers {
		ec := exportContainerV2{Name: x.Name, Image: x.Image, State: string(x.State), Ports: make([]exportPort, 0, len(x.Ports)),
			Nets: make([]exportNet, 0, len(x.Nets)), Vols: nonNil(x.Vols), Project: x.Project, Service: x.Service,
			TraefikHosts: nonNil(x.TraefikHosts), TraefikPort: x.TraefikPort}
		for _, p := range x.Ports {
			ec.Ports = append(ec.Ports, exportPort(p))
		}
		for _, n := range x.Nets {
			ec.Nets = append(ec.Nets, exportNet(n))
		}
		doc.Containers = append(doc.Containers, ec)
	}
	for _, n := range f.Networks {
		doc.Networks = append(doc.Networks, exportNetwork{Name: n.Name, Driver: n.Driver, Subnets: nonNil(n.Subnets), Internal: n.Internal})
	}
	for _, v := range f.Volumes {
		ev := exportVolume{Name: v.Name, Driver: v.Driver}
		if v.Share != nil {
			ev.Share = &exportShare{Proto: string(v.Share.Proto), Server: v.Share.Server, Path: v.Share.Path}
		}
		doc.Volumes = append(doc.Volumes, ev)
	}
	for _, g := range f.Gaps {
		doc.Gaps = append(doc.Gaps, exportGap{What: g.What, Reason: string(g.Reason)})
	}
	return doc
}

// DecodeExportV2 decodes a v2 exporter document for host, read at at.
func DecodeExportV2(host string, r io.Reader, at time.Time) (ObservationV2, Stats, error) {
	if err := preflight(host, at); err != nil {
		return ObservationV2{}, Stats{}, err
	}
	b, err := readBoundedV2(r, MaxExportV2Bytes)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	// First pass: form, depth, repeated keys and every array's cap, before
	// anything is built.
	st := newStream(b)
	if !st.walk("", 0) || !st.end() {
		return ObservationV2{}, Stats{}, st.fail()
	}
	var doc exportDocV2
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		return ObservationV2{}, Stats{}, ErrResponse
	}
	if doc.Format != ExportFormat || doc.Version != ExportVersionV2 || doc.TraefikDropped < 0 || doc.TraefikDropped > maxTraefikDroppedCount {
		return ObservationV2{}, Stats{}, ErrResponse
	}
	c := doc.Caps
	o := ObservationV2{Host: host, Source: SourceExporter, At: at, SMBIOS: doc.SMBIOS,
		Caps:   Caps(c),
		Engine: Engine{ID: doc.Engine.ID, Name: doc.Engine.Name, OS: doc.Engine.OS, HostMACs: doc.Engine.HostMACs}}
	for _, x := range doc.Containers {
		cv := ContainerV2{Name: x.Name, Image: x.Image, State: State(x.State), Vols: x.Vols, Project: x.Project, Service: x.Service,
			TraefikHosts: x.TraefikHosts, TraefikPort: x.TraefikPort}
		if !validState(cv.State) {
			return ObservationV2{}, Stats{}, ErrResponse
		}
		for _, p := range x.Ports {
			cv.Ports = append(cv.Ports, Port(p))
		}
		for _, n := range x.Nets {
			cv.Nets = append(cv.Nets, NetAttach(n))
		}
		o.Containers = append(o.Containers, cv)
	}
	for _, n := range doc.Networks {
		o.Networks = append(o.Networks, Network(n))
	}
	for _, v := range doc.Volumes {
		vv := Volume{Name: v.Name, Driver: v.Driver}
		if v.Share != nil {
			vv.Share = &Share{Proto: ShareProto(v.Share.Proto), Server: v.Share.Server, Path: v.Share.Path}
		}
		o.Volumes = append(o.Volumes, vv)
	}
	for _, g := range doc.Gaps {
		o.Gaps = append(o.Gaps, Gap{What: g.What, Reason: GapReason(g.Reason)})
	}
	f, err := FinishObservationV2(o)
	if err != nil {
		return ObservationV2{}, Stats{}, err
	}
	stats := Stats{TraefikDropped: doc.TraefikDropped}
	canon, err := json.Marshal(exportV2(f, stats))
	if err != nil || !bytes.Equal(canon, b) {
		return ObservationV2{}, Stats{}, ErrResponse
	}
	return f, stats, nil
}

// walk reads one value of the member named key, checking form, nesting,
// repeated keys and, for an array, its cap by member name (an array under
// any other name is refused).
func (s *stream) walk(key string, depth int) bool {
	t, ok := s.token()
	if !ok {
		return false
	}
	d, isDelim := t.(json.Delim)
	if !isDelim {
		return true
	}
	if depth >= maxExportDepth {
		return false
	}
	switch d {
	case '{':
		return s.members(func(k string) bool { return s.walk(k, depth+1) })
	case '[':
		limit, known := exportArrayCaps[key]
		if !known {
			return false
		}
		return s.elements(limit, func() bool { return s.walk("", depth+1) })
	}
	return false
}
