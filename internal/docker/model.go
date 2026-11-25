// Package docker holds the typed, allowlisted view of one Docker container
// listing and the pure, bounded decoders that produce it.
//
// It opens no connection, holds no credential and never asks Docker to
// change anything. Only the container name, image (digest dropped), state,
// published ports, network names and the two Compose labels are kept. Env,
// commands, mounts, other labels, container IDs, sizes and timestamps are
// never retained, logged or returned, and errors carry no input content.
// The image is kept as Docker reports it: repository[:tag] normally, but
// the image ID (sha256:<64 hex>, or the hex alone) once the tag the
// container was made from has moved or been removed. An image ID is not a
// secret, and one in hex alone cannot be told from an image named in hex.
//
// What a decoded read proves is narrow. A row substantiates that the
// container was listed by the approved host's Docker at the read time, as
// far as the reading path could see. An empty list from a successful read is
// a valid observation of that one host, but it is never proof that no
// containers exist anywhere, and container state is not service health.
package docker

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"time"
)

const (
	// MaxResponseBytes caps the input accepted from one read.
	MaxResponseBytes = 4 << 20
	// MaxContainers caps the containers accepted from one read.
	MaxContainers = 2000
	// MaxPorts caps the ports kept per container, counted after range
	// expansion and de-duplication. A binding on 0.0.0.0 and the same one on
	// [::] (Docker's default dual-stack output) are two ports.
	MaxPorts = 64
	// maxRawPorts caps the port entries read per container before
	// de-duplication, so an answer that repeats entries is judged by what
	// it holds once compacted, while the work stays bounded.
	maxRawPorts = 4 * MaxPorts
	// MaxNetworks caps the networks accepted per container.
	MaxNetworks = 32
	// MaxNameBytes caps a container name.
	MaxNameBytes = 128
	// MaxImageBytes caps an image reference after the digest is dropped.
	MaxImageBytes = 256
	// MaxLabelBytes caps a kept Compose label value and a network name.
	MaxLabelBytes = 128
	// MaxHostBytes caps the approved host label.
	MaxHostBytes = 63
	// MaxClockSkew is how far in the future a read time may be.
	MaxClockSkew = 2 * time.Minute
)

// Sources name the reading path that produced an Observation.
const (
	SourceSSH      = "ssh"
	SourceProxy    = "proxy"
	SourceExporter = "exporter"
)

// ErrResponse is returned for any input Atlas refuses. It never carries
// input content.
var ErrResponse = errors.New("docker: container list refused")

// ErrHost is returned for a host label outside the accepted form.
var ErrHost = errors.New("docker: invalid host label")

// ErrContainer is returned by EncodeExport for a container set it refuses.
var ErrContainer = errors.New("docker: container set refused")

// State is the container state as Docker reports it. It says nothing about
// the health of the service inside.
type State string

const (
	StateRunning    State = "running"
	StateExited     State = "exited"
	StatePaused     State = "paused"
	StateRestarting State = "restarting"
	StateCreated    State = "created"
	StateDead       State = "dead"
	StateRemoving   State = "removing"
	StateUnknown    State = "unknown"
)

var knownStates = []State{StateRunning, StateExited, StatePaused, StateRestarting, StateCreated, StateDead, StateRemoving, StateUnknown}

// validState reports whether s is one of the known State values.
func validState(s State) bool { return slices.Contains(knownStates, s) }

// parseState maps a reported state to a State; anything unrecognised is
// StateUnknown, never an error and never kept verbatim.
func parseState(s string) State {
	if st := State(s); validState(st) {
		return st
	}
	return StateUnknown
}

// Port is one container port, published or not.
type Port struct {
	HostIP        string // "", "0.0.0.0", "::", or a valid IP literal
	HostPort      uint16 // 0 = not published
	ContainerPort uint16 // 1..65535
	Proto         string // "tcp","udp","sctp"
}

// Container is the allowlisted view of one container.
type Container struct {
	Name     string // leading "/" stripped
	Image    string // repository[:tag] or an image ID, digest dropped
	State    State
	Ports    []Port   // sorted, de-duplicated
	Networks []string // sorted, unique
	Project  string   // com.docker.compose.project, "" if absent
	Service  string   // com.docker.compose.service, "" if absent
}

// Observation is one decoded read for the approved host.
type Observation struct {
	Host       string      // the approved host label
	Source     string      // "ssh" | "proxy" | "exporter"
	Containers []Container // sorted by Name, unique
	At         time.Time   // taken before the read
}

// Fresh reports whether the read is no older than maxAge at now and not
// implausibly in the future. A stale read must not be treated as current.
func (o Observation) Fresh(now time.Time, maxAge time.Duration) bool {
	if o.At.IsZero() || maxAge <= 0 {
		return false
	}
	return !o.At.After(now.Add(MaxClockSkew)) && now.Sub(o.At) <= maxAge
}

// Container returns the row named name, if the read listed it.
func (o Observation) Container(name string) (Container, bool) {
	i, ok := slices.BinarySearchFunc(o.Containers, name, func(c Container, n string) int { return cmp.Compare(c.Name, n) })
	if !ok {
		return Container{}, false
	}
	return o.Containers[i], true
}

// ValidHost accepts an approved host label: 1 to 63 letters, digits,
// hyphens and dots, starting and ending with a letter or digit.
func ValidHost(s string) bool {
	if len(s) == 0 || len(s) > MaxHostBytes || !alnum(s[0]) || !alnum(s[len(s)-1]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// validName accepts [a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}.
func validName(s string) bool {
	if len(s) == 0 || len(s) > MaxNameBytes || !alnum(s[0]) {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// validToken accepts [a-zA-Z0-9._-]{1,128}: network names and kept label
// values.
func validToken(s string) bool {
	if len(s) == 0 || len(s) > MaxLabelBytes {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// validImage accepts a digest-free image reference of [a-zA-Z0-9._/:-],
// 1 to 256 bytes.
func validImage(s string) bool {
	if len(s) == 0 || len(s) > MaxImageBytes {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '.' && c != '_' && c != '/' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

const digestMark = "@sha256:"

// cleanImage drops one trailing "@sha256:<64 lowercase hex>" and validates
// what is left. Any other "@" form is refused. An image ID (Docker reports
// one once the tag has moved or been removed) is kept as it is.
func cleanImage(s string) (string, bool) {
	if i := len(s) - len(digestMark) - 64; i >= 0 && s[i:i+len(digestMark)] == digestMark && isHex64(s[i+len(digestMark):]) {
		s = s[:i]
	}
	return s, validImage(s)
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// cleanLabel keeps a safe Compose label value and drops anything else to "".
func cleanLabel(s string) string {
	if validToken(s) {
		return s
	}
	return ""
}

func validProto(s string) bool { return s == "tcp" || s == "udp" || s == "sctp" }

// canonicalHostIP returns the canonical form of a host IP: "" stays "",
// otherwise an IP literal without a zone.
func canonicalHostIP(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.String(), true
}

// validPort checks one Port in canonical form. An unpublished port has no
// host IP.
func validPort(p Port) bool {
	if p.ContainerPort == 0 || !validProto(p.Proto) {
		return false
	}
	ip, ok := canonicalHostIP(p.HostIP)
	if !ok || ip != p.HostIP {
		return false
	}
	return p.HostPort != 0 || p.HostIP == ""
}

func comparePort(a, b Port) int {
	return cmp.Or(cmp.Compare(a.ContainerPort, b.ContainerPort), cmp.Compare(a.Proto, b.Proto),
		cmp.Compare(a.HostIP, b.HostIP), cmp.Compare(a.HostPort, b.HostPort))
}

// finishContainer validates c, sorts and de-duplicates its ports, sorts its
// networks and refuses duplicate networks and anything over a cap.
func finishContainer(c *Container) bool {
	if !validName(c.Name) || !validImage(c.Image) || !validState(c.State) ||
		len(c.Ports) > maxRawPorts || len(c.Networks) > MaxNetworks ||
		(c.Project != "" && !validToken(c.Project)) || (c.Service != "" && !validToken(c.Service)) {
		return false
	}
	for _, p := range c.Ports {
		if !validPort(p) {
			return false
		}
	}
	for _, n := range c.Networks {
		if !validToken(n) {
			return false
		}
	}
	slices.SortFunc(c.Ports, comparePort)
	c.Ports = slices.Compact(c.Ports)
	if len(c.Ports) > MaxPorts {
		return false
	}
	slices.Sort(c.Networks)
	for i := 1; i < len(c.Networks); i++ {
		if c.Networks[i] == c.Networks[i-1] {
			return false
		}
	}
	if c.Ports == nil {
		c.Ports = []Port{}
	}
	if c.Networks == nil {
		c.Networks = []string{}
	}
	return true
}

// finishObservation sorts containers by name and refuses duplicates.
func finishObservation(host, source string, cs []Container, at time.Time) (Observation, error) {
	slices.SortFunc(cs, func(a, b Container) int { return cmp.Compare(a.Name, b.Name) })
	for i := 1; i < len(cs); i++ {
		if cs[i].Name == cs[i-1].Name {
			return Observation{}, ErrResponse
		}
	}
	return Observation{Host: host, Source: source, Containers: cs, At: at.UTC()}, nil
}
