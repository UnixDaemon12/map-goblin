// Package proxmox reads one Proxmox VE node's QEMU inventory with a
// dedicated read-only API token: GET /api2/json/nodes/{node}/qemu, without
// the optional "full" switch.
//
// It has two parts. DecodeQEMU is a pure, bounded decoder: it opens no
// connection and holds no credential. Client loads the token from an
// owner-only file, holds it in memory only, and opens HTTPS connections to
// the one approved host (a pinned leaf certificate or system roots; no
// proxy, no redirect). Client makes exactly two GET requests, both fixed
// paths with no query string: the node QEMU index (QEMUPath) and the
// token's own permissions (/api2/json/access/permissions), read only to warn
// about a token broader than Atlas needs. The package reads no saved state
// and can never request a guest configuration, command or power operation.
// Only the typed fields Atlas needs are kept; the token, the raw payload and
// any server message are never retained, logged or returned.
//
// What a decoded read proves is narrow. A row substantiates that the guest
// was listed under the node named in the request path at the read time, as
// far as the credential could see (Proxmox filters rows on VM.Audit). An
// empty or short list is not proof that no other guests exist, and process
// state is not in-guest service health or recovery evidence.
package proxmox

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	// MaxResponseBytes caps the body accepted from one read.
	MaxResponseBytes = 1 << 20
	// MaxGuests caps the rows accepted from one read.
	MaxGuests = 1024
	// MaxNameBytes caps a guest name kept for private display.
	MaxNameBytes = 128
	// MaxClockSkew is how far in the future a read time may be.
	MaxClockSkew = 2 * time.Minute
)

// ErrResponse is returned for any response Atlas refuses. It never carries
// response content.
var ErrResponse = errors.New("proxmox: QEMU inventory response refused")

// ErrNode is returned for a node name outside the accepted form.
var ErrNode = errors.New("proxmox: invalid node name")

// Process is the guest process state Proxmox derives from PID presence. It
// says nothing about the services inside the guest.
type Process uint8

const (
	ProcessUnknown Process = iota
	ProcessRunning
	ProcessStopped
)

func (p Process) String() string {
	switch p {
	case ProcessRunning:
		return "running"
	case ProcessStopped:
		return "stopped"
	}
	return "unknown"
}

// Guest is the typed subset of one QEMU row.
type Guest struct {
	VMID     int
	Name     string // private display only; empty when absent or unsafe
	Process  Process
	Template bool
	Lock     string // empty, a known lock name, or "other"
}

// Observation is one decoded read for the node bound in the request path.
type Observation struct {
	Node   string
	Guests []Guest // sorted by VMID, unique
	At     time.Time
}

// ValidNode accepts a Proxmox node name: 1 to 63 letters, digits and
// hyphens, starting and ending with a letter or digit.
func ValidNode(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// QEMUPath is the only inventory request this package admits: the
// node-scoped QEMU index, with no query string (so "full" is always
// omitted). The only other request, Client's permissions read, returns no
// inventory.
func QEMUPath(node string) (string, error) {
	if !ValidNode(node) {
		return "", ErrNode
	}
	return "/api2/json/nodes/" + node + "/qemu", nil
}

// Fresh reports whether the read is no older than maxAge at now and not
// implausibly in the future. A stale read must not be treated as current.
func (o Observation) Fresh(now time.Time, maxAge time.Duration) bool {
	if o.At.IsZero() || maxAge <= 0 {
		return false
	}
	return !o.At.After(now.Add(MaxClockSkew)) && now.Sub(o.At) <= maxAge
}

// Guest returns the row for vmid, if the read listed it.
func (o Observation) Guest(vmid int) (Guest, bool) {
	i, ok := slices.BinarySearchFunc(o.Guests, vmid, func(g Guest, id int) int { return g.VMID - id })
	if !ok {
		return Guest{}, false
	}
	return o.Guests[i], true
}

var knownLocks = []string{"backup", "clone", "create", "migrate", "rollback", "snapshot", "snapshot-delete", "suspended", "suspending"}

// rowFields are the row keys Atlas reads. They are looked up by exact name.
var rowFields = []string{"vmid", "name", "status", "template", "lock"}

// DecodeQEMU decodes a response body for node, read at at. The node comes
// from the approved request path, never from a row. Any malformed, oversize,
// duplicate or ambiguous input is refused whole; nothing partial is returned.
// The top-level object and every row are held to the same rule: a repeated
// key, or a key that differs only in case (Unicode case folding, as
// encoding/json would match it) from a key Atlas reads, refuses the response.
func DecodeQEMU(node string, body io.Reader, at time.Time) (Observation, error) {
	if !ValidNode(node) {
		return Observation{}, ErrNode
	}
	if at.IsZero() {
		return Observation{}, ErrResponse
	}
	b, err := io.ReadAll(io.LimitReader(body, MaxResponseBytes+1))
	if err != nil || len(b) > MaxResponseBytes {
		return Observation{}, ErrResponse
	}
	top, err := strictObject(b, topFields)
	if err != nil {
		return Observation{}, ErrResponse
	}
	data, ok := top["data"]
	if !ok || len(data) == 0 || data[0] != '[' {
		return Observation{}, ErrResponse
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) > MaxGuests {
		return Observation{}, ErrResponse
	}
	out := Observation{Node: node, At: at.UTC(), Guests: make([]Guest, 0, len(rows))}
	for _, row := range rows {
		if len(row) == 0 || row[0] != '{' {
			return Observation{}, ErrResponse
		}
		r, err := strictObject(row, rowFields)
		if err != nil {
			return Observation{}, ErrResponse
		}
		g, ok := guest(r)
		if !ok {
			return Observation{}, ErrResponse
		}
		out.Guests = append(out.Guests, g)
	}
	slices.SortFunc(out.Guests, func(a, b Guest) int { return a.VMID - b.VMID })
	for i := 1; i < len(out.Guests); i++ {
		if out.Guests[i].VMID == out.Guests[i-1].VMID {
			return Observation{}, ErrResponse
		}
	}
	return out, nil
}

// topFields are the top-level keys Atlas reads.
var topFields = []string{"data"}

// strictObject decodes one JSON object into its raw members. It refuses
// trailing data, a repeated key, and a key that case-folds to one of fields
// without being it exactly, so no member is silently overwritten or matched
// by case. Values are looked up by exact name only.
func strictObject(b []byte, fields []string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrResponse
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			return nil, ErrResponse
		}
		if _, dup := m[key]; dup {
			return nil, ErrResponse
		}
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return nil, ErrResponse
			}
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return nil, ErrResponse
		}
		m[key] = raw
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrResponse
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrResponse
	}
	return m, nil
}

func guest(r map[string]json.RawMessage) (Guest, bool) {
	var g Guest
	// vmid must be a JSON integer in Proxmox's guest range.
	var n json.Number
	vmid := r["vmid"]
	if len(vmid) == 0 || vmid[0] == '"' || json.Unmarshal(vmid, &n) != nil {
		return g, false
	}
	id, err := n.Int64()
	if err != nil || id < 100 || id > 999_999_999 {
		return g, false
	}
	g.VMID = int(id)

	if s, present, ok := optString(r["status"]); !ok {
		return g, false
	} else if present {
		switch s {
		case "running":
			g.Process = ProcessRunning
		case "stopped":
			g.Process = ProcessStopped
		}
	}

	switch t := string(r["template"]); t {
	case "", "null", "0", "false":
	case "1", "true":
		g.Template = true
	default:
		return g, false
	}

	if s, present, ok := optString(r["lock"]); !ok {
		return g, false
	} else if present && s != "" {
		g.Lock = "other"
		if slices.Contains(knownLocks, s) {
			g.Lock = s
		}
	}

	if s, present, ok := optString(r["name"]); !ok {
		return g, false
	} else if present && safeName(s) {
		g.Name = s
	}
	return g, true
}

// optString decodes an optional JSON string. A present non-string is refused.
func optString(raw json.RawMessage) (s string, present, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false, true
	}
	if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false, false
	}
	return s, true, true
}

// safeName keeps only DNS-style names; anything else is dropped (not shown),
// so a hostile name can never reach a log line or page.
func safeName(s string) bool {
	if len(s) == 0 || len(s) > MaxNameBytes {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
