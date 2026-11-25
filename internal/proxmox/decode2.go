package proxmox

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The v2 decoders (A2 design 8.1, 8.1.2). Each one takes one capped API
// answer and returns typed values only. A malformed, oversize, duplicate,
// case-ambiguous or otherwise doubtful answer is refused whole with
// ErrResponse: nothing partial is returned. Fields Atlas does not keep are
// skipped by name and never stored (cipassword, sshkeys, description,
// username, password, raw lxc keys and the rest), so they can't reach an
// Observation, a log or an error. No decoder opens a connection.

// Row and key caps of the v2 decoders.
const (
	maxRowsV2         = 4096 // rows of any list answer
	maxStorageConfigs = 256
	maxNetIfaces      = 1024
	maxZPools         = 256
	maxZFSDepth       = 8
	maxZFSLeaves      = 256
	maxAgentIFs       = 64
	maxConfigKeys     = 1024
	maxPropParts      = 64
	maxPathText       = 256
	maxShareText      = 80
	maxSerialText     = 64
	maxCTime          = 1 << 40
)

// dataRows decodes {"data":[...]} into raw rows, at most limit.
func dataRows(b []byte, limit int) ([]json.RawMessage, error) {
	top, err := strictObject(b, topFields)
	if err != nil {
		return nil, ErrResponse
	}
	data := top["data"]
	if len(data) == 0 || data[0] != '[' {
		return nil, ErrResponse
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, ErrResponse
	}
	if len(rows) > limit {
		return nil, ErrOverLimit
	}
	return rows, nil
}

// dataObject decodes {"data":{...}} into its members, matching fields
// exactly (case variants of them refused).
func dataObject(b []byte, fields []string) (map[string]json.RawMessage, error) {
	top, err := strictObject(b, topFields)
	if err != nil {
		return nil, ErrResponse
	}
	data := top["data"]
	if len(data) == 0 || data[0] != '{' {
		return nil, ErrResponse
	}
	return strictObject(data, fields)
}

// row decodes one row object.
func row(raw json.RawMessage, fields []string) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, ErrResponse
	}
	return strictObject(raw, fields)
}

// optInt decodes an optional integer: a JSON integer, or a string of
// decimal digits (Proxmox sends both forms). A fraction, exponent, sign
// error or any other type is refused.
func optInt(raw json.RawMessage) (n int64, present, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false, true
	}
	s := string(raw)
	if raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return 0, false, false
		}
	}
	if s == "" || len(s) > 20 {
		return 0, false, false
	}
	for i := range len(s) {
		if !(s[i] >= '0' && s[i] <= '9' || i == 0 && s[i] == '-' && len(s) > 1) {
			return 0, false, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || strconv.FormatInt(v, 10) != s {
		return 0, false, false
	}
	return v, true, true
}

// optFlag decodes an optional boolean: 0/1 (number or string) or
// true/false.
func optFlag(raw json.RawMessage) (v, present, ok bool) {
	switch string(raw) {
	case "", "null":
		return false, false, true
	case "0", `"0"`, "false":
		return false, true, true
	case "1", `"1"`, "true":
		return true, true, true
	}
	return false, false, false
}

// --- value forms -----------------------------------------------------------

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

// validStorageID is Proxmox's storage ID form: a letter, then letters,
// digits, '-', '_' or '.', ending in a letter or digit; at most 64 bytes.
func validStorageID(s string) bool {
	if len(s) == 0 || len(s) > 64 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') || !isAlnum(s[len(s)-1]) {
		return false
	}
	return allBytes(s, func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' || c == '.' })
}

// poolDetailName reports whether PVE's /nodes/{n}/disks/zfs/{name} accepts
// the pool name: that parameter is a pve-storage-id
// (^[a-z][a-z0-9\-_.]*[a-z0-9]$, case-insensitive, so at least 2 bytes).
// A legal ZFS pool name outside it ("my pool", "tank:a") is listed with its
// detail unknown, never requested.
func poolDetailName(s string) bool { return len(s) >= 2 && validStorageID(s) }

func validWord(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && allBytes(s, func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' })
}

// validIface is a Linux interface name: 1 to 15 letters, digits, '-', '_'
// or '.'.
func validIface(s string) bool {
	return len(s) > 0 && len(s) <= 15 && s != "." && s != ".." &&
		allBytes(s, func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' || c == '.' })
}

// validPoolName is a ZFS pool name: a letter, then letters, digits, '_',
// '-', '.', ':' or space (OpenZFS valid_char); at most 64 bytes. As OpenZFS's pool_namecheck, a name
// beginning with a vdev type word (mirror, raidz, draid, spare) is refused,
// and "log" only as the exact name: "logs" or "log-a" is a valid pool.
func validPoolName(s string) bool {
	if len(s) == 0 || len(s) > 64 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	for _, kw := range []string{"mirror", "raidz", "draid", "spare"} {
		if strings.HasPrefix(s, kw) {
			return false
		}
	}
	if s == "log" {
		return false
	}
	return allBytes(s, func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' || c == '.' || c == ':' || c == ' ' })
}

// validHost is a DNS name (letters, digits, '-', dotted labels of 1..63,
// at most 253 bytes, no trailing dot) or an IP literal without a zone.
func validHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			!allBytes(l, func(c byte) bool { return isAlnum(c) || c == '-' }) {
			return false
		}
	}
	return true
}

// spacedText is printable ASCII including the space byte, for names that
// commonly hold one (an NFS export path, an SMB share): never only spaces,
// and no control byte, non-ASCII byte, '#', quote or backslash.
func spacedText(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && strings.Trim(s, " ") != "" &&
		allBytes(s, func(c byte) bool { return c >= ' ' && c <= '~' && c != '#' && c != '"' && c != '\'' && c != '\\' })
}

func validExport(s string) bool {
	return strings.HasPrefix(s, "/") && spacedText(s, maxPathText) && !slices.Contains(strings.Split(s, "/"), "..")
}

func validShare(s string) bool { return spacedText(s, maxShareText) && !strings.ContainsAny(s, "/") }

func validZFSDataset(s string) bool {
	return len(s) > 0 && len(s) <= maxPathText && isAlnum(s[0]) && !slices.Contains(strings.Split(s, "/"), "..") &&
		allBytes(s, func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' || c == '.' || c == ':' || c == '/' })
}

// parseMAC accepts six colon-separated hex octets and returns them
// upper-cased.
func parseMAC(s string) (string, bool) {
	if len(s) != 17 {
		return "", false
	}
	for i := range 17 {
		c := s[i]
		if i%3 == 2 {
			if c != ':' {
				return "", false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return "", false
		}
	}
	return strings.ToUpper(s), true
}

// validUUID is 8-4-4-4-12 hex digits.
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// parseIP accepts an IP literal without a zone and returns its canonical
// text.
func parseIP(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// parseIPPrefix accepts "addr/bits" and returns the address only.
func parseIPPrefix(s string) (string, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return "", false
	}
	return p.Addr().Unmap().String(), true
}

// --- property strings ------------------------------------------------------

type prop struct{ k, v string }

// props splits a Proxmox property string ("a=b,c=d" with an optional
// positional first part) into parts. A repeated key, an empty part or key,
// or more than maxPropParts parts is refused. The positional part has an
// empty key.
func props(s string) ([]prop, bool) {
	if s == "" || len(s) > 4096 {
		return nil, false
	}
	parts := strings.Split(s, ",")
	if len(parts) > maxPropParts {
		return nil, false
	}
	out := make([]prop, 0, len(parts))
	seen := map[string]bool{}
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		k, v, eq := strings.Cut(p, "=")
		if !eq {
			if i != 0 {
				return nil, false
			}
			k, v = "", p
		}
		if eq && k == "" {
			return nil, false
		}
		if seen[k] {
			return nil, false
		}
		seen[k] = true
		out = append(out, prop{k, v})
	}
	return out, true
}

func propGet(ps []prop, k string) (string, bool) {
	for _, p := range ps {
		if p.k == k {
			return p.v, true
		}
	}
	return "", false
}

// --- /version --------------------------------------------------------------

// decodeVersion returns the major version of a /version answer.
func decodeVersion(b []byte) (int, error) {
	d, err := dataObject(b, []string{"version", "release"})
	if err != nil {
		return 0, ErrResponse
	}
	v, present, ok := optString(d["version"])
	if !ok || !present {
		return 0, ErrResponse
	}
	if _, _, ok := optString(d["release"]); !ok {
		return 0, ErrResponse
	}
	maj, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(maj)
	if err != nil || n < 1 || n > 99 || len(v) > 32 || !allBytes(v, func(c byte) bool { return isAlnum(c) || c == '.' || c == '-' || c == '~' || c == '+' }) {
		return 0, ErrResponse
	}
	return n, nil
}

// --- /cluster/status -------------------------------------------------------

var clusterStatusFields = []string{"type", "name", "ip", "online"}

// decodeClusterStatus returns the cluster name ("" for a standalone node)
// and the nodes, sorted by name.
func decodeClusterStatus(b []byte) (string, []Node, error) {
	rows, err := dataRows(b, MaxNodesV2+1)
	if err != nil {
		return "", nil, err
	}
	cluster, seenCluster := "", false
	var nodes []Node
	for _, raw := range rows {
		r, err := row(raw, clusterStatusFields)
		if err != nil {
			return "", nil, ErrResponse
		}
		typ, _, ok := optString(r["type"])
		name, namePresent, ok2 := optString(r["name"])
		if !ok || !ok2 || !namePresent || !ValidNode(name) {
			return "", nil, ErrResponse
		}
		switch typ {
		case "cluster":
			if seenCluster {
				return "", nil, ErrResponse
			}
			seenCluster, cluster = true, name
		case "node":
			online, present, ok := optFlag(r["online"])
			if !ok || !present {
				return "", nil, ErrResponse
			}
			n := Node{Name: name, Online: online}
			if s, present, ok := optString(r["ip"]); !ok {
				return "", nil, ErrResponse
			} else if present && s != "" {
				ip, ok := parseIP(s)
				if !ok {
					return "", nil, ErrResponse
				}
				n.IP = ip
			}
			nodes = append(nodes, n)
		default:
			return "", nil, ErrResponse
		}
	}
	if len(nodes) > MaxNodesV2 {
		return "", nil, ErrOverLimit
	}
	if len(nodes) == 0 {
		return "", nil, ErrResponse
	}
	slices.SortFunc(nodes, func(a, b Node) int { return strings.Compare(a.Name, b.Name) })
	for i := 1; i < len(nodes); i++ {
		if nodes[i].Name == nodes[i-1].Name {
			return "", nil, ErrResponse
		}
	}
	return cluster, nodes, nil
}

// --- /cluster/resources?type=vm --------------------------------------------

var resourceFields = []string{"type", "vmid", "node", "name", "status", "template"}

// decodeResources returns every guest listed, sorted by VMID: VMID, Kind,
// Node, Name, Status and Template only.
func decodeResources(b []byte) ([]GuestV2, error) {
	rows, err := dataRows(b, MaxGuestsV2)
	if err != nil {
		return nil, err
	}
	out := make([]GuestV2, 0, len(rows))
	for _, raw := range rows {
		r, err := row(raw, resourceFields)
		if err != nil {
			return nil, ErrResponse
		}
		var kind GuestKind
		switch typ, _, _ := optString(r["type"]); typ {
		case "qemu":
			kind = GuestQEMU
		case "lxc":
			kind = GuestLXC
		default:
			return nil, ErrResponse
		}
		node, present, ok := optString(r["node"])
		if !ok || !present || !ValidNode(node) {
			return nil, ErrResponse
		}
		g, ok := guestRow(r, kind, node)
		if !ok {
			return nil, ErrResponse
		}
		out = append(out, g)
	}
	return sortGuests(out)
}

// guestRow decodes the vmid, status, template and name of one guest row.
func guestRow(r map[string]json.RawMessage, kind GuestKind, node string) (GuestV2, bool) {
	g := GuestV2{Kind: kind, Node: node}
	id, present, ok := optInt(r["vmid"])
	if !ok || !present || id < 100 || id > 999_999_999 {
		return GuestV2{}, false
	}
	g.VMID = int(id)
	if s, present, ok := optString(r["status"]); !ok {
		return GuestV2{}, false
	} else if present {
		g.Status = processOf(s)
	}
	t, _, ok := optFlag(r["template"])
	if !ok {
		return GuestV2{}, false
	}
	g.Template = t
	if s, present, ok := optString(r["name"]); !ok {
		return GuestV2{}, false
	} else if present && safeName(s) {
		g.Name = s
	}
	return g, true
}

// sortGuests sorts guests by VMID and refuses a repeated VMID.
func sortGuests(out []GuestV2) ([]GuestV2, error) {
	slices.SortFunc(out, func(a, b GuestV2) int { return a.VMID - b.VMID })
	for i := 1; i < len(out); i++ {
		if out[i].VMID == out[i-1].VMID {
			return nil, ErrResponse
		}
	}
	return out, nil
}

// --- /nodes/{n}/qemu, /nodes/{n}/lxc (standalone fallback) -----------------

var nodeGuestFields = []string{"vmid", "name", "status", "template"}

// decodeNodeGuests returns the guests of one node's qemu or lxc list (the
// fallback where /cluster/resources is unavailable, design 8.1): VMID,
// Name, Status and Template only. The node and kind come from the request
// path, never from a row. limit caps the rows.
func decodeNodeGuests(node string, kind GuestKind, b []byte, limit int) ([]GuestV2, error) {
	rows, err := dataRows(b, limit)
	if err != nil {
		return nil, err
	}
	out := make([]GuestV2, 0, len(rows))
	for _, raw := range rows {
		r, err := row(raw, nodeGuestFields)
		if err != nil {
			return nil, ErrResponse
		}
		g, ok := guestRow(r, kind, node)
		if !ok {
			return nil, ErrResponse
		}
		out = append(out, g)
	}
	return out, nil
}

func processOf(s string) Process {
	switch s {
	case "running":
		return ProcessRunning
	case "stopped":
		return ProcessStopped
	}
	return ProcessUnknown
}

// --- /storage --------------------------------------------------------------

type storageCfg struct {
	id, typ, server, export, share, pool string
	nodes                                []string // nil: every node
	shared                               bool
}

var storageCfgFields = []string{"storage", "type", "server", "export", "share", "pool", "nodes", "shared"}

// decodeStorageConfig returns the storage configuration by ID.
func decodeStorageConfig(b []byte) (map[string]storageCfg, error) {
	rows, err := dataRows(b, maxStorageConfigs)
	if err != nil {
		return nil, ErrResponse
	}
	out := make(map[string]storageCfg, len(rows))
	for _, raw := range rows {
		r, err := row(raw, storageCfgFields)
		if err != nil {
			return nil, ErrResponse
		}
		var c storageCfg
		var ok bool
		var present bool
		if c.id, present, ok = optString(r["storage"]); !ok || !present || !validStorageID(c.id) {
			return nil, ErrResponse
		}
		if _, dup := out[c.id]; dup {
			return nil, ErrResponse
		}
		if c.typ, present, ok = optString(r["type"]); !ok || !present || !validWord(c.typ, 32) {
			return nil, ErrResponse
		}
		for _, f := range []struct {
			key   string
			dst   *string
			valid func(string) bool
		}{{"server", &c.server, validHost}, {"export", &c.export, validExport}, {"share", &c.share, validShare},
			{"pool", &c.pool, validZFSDataset}} {
			s, present, ok := optString(r[f.key])
			if !ok || present && !f.valid(s) {
				return nil, ErrResponse
			}
			*f.dst = s
		}
		if s, present, ok := optString(r["nodes"]); !ok {
			return nil, ErrResponse
		} else if present {
			ns := strings.Split(s, ",")
			if len(ns) > MaxNodesV2 {
				return nil, ErrResponse
			}
			for _, n := range ns {
				if !ValidNode(n) {
					return nil, ErrResponse
				}
			}
			c.nodes = ns
		}
		if c.shared, _, ok = optFlag(r["shared"]); !ok {
			return nil, ErrResponse
		}
		out[c.id] = c
	}
	return out, nil
}

// --- /nodes/{n}/storage ----------------------------------------------------

type nodeStorage struct {
	id                     string
	active, enabled        bool
	shared                 bool
	total, used            int64
	hasTotal, enabledKnown bool
}

var nodeStorageFields = []string{"storage", "active", "enabled", "total", "used", "shared"}

func decodeNodeStorage(b []byte) ([]nodeStorage, error) {
	rows, err := dataRows(b, MaxStoragesPerNode)
	if err != nil {
		return nil, ErrResponse
	}
	out := make([]nodeStorage, 0, len(rows))
	seen := map[string]bool{}
	for _, raw := range rows {
		r, err := row(raw, nodeStorageFields)
		if err != nil {
			return nil, ErrResponse
		}
		var s nodeStorage
		id, present, ok := optString(r["storage"])
		if !ok || !present || !validStorageID(id) || seen[id] {
			return nil, ErrResponse
		}
		seen[id], s.id = true, id
		var ok1, ok2, ok3 bool
		s.active, _, ok1 = optFlag(r["active"])
		s.enabled, s.enabledKnown, ok2 = optFlag(r["enabled"])
		s.shared, _, ok3 = optFlag(r["shared"])
		if !ok1 || !ok2 || !ok3 {
			return nil, ErrResponse
		}
		total, tp, ok4 := optInt(r["total"])
		used, up, ok5 := optInt(r["used"])
		if !ok4 || !ok5 || total < 0 || used < 0 || tp != up || tp && total > 0 && used > total {
			return nil, ErrResponse
		}
		s.total, s.used, s.hasTotal = total, used, tp && total > 0
		out = append(out, s)
	}
	return out, nil
}

// fillPct is used/total in whole percent.
func fillPct(used, total int64) int {
	if total <= 0 {
		return 0
	}
	return int(float64(used) * 100 / float64(total))
}

// --- /nodes/{n}/network ----------------------------------------------------

var networkFields = []string{"iface", "type", "bridge_ports", "bridge_vlan_aware", "cidr", "vlan-id", "vlan-raw-device"}

// decodeNetwork returns the node's bridges and the VLAN interfaces that sit
// on one of them, both sorted. A VLAN on a non-bridge device is not kept.
func decodeNetwork(node string, b []byte) ([]Bridge, []VLAN, error) {
	rows, err := dataRows(b, maxNetIfaces)
	if err != nil {
		return nil, nil, ErrResponse
	}
	type vlanIf struct {
		raw string
		tag int
	}
	var bridges []Bridge
	var vlans []vlanIf
	seen := map[string]bool{}
	for _, raw := range rows {
		r, err := row(raw, networkFields)
		if err != nil {
			return nil, nil, ErrResponse
		}
		iface, present, ok := optString(r["iface"])
		if !ok || !present || !validIface(iface) || seen[iface] {
			return nil, nil, ErrResponse
		}
		seen[iface] = true
		typ, _, ok := optString(r["type"])
		if !ok || len(typ) > 32 {
			return nil, nil, ErrResponse
		}
		if _, _, ok := optString(r["bridge_ports"]); !ok {
			return nil, nil, ErrResponse
		}
		aware, _, ok := optFlag(r["bridge_vlan_aware"])
		if !ok {
			return nil, nil, ErrResponse
		}
		cidr, cp, ok := optString(r["cidr"])
		if !ok {
			return nil, nil, ErrResponse
		}
		if cp && cidr != "" {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || p.Addr().Zone() != "" {
				return nil, nil, ErrResponse
			}
			cidr = p.String()
		}
		tag, tagPresent, ok := optInt(r["vlan-id"])
		rawDev, rawPresent, ok2 := optString(r["vlan-raw-device"])
		if !ok || !ok2 || tagPresent && (tag < 1 || tag > 4094) || rawPresent && !validIface(rawDev) {
			return nil, nil, ErrResponse
		}
		switch typ {
		case "bridge", "OVSBridge":
			bridges = append(bridges, Bridge{Node: node, Iface: iface, VLANAware: aware, CIDR: cidr})
		case "vlan":
			if !tagPresent || !rawPresent {
				// The ifupdown form: <device>.<tag>.
				dev, t, dot := cutLast(iface, '.')
				n, err := strconv.Atoi(t)
				if !dot || err != nil || n < 1 || n > 4094 || strconv.Itoa(n) != t {
					return nil, nil, ErrResponse
				}
				rawDev, tag = dev, int64(n)
			}
			vlans = append(vlans, vlanIf{rawDev, int(tag)})
		}
	}
	isBridge := map[string]bool{}
	for _, br := range bridges {
		isBridge[br.Iface] = true
	}
	var out []VLAN
	for _, v := range vlans {
		if isBridge[v.raw] {
			out = append(out, VLAN{Node: node, Bridge: v.raw, Tag: v.tag})
		}
	}
	slices.SortFunc(bridges, func(a, b Bridge) int { return strings.Compare(a.Iface, b.Iface) })
	return bridges, sortVLANs(out), nil
}

func cutLast(s string, c byte) (string, string, bool) {
	i := strings.LastIndexByte(s, c)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

func sortVLANs(v []VLAN) []VLAN {
	slices.SortFunc(v, func(a, b VLAN) int {
		if c := strings.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		if c := strings.Compare(a.Bridge, b.Bridge); c != 0 {
			return c
		}
		return a.Tag - b.Tag
	})
	return slices.Compact(v)
}

// --- /nodes/{n}/disks/list -------------------------------------------------

var diskFields = []string{"devpath", "serial", "wwn", "health"}

func decodeDisks(node string, b []byte) ([]Disk, error) {
	rows, err := dataRows(b, MaxDisksPerNode)
	if err != nil {
		return nil, ErrResponse
	}
	out := make([]Disk, 0, len(rows))
	seen := map[string]bool{}
	for _, raw := range rows {
		r, err := row(raw, diskFields)
		if err != nil {
			return nil, ErrResponse
		}
		dp, present, ok := optString(r["devpath"])
		dev, isDev := strings.CutPrefix(dp, "/dev/")
		if !ok || !present || !isDev || len(dev) > 32 || dev == "" || seen[dev] ||
			!allBytes(dev, func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }) {
			return nil, ErrResponse
		}
		seen[dev] = true
		d := Disk{Node: node, Dev: dev}
		for _, f := range []struct {
			key   string
			dst   *string
			valid func(string) bool
		}{{"serial", &d.Serial, validSerial}, {"wwn", &d.WWN, validWWN}, {"health", &d.Health, validHealth}} {
			s, present, ok := optString(r[f.key])
			if !ok {
				return nil, ErrResponse
			}
			s = strings.TrimSpace(s)
			if !present || s == "" || strings.EqualFold(s, "unknown") {
				continue
			}
			if !f.valid(s) {
				return nil, ErrResponse
			}
			*f.dst = s
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Disk) int { return strings.Compare(a.Dev, b.Dev) })
	return out, nil
}

func validSerial(s string) bool {
	return len(s) <= maxSerialText && allBytes(s, func(c byte) bool { return c >= ' ' && c <= '~' && c != '#' && c != '"' && c != '\\' })
}

func validWWN(s string) bool {
	return len(s) <= 64 && allBytes(s, func(c byte) bool { return isAlnum(c) || c == '.' || c == ':' || c == '-' })
}

func validHealth(s string) bool {
	return len(s) <= 32 && allBytes(s, func(c byte) bool { return isAlnum(c) || c == ' ' || c == '.' || c == '_' || c == '-' })
}

// --- /nodes/{n}/disks/zfs and /disks/zfs/{pool} -----------------------------

var zfsListFields = []string{"name", "health", "size", "alloc"}

// decodeZFSList returns the node's pools (Devs not yet set), sorted.
func decodeZFSList(node string, b []byte) ([]ZPool, error) {
	rows, err := dataRows(b, maxZPools)
	if err != nil {
		return nil, ErrResponse
	}
	out := make([]ZPool, 0, len(rows))
	seen := map[string]bool{}
	for _, raw := range rows {
		r, err := row(raw, zfsListFields)
		if err != nil {
			return nil, ErrResponse
		}
		name, present, ok := optString(r["name"])
		if !ok || !present || !validPoolName(name) || seen[name] {
			return nil, ErrResponse
		}
		seen[name] = true
		p := ZPool{Node: node, Name: name}
		if s, present, ok := optString(r["health"]); !ok || present && !validHealth(s) {
			return nil, ErrResponse
		} else {
			p.Health = s
		}
		size, sp, ok1 := optInt(r["size"])
		alloc, ap, ok2 := optInt(r["alloc"])
		if !ok1 || !ok2 || size < 0 || alloc < 0 || sp != ap || sp && size > 0 && alloc > size {
			return nil, ErrResponse
		}
		if sp && size > 0 {
			p.FillPct, p.HasFill = fillPct(alloc, size), true
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b ZPool) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

var zfsNodeFields = []string{"name", "children"}

// decodeZFSDetail returns the leaf device names of pool, sorted and unique.
func decodeZFSDetail(pool string, b []byte) ([]string, error) {
	d, err := dataObject(b, zfsNodeFields)
	if err != nil {
		return nil, ErrResponse
	}
	if name, present, ok := optString(d["name"]); !ok || !present || name != pool {
		return nil, ErrResponse
	}
	var leaves []string
	if err := zfsWalk(d["children"], 1, &leaves); err != nil || len(leaves) == 0 {
		return nil, ErrResponse
	}
	slices.Sort(leaves)
	return slices.Compact(leaves), nil
}

func zfsWalk(raw json.RawMessage, depth int, leaves *[]string) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if depth > maxZFSDepth || raw[0] != '[' {
		return ErrResponse
	}
	var kids []json.RawMessage
	if err := json.Unmarshal(raw, &kids); err != nil || len(kids) > maxZFSLeaves {
		return ErrResponse
	}
	for _, k := range kids {
		r, err := row(k, zfsNodeFields)
		if err != nil {
			return ErrResponse
		}
		name, present, ok := optString(r["name"])
		if !ok || !present || name == "" || len(name) > 128 ||
			!allBytes(name, func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' || c == '.' || c == ':' || c == '/' }) {
			return ErrResponse
		}
		ch := r["children"]
		if len(ch) == 0 || string(ch) == "null" || string(ch) == "[]" {
			if len(*leaves) >= maxZFSLeaves {
				return ErrResponse
			}
			*leaves = append(*leaves, name)
			continue
		}
		if err := zfsWalk(ch, depth+1, leaves); err != nil {
			return err
		}
	}
	return nil
}

// --- guest configs ---------------------------------------------------------

// guestConfig is the kept part of a QEMU or LXC config.
type guestConfig struct {
	name     string
	template bool
	ostype   string
	agent    bool
	smbios   string
	vmgenid  string
	ctime    int64
	nics     []NIC
	storages []string
}

var qemuModels = []string{"e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e", "i82551", "i82557b",
	"i82559er", "ne2k_isa", "ne2k_pci", "pcnet", "rtl8139", "virtio", "vmxnet3"}

func indexedKeys(prefix string, n int) []string {
	out := make([]string, n)
	for i := range n {
		out[i] = prefix + strconv.Itoa(i)
	}
	return out
}

var (
	qemuDiskKeys   = slices.Concat(indexedKeys("scsi", 31), indexedKeys("virtio", 16), indexedKeys("sata", 6), indexedKeys("ide", 4), []string{"efidisk0", "tpmstate0"})
	qemuNetKeys    = indexedKeys("net", MaxNICsPerGuest)
	qemuIPKeys     = indexedKeys("ipconfig", MaxNICsPerGuest)
	qemuKeep       = slices.Concat([]string{"name", "template", "ostype", "agent", "smbios1", "vmgenid", "meta"}, qemuNetKeys, qemuIPKeys, qemuDiskKeys)
	lxcMountKeys   = slices.Concat([]string{"rootfs"}, indexedKeys("mp", 256))
	lxcKeep        = slices.Concat([]string{"hostname", "ostype", "template", "meta"}, qemuNetKeys, lxcMountKeys)
	qemuKeepLookup = setOf(qemuKeep)
	lxcKeepLookup  = setOf(lxcKeep)
)

func setOf(s []string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, k := range s {
		m[k] = true
	}
	return m
}

// configObject decodes {"data":{...}} of a config answer. Only kept keys
// are returned; every other key is dropped unread.
func configObject(b []byte, keep []string, lookup map[string]bool) (map[string]string, map[string]json.RawMessage, error) {
	d, err := dataObject(b, keep)
	if err != nil || len(d) > maxConfigKeys {
		return nil, nil, ErrResponse
	}
	strs := map[string]string{}
	raws := map[string]json.RawMessage{}
	for k, v := range d {
		if !lookup[k] {
			continue
		}
		raws[k] = v
		if len(v) > 0 && v[0] == '"' {
			var s string
			if json.Unmarshal(v, &s) != nil {
				return nil, nil, ErrResponse
			}
			strs[k] = s
		}
	}
	return strs, raws, nil
}

// commonConfig decodes name/hostname, template, ostype and meta ctime.
func commonConfig(strs map[string]string, raws map[string]json.RawMessage, nameKey string, c *guestConfig) bool {
	if raw, ok := raws[nameKey]; ok {
		s, present := strs[nameKey]
		if !present && string(raw) != "null" {
			return false
		}
		if safeName(s) {
			c.name = s
		}
	}
	t, _, ok := optFlag(raws["template"])
	if !ok {
		return false
	}
	c.template = t
	if _, ok := raws["ostype"]; ok {
		s, present := strs["ostype"]
		if !present || !validWord(s, 16) {
			return false
		}
		c.ostype = s
	}
	if _, ok := raws["meta"]; ok {
		s, present := strs["meta"]
		if !present {
			return false
		}
		ps, ok := props(s)
		if !ok {
			return false
		}
		if v, ok := propGet(ps, "ctime"); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 || n > maxCTime || strconv.FormatInt(n, 10) != v {
				return false
			}
			c.ctime = n
		}
	}
	return true
}

// diskStorage returns the storage ID a disk or mount value uses, "" when it
// uses none (CD-ROM, "none", a host path or a passthrough device).
func diskStorage(v string) (string, bool) {
	ps, ok := props(v)
	if !ok {
		return "", false
	}
	vol, has := propGet(ps, "")
	if !has {
		if vol, has = propGet(ps, "file"); !has {
			vol, has = propGet(ps, "volume")
		}
	}
	if !has || vol == "" {
		return "", false
	}
	if m, _ := propGet(ps, "media"); m == "cdrom" {
		return "", true
	}
	if vol == "none" || vol == "cdrom" || strings.HasPrefix(vol, "/") {
		return "", true
	}
	id, _, colon := strings.Cut(vol, ":")
	if !colon || !validStorageID(id) {
		return "", false
	}
	return id, true
}

func addStorages(strs map[string]string, raws map[string]json.RawMessage, keys []string, c *guestConfig) bool {
	n := 0
	for _, k := range keys {
		if _, ok := raws[k]; !ok {
			continue
		}
		s, present := strs[k]
		if !present {
			return false
		}
		n++
		if n > MaxDisksPerGuest {
			return false
		}
		id, ok := diskStorage(s)
		if !ok {
			return false
		}
		if id != "" {
			c.storages = append(c.storages, id)
		}
	}
	slices.Sort(c.storages)
	c.storages = slices.Compact(c.storages)
	return true
}

func nicCommon(ps []prop, n *NIC) bool {
	if br, ok := propGet(ps, "bridge"); ok {
		if !validIface(br) {
			return false
		}
		n.Bridge = br
	}
	if t, ok := propGet(ps, "tag"); ok {
		v, err := strconv.Atoi(t)
		if err != nil || v < 1 || v > 4094 || strconv.Itoa(v) != t {
			return false
		}
		n.Tag = v
	}
	return true
}

// staticIP returns the address of an ip=/ip6= value, "" for dhcp, auto,
// manual or an absent value.
func staticIP(v string, present bool) (string, bool) {
	if !present {
		return "", true
	}
	switch v {
	case "dhcp", "auto", "manual", "":
		return "", true
	}
	return parseIPPrefix(v)
}

// decodeQEMUConfig decodes /nodes/{n}/qemu/{id}/config.
func decodeQEMUConfig(b []byte) (guestConfig, error) {
	var c guestConfig
	strs, raws, err := configObject(b, qemuKeep, qemuKeepLookup)
	if err != nil || !commonConfig(strs, raws, "name", &c) {
		return guestConfig{}, ErrResponse
	}
	// agent: "1", "0", "enabled=1,...", or a number.
	if raw, ok := raws["agent"]; ok {
		if v, present, ok := optFlag(raw); ok && present {
			c.agent = v
		} else {
			s, isStr := strs["agent"]
			ps, ok := props(s)
			if !isStr || !ok {
				return guestConfig{}, ErrResponse
			}
			v, has := propGet(ps, "")
			if !has {
				v, has = propGet(ps, "enabled")
			}
			switch {
			case !has:
			case v == "1":
				c.agent = true
			case v == "0":
			default:
				return guestConfig{}, ErrResponse
			}
		}
	}
	if _, ok := raws["smbios1"]; ok {
		s, present := strs["smbios1"]
		ps, ok := props(s)
		if !present || !ok {
			return guestConfig{}, ErrResponse
		}
		if u, has := propGet(ps, "uuid"); has {
			if !validUUID(u) {
				return guestConfig{}, ErrResponse
			}
			c.smbios = u
		}
	}
	if raw, ok := raws["vmgenid"]; ok {
		s, present := strs["vmgenid"]
		switch {
		case !present && string(raw) != "0":
			return guestConfig{}, ErrResponse
		case s == "" || s == "0":
		case validUUID(s):
			c.vmgenid = s
		default:
			return guestConfig{}, ErrResponse
		}
	}
	for i, k := range qemuNetKeys {
		if _, ok := raws[k]; !ok {
			continue
		}
		s, present := strs[k]
		ps, ok := props(s)
		if !present || !ok {
			return guestConfig{}, ErrResponse
		}
		n := NIC{Index: i}
		for _, p := range ps {
			var mac string
			switch {
			case p.k == "macaddr", slices.Contains(qemuModels, p.k):
				mac = p.v
			case p.k == "" || p.k == "model":
				if !slices.Contains(qemuModels, p.v) {
					return guestConfig{}, ErrResponse
				}
				continue
			default:
				continue
			}
			m, ok := parseMAC(mac)
			if !ok || n.MAC != "" && n.MAC != m {
				return guestConfig{}, ErrResponse
			}
			n.MAC = m
		}
		if !nicCommon(ps, &n) {
			return guestConfig{}, ErrResponse
		}
		if _, ok := raws[qemuIPKeys[i]]; ok {
			s, present := strs[qemuIPKeys[i]]
			ips, ok := props(s)
			if !present || !ok {
				return guestConfig{}, ErrResponse
			}
			for _, key := range []string{"ip", "ip6"} {
				v, has := propGet(ips, key)
				a, ok := staticIP(v, has)
				if !ok {
					return guestConfig{}, ErrResponse
				}
				if a != "" {
					n.StaticIPs = append(n.StaticIPs, a)
				}
			}
		}
		c.nics = append(c.nics, n)
	}
	// An ipconfigN with no netN is malformed config; refuse it.
	for i, k := range qemuIPKeys {
		if _, ok := raws[k]; ok {
			if _, ok := raws[qemuNetKeys[i]]; !ok {
				return guestConfig{}, ErrResponse
			}
		}
	}
	if !addStorages(strs, raws, qemuDiskKeys, &c) {
		return guestConfig{}, ErrResponse
	}
	return c, nil
}

// decodeLXCConfig decodes /nodes/{n}/lxc/{id}/config.
func decodeLXCConfig(b []byte) (guestConfig, error) {
	var c guestConfig
	strs, raws, err := configObject(b, lxcKeep, lxcKeepLookup)
	if err != nil || !commonConfig(strs, raws, "hostname", &c) {
		return guestConfig{}, ErrResponse
	}
	for i, k := range qemuNetKeys {
		if _, ok := raws[k]; !ok {
			continue
		}
		s, present := strs[k]
		ps, ok := props(s)
		if !present || !ok {
			return guestConfig{}, ErrResponse
		}
		if _, pos := propGet(ps, ""); pos {
			return guestConfig{}, ErrResponse
		}
		n := NIC{Index: i}
		if hw, has := propGet(ps, "hwaddr"); has {
			m, ok := parseMAC(hw)
			if !ok {
				return guestConfig{}, ErrResponse
			}
			n.MAC = m
		}
		if !nicCommon(ps, &n) {
			return guestConfig{}, ErrResponse
		}
		for _, key := range []string{"ip", "ip6"} {
			v, has := propGet(ps, key)
			a, ok := staticIP(v, has)
			if !ok {
				return guestConfig{}, ErrResponse
			}
			if a != "" {
				n.StaticIPs = append(n.StaticIPs, a)
			}
		}
		c.nics = append(c.nics, n)
	}
	if !addStorages(strs, raws, lxcMountKeys, &c) {
		return guestConfig{}, ErrResponse
	}
	return c, nil
}

// --- agent network-get-interfaces ------------------------------------------

var (
	agentTopFields = []string{"result"}
	agentIFFields  = []string{"hardware-address", "ip-addresses"}
	agentIPFields  = []string{"ip-address", "prefix"}
)

// decodeAgent decodes a network-get-interfaces answer: MACs and IPs only.
// Loopback and link-local addresses and the all-zero MAC are skipped; more
// than MaxAgentIPs kept addresses refuse the answer.
func decodeAgent(b []byte) ([]AgentIF, error) {
	d, err := dataObject(b, agentTopFields)
	if err != nil {
		return nil, ErrResponse
	}
	res := d["result"]
	if len(res) == 0 || res[0] != '[' {
		return nil, ErrResponse
	}
	var ifs []json.RawMessage
	if err := json.Unmarshal(res, &ifs); err != nil || len(ifs) > maxAgentIFs {
		return nil, ErrResponse
	}
	var out []AgentIF
	total := 0
	for _, raw := range ifs {
		r, err := row(raw, agentIFFields)
		if err != nil {
			return nil, ErrResponse
		}
		var a AgentIF
		if s, present, ok := optString(r["hardware-address"]); !ok {
			return nil, ErrResponse
		} else if present {
			m, ok := parseMAC(s)
			if !ok {
				return nil, ErrResponse
			}
			if m != "00:00:00:00:00:00" {
				a.MAC = m
			}
		}
		if ipsRaw := r["ip-addresses"]; len(ipsRaw) > 0 && string(ipsRaw) != "null" {
			if ipsRaw[0] != '[' {
				return nil, ErrResponse
			}
			var ips []json.RawMessage
			if err := json.Unmarshal(ipsRaw, &ips); err != nil || len(ips) > maxAgentIFs {
				return nil, ErrResponse
			}
			for _, ipRaw := range ips {
				ir, err := row(ipRaw, agentIPFields)
				if err != nil {
					return nil, ErrResponse
				}
				s, present, ok := optString(ir["ip-address"])
				if !ok || !present {
					return nil, ErrResponse
				}
				if pfx, pp, ok := optInt(ir["prefix"]); !ok || pp && (pfx < 0 || pfx > 128) {
					return nil, ErrResponse
				}
				addr, err := netip.ParseAddr(s)
				if err != nil || addr.Zone() != "" && !addr.IsLinkLocalUnicast() {
					return nil, ErrResponse
				}
				if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
					continue
				}
				total++
				if total > MaxAgentIPs {
					return nil, ErrResponse
				}
				a.IPs = append(a.IPs, addr.Unmap().String())
			}
		}
		if a.MAC == "" && len(a.IPs) == 0 {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}
