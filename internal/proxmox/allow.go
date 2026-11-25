package proxmox

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The A2 reader's request allowlist (design 8.1). Every request the v2
// reader makes is a GET to one of these API paths, with exactly the query
// string shown (none, except type=vm on the resources read). The node's
// own qemu and lxc lists are the fallback where /cluster/resources is
// unavailable. A transport
// wrapper (allowTransport) refuses any other method, host, path or query
// before it reaches the network, so a bug elsewhere can't widen the reads.
// Never reachable: /access/users, /access/tokens, /access/acl, syslog,
// journal, tasks, console, vncproxy, termproxy, any agent path other than
// network-get-interfaces, and every POST, PUT or DELETE.
const (
	apiPrefix     = "/api2/json"
	pathVersion   = "/version"
	pathPerms     = "/access/permissions"
	pathCluster   = "/cluster/status"
	pathResources = "/cluster/resources"
	queryVM       = "type=vm"
	pathStorage   = "/storage"
)

// ErrNotAllowed is a request outside the allowlist. It names nothing.
var ErrNotAllowed = errors.New("proxmox: request not in the allowlist")

func nodeStoragePath(n string) string { return "/nodes/" + n + "/storage" }
func nodeGuestsPath(n string, k GuestKind) string {
	return "/nodes/" + n + "/" + string(k)
}
func nodeNetworkPath(n string) string  { return "/nodes/" + n + "/network" }
func nodeDisksPath(n string) string    { return "/nodes/" + n + "/disks/list" }
func nodeZFSPath(n string) string      { return "/nodes/" + n + "/disks/zfs" }
func nodeZPoolPath(n, p string) string { return "/nodes/" + n + "/disks/zfs/" + p }
func guestConfigPath(n string, k GuestKind, id int) string {
	return "/nodes/" + n + "/" + string(k) + "/" + strconv.Itoa(id) + "/config"
}
func agentPath(n string, id int) string {
	return "/nodes/" + n + "/qemu/" + strconv.Itoa(id) + "/agent/network-get-interfaces"
}

// requestURI is the request URI that goes on the wire for the API path p
// (decoded, without the /api2/json prefix, with its exact query): the
// prefixed path percent-encoded as net/url escapes a path (only a ZFS pool
// name's space differs from the decoded form), then the query unchanged.
func requestURI(p string) string {
	path, query, hasQuery := strings.Cut(p, "?")
	s := (&url.URL{Path: apiPrefix + path}).EscapedPath()
	if hasQuery {
		s += "?" + query
	}
	return s
}

// splitPath splits an API path (with an optional ?query) into the path and
// the raw query.
func splitPath(p string) (string, string) {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i], p[i+1:]
	}
	return p, ""
}

// Allowed reports whether a GET of the API path p (without the /api2/json
// prefix, with its exact query string) is in the allowlist. Every variable
// segment is held to its form: a node name (ValidNode), a guest ID
// (100..999999999, no leading zero) or a ZFS pool name (validPoolName).
func Allowed(p string) bool {
	path, query := splitPath(p)
	switch path {
	case pathVersion, pathPerms, pathCluster, pathStorage:
		return query == "" && !strings.Contains(p, "?")
	case pathResources:
		return query == queryVM
	}
	if strings.Contains(p, "?") {
		return false
	}
	seg := strings.Split(path, "/")
	// seg[0] is "" (leading slash); seg[1] "nodes"; seg[2] the node.
	if len(seg) < 4 || seg[0] != "" || seg[1] != "nodes" || !ValidNode(seg[2]) {
		return false
	}
	rest := seg[3:]
	switch {
	case len(rest) == 1 && (rest[0] == "storage" || rest[0] == "network" || rest[0] == "qemu" || rest[0] == "lxc"):
		return true
	case len(rest) == 2 && rest[0] == "disks" && (rest[1] == "list" || rest[1] == "zfs"):
		return true
	case len(rest) == 3 && rest[0] == "disks" && rest[1] == "zfs":
		return validPoolName(rest[2])
	case len(rest) == 3 && (rest[0] == "qemu" || rest[0] == "lxc") && rest[2] == "config":
		return validVMIDText(rest[1])
	case len(rest) == 4 && rest[0] == "qemu" && rest[2] == "agent" && rest[3] == "network-get-interfaces":
		return validVMIDText(rest[1])
	}
	return false
}

func validVMIDText(s string) bool {
	if len(s) < 3 || len(s) > 9 || s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 100 && n <= 999_999_999
}

// allowTransport refuses, before any I/O, a request that is not a GET to
// the configured host on an allowlisted API path. The request line on the
// wire comes from URL.Opaque when it is set, else from the escaped path, and
// the Host header from Request.Host when it is set: so a request with
// Opaque, a RawPath, a path whose escaped form differs from the decoded one,
// userinfo, a fragment, or a Host (URL or header) other than the configured
// one is refused, and the request URI that would be sent must be exactly the
// allowlisted path and query in its escaped wire form (requestURI).
type allowTransport struct {
	host string
	next http.RoundTripper
}

func (a allowTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL == nil || r.URL.Scheme != "https" || r.URL.Host != a.host ||
		r.Host != "" && r.Host != a.host || r.URL.Opaque != "" || r.URL.OmitHost ||
		r.URL.User != nil || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" ||
		r.Body != nil && r.Body != http.NoBody || !strings.HasPrefix(r.URL.Path, apiPrefix+"/") {
		closeBody(r)
		return nil, ErrNotAllowed
	}
	p := strings.TrimPrefix(r.URL.Path, apiPrefix)
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		p += "?" + r.URL.RawQuery
	}
	if !Allowed(p) || r.URL.RequestURI() != requestURI(p) {
		closeBody(r)
		return nil, ErrNotAllowed
	}
	return a.next.RoundTrip(r)
}

func closeBody(r *http.Request) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
}
