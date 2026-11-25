package proxmox

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// The A2 privilege profile (design 8.1.3 as narrowed by 16.2 and 17.4).
// Atlas reads with a custom audit role on "/" holding exactly VM.Audit,
// Sys.Audit and Datastore.Audit, propagated. A token holding any other
// privilege on any path is refused: the reader returns ErrExcessPrivilege
// before it reads any inventory. A missing allowed privilege only narrows
// coverage (Gaps), except where a core read needs it: Sys.Audit for the
// cluster status, and VM.Audit over every guest for the guest list, which
// Proxmox filters instead of refusing (ErrMissingPrivilege).

// AllowedPrivileges is the 16.2 role, sorted.
var AllowedPrivileges = []string{"Datastore.Audit", "Sys.Audit", "VM.Audit"}

// AgentPrivilege is the PVE 9 privilege network-get-interfaces needs. It is
// outside the 16.2 role, so it counts as excess unless the reader is
// configured with AllowAgentPrivilege.
const AgentPrivilege = "VM.GuestAgent.Audit"

// ErrExcessPrivilege is a token that holds more than the audit role.
var ErrExcessPrivilege = errors.New("proxmox: token holds privileges beyond the audit role")

// PathPrivilege is one privilege held on one ACL path.
type PathPrivilege struct {
	Path      string
	Privilege string
}

// PrivilegeReport is the token's own permissions held against the role.
type PrivilegeReport struct {
	// Excess lists each privilege held beyond the role, sorted by path then
	// privilege. Non-empty means the source is refused.
	Excess []PathPrivilege
	// Missing lists each role privilege the token holds on no path. Beside
	// a node read's ErrMissingPrivilege it also names VM.Audit where the
	// token does not hold it over every guest (judgePermissions) or a guest
	// list answered 403.
	Missing []string
	// Partial lists each role privilege held, but not on "/" with
	// propagation: coverage may be partial.
	Partial []string
	// Agent says AgentPrivilege is held on some path.
	Agent bool
}

// Clean reports whether the token holds nothing beyond the role.
func (r PrivilegeReport) Clean() bool { return len(r.Excess) == 0 }

const (
	maxPrivsPerPath = 256
	maxACLPathText  = 256
)

func validPrivName(s string) bool {
	return len(s) > 0 && len(s) <= 64 && allBytes(s, func(c byte) bool { return isAlnum(c) || c == '.' })
}

func validACLPath(s string) bool {
	return strings.HasPrefix(s, "/") && len(s) <= maxACLPathText &&
		allBytes(s, func(c byte) bool { return isAlnum(c) || strings.IndexByte("/-_.:@", c) >= 0 })
}

// decodePermissions decodes an /access/permissions answer into a report.
// A repeated key or one differing only in case from another at any level,
// a privilege or path outside its form, a value other than 0 or 1, or more
// than the caps refuses the whole answer (ErrPrivileges), so a later
// duplicate can't hide a privilege.
func decodePermissions(b []byte, allowAgent bool) (PrivilegeReport, error) {
	r, _, err := judgePermissions(b, allowAgent)
	return r, err
}

// guestAuditPrivilege is the privilege every guest list is filtered by.
const guestAuditPrivilege = "VM.Audit"

// judgePermissions is decodePermissions that also says whether the token
// holds VM.Audit over every guest: on "/vms" with propagation, or, where
// the answer does not list "/vms", on "/" with propagation. Proxmox does
// not answer 403 to a token without VM.Audit on a guest list: it answers
// 200 with the rows the token can't audit left out. A guest list read
// without whole VM.Audit is therefore never trusted (a missing or filtered
// list is unknown, never empty). Where "/vms" is listed it decides, so an
// ACL there that drops VM.Audit is not hidden by "/".
func judgePermissions(b []byte, allowAgent bool) (PrivilegeReport, bool, error) {
	if len(b) > maxPermsBytes {
		return PrivilegeReport{}, false, ErrPrivileges
	}
	top, err := strictObject(b, topFields)
	if err != nil {
		return PrivilegeReport{}, false, ErrPrivileges
	}
	data := top["data"]
	if len(data) == 0 || data[0] != '{' {
		return PrivilegeReport{}, false, ErrPrivileges
	}
	paths, err := strictObjectFold(data)
	if err != nil || len(paths) > maxPermPaths {
		return PrivilegeReport{}, false, ErrPrivileges
	}
	allowed := AllowedPrivileges
	if allowAgent {
		allowed = append(slices.Clone(AllowedPrivileges), AgentPrivilege)
	}
	held := map[string]bool{}
	rootProp := map[string]bool{}
	vmsListed, vmsAudit := false, false
	var r PrivilegeReport
	for path, raw := range paths {
		if !validACLPath(path) || len(raw) == 0 || raw[0] != '{' {
			return PrivilegeReport{}, false, ErrPrivileges
		}
		privs, err := strictObjectFold(raw)
		if err != nil || len(privs) > maxPrivsPerPath {
			return PrivilegeReport{}, false, ErrPrivileges
		}
		if path == "/vms" {
			vmsListed = true
		}
		for p, v := range privs {
			if !validPrivName(p) || string(v) != "0" && string(v) != "1" {
				return PrivilegeReport{}, false, ErrPrivileges
			}
			prop := string(v) == "1"
			if p == AgentPrivilege {
				r.Agent = true
			}
			if !slices.Contains(allowed, p) {
				r.Excess = append(r.Excess, PathPrivilege{Path: path, Privilege: p})
				continue
			}
			held[p] = true
			if path == "/" && prop {
				rootProp[p] = true
			}
			if path == "/vms" && prop && p == guestAuditPrivilege {
				vmsAudit = true
			}
		}
	}
	for _, p := range AllowedPrivileges {
		switch {
		case !held[p]:
			r.Missing = append(r.Missing, p)
		case !rootProp[p]:
			r.Partial = append(r.Partial, p)
		}
	}
	slices.SortFunc(r.Excess, func(a, b PathPrivilege) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Privilege, b.Privilege)
	})
	guests := vmsAudit || !vmsListed && rootProp[guestAuditPrivilege]
	return r, guests, nil
}

// withGuestAuditMissing returns r with VM.Audit named in Missing (and not
// in Partial): the guest lists need it whole, and the token does not hold
// it so, or the server refused a guest list.
func withGuestAuditMissing(r PrivilegeReport) PrivilegeReport {
	r.Partial = slices.DeleteFunc(slices.Clone(r.Partial), func(p string) bool { return p == guestAuditPrivilege })
	if len(r.Partial) == 0 {
		r.Partial = nil
	}
	if !slices.Contains(r.Missing, guestAuditPrivilege) {
		r.Missing = append(slices.Clone(r.Missing), guestAuditPrivilege)
		slices.Sort(r.Missing)
	}
	return r
}

// strictObjectFold decodes one object, refusing a repeated key and any two
// keys equal under case folding, so no member hides another.
func strictObjectFold(b []byte) (map[string]json.RawMessage, error) {
	m, err := strictObject(b, nil)
	if err != nil {
		return nil, err
	}
	folded := make(map[string]bool, len(m))
	for k := range m {
		f := strings.ToLower(k)
		if folded[f] {
			return nil, ErrResponse
		}
		folded[f] = true
	}
	return m, nil
}
