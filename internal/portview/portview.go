// Package portview joins one site's port matrix with its port-neighbor link
// evidence into a single alias-only view, keeping verified and inferred links
// visibly apart. Pure and offline: no controller, credential or transport.
//
// A link is "verified" only when linkevidence confirms it from fresh,
// reciprocal, same-site claims under complete coverage AND both ports read up
// in the matrix. Everything else (one-sided, stale, future, undated,
// conflicting, partial coverage, or a port not reading up) is "inferred",
// with the reason kept. Nothing here infers a link from a controller's
// parent-device field.
package portview

import (
	"errors"
	"slices"

	"github.com/UnixDaemon12/atlas/internal/linkevidence"
	"github.com/UnixDaemon12/atlas/internal/portmatrix"
)

// Basis names.
const (
	Verified = "verified"
	Inferred = "inferred"
)

// ReasonPortNotUp marks a confirmed pair whose ports don't both read up.
const ReasonPortNotUp = "port-not-up"

// ErrInput is a mismatched or malformed pair of inputs. No view is returned.
var ErrInput = errors.New("port view: inputs do not describe the same site inventory")

// Neighbor is one link from a port, by alias.
type Neighbor struct {
	Switch uint16 `json:"switch"`
	Port   uint16 `json:"port"`
	Basis  string `json:"basis"`
	Reason string `json:"reason,omitempty"`
}

// Port is one matrix cell plus its links.
type Port struct {
	portmatrix.Port
	Links []Neighbor `json:"links"`
}

// Switch is one switch row.
type Switch struct {
	Alias uint16 `json:"switch"`
	Ports []Port `json:"ports"`
}

// View is the joined result. Both coverages are kept: the matrix's (port
// state) and the evidence's (links).
type View struct {
	PortCoverage portmatrix.Coverage   `json:"port_coverage"`
	LinkCoverage linkevidence.Coverage `json:"link_coverage"`
	Switches     []Switch              `json:"switches"`
}

// Project builds the view for target. ports and links must describe the same
// authorized site: the same switches, and every link endpoint a known port.
// Every input length is checked before either input is walked or copied:
// the link snapshot against linkevidence's budget (linkevidence.ErrBudget),
// the port snapshot against lim (portmatrix.ErrBounds), and the link
// inventory against the port count (ErrInput). The caller still bounds the
// bytes it decodes into these inputs.
func Project(target linkevidence.Scope, ports portmatrix.Snapshot, links *linkevidence.Snapshot,
	clock portmatrix.Clock, lim portmatrix.Limits) (View, error) {
	mScope := portmatrix.Scope{Namespace: target.Source.String(), Site: target.Site}
	if ports.Scope != mScope || links == nil || links.Scope != target {
		return View{}, ErrInput
	}
	// Check budgets before walking or allocating over the inputs.
	if err := linkevidence.Fits(links); err != nil {
		return View{}, err
	}
	if err := portmatrix.Fits(&ports, lim); err != nil {
		return View{}, err
	}
	total := 0
	for _, s := range ports.Inventory {
		total += len(s.Ports)
	}
	// Distinct link endpoints are a subset of the known ports.
	if len(links.Inventory) > total {
		return View{}, ErrInput
	}
	known := make(map[string]map[uint16]bool, len(ports.Inventory))
	for _, s := range ports.Inventory {
		if known[s.Key] != nil {
			return View{}, ErrInput
		}
		set := make(map[uint16]bool, len(s.Ports))
		for _, p := range s.Ports {
			set[p] = true
		}
		known[s.Key] = set
	}
	devices := make(map[string]bool, len(ports.Inventory))
	for _, e := range links.Inventory {
		if !known[e.Device][e.Port] {
			return View{}, ErrInput
		}
		devices[e.Device] = true
	}
	// Aliases in both projections are 1..N over switch keys sorted bytewise,
	// so they correspond only when the switch sets are identical.
	if len(links.Inventory) > 0 && len(devices) != len(known) {
		return View{}, ErrInput
	}

	m, err := portmatrix.Project(mScope, []portmatrix.Snapshot{ports}, clock, lim)
	if err != nil {
		return View{}, err
	}
	ev, err := linkevidence.Project(target, links, linkevidence.Clock{Now: clock.Now, MaxAge: clock.MaxAge})
	if err != nil {
		return View{}, err
	}

	out := View{PortCoverage: m.Coverage, LinkCoverage: ev.Coverage, Switches: make([]Switch, len(m.Switches))}
	cell := map[[2]uint16]*Port{}
	for i, row := range m.Switches {
		out.Switches[i] = Switch{Alias: row.Alias, Ports: make([]Port, len(row.Ports))}
		for j, p := range row.Ports {
			out.Switches[i].Ports[j] = Port{Port: p, Links: []Neighbor{}}
			cell[[2]uint16{row.Alias, p.Ordinal}] = &out.Switches[i].Ports[j]
		}
	}
	for _, l := range ev.Links {
		a, b := cell[[2]uint16{l.A.Device, l.A.Port}], cell[[2]uint16{l.B.Device, l.B.Port}]
		if a == nil || b == nil {
			return View{}, ErrInput
		}
		basis, reason := Inferred, string(l.Reason)
		if l.State == linkevidence.Confirmed {
			if a.Link == portmatrix.Up && b.Link == portmatrix.Up {
				basis, reason = Verified, ""
			} else {
				reason = ReasonPortNotUp
			}
		}
		a.Links = append(a.Links, Neighbor{Switch: l.B.Device, Port: l.B.Port, Basis: basis, Reason: reason})
		b.Links = append(b.Links, Neighbor{Switch: l.A.Device, Port: l.A.Port, Basis: basis, Reason: reason})
	}
	for i := range out.Switches {
		for j := range out.Switches[i].Ports {
			slices.SortFunc(out.Switches[i].Ports[j].Links, func(x, y Neighbor) int {
				if x.Switch != y.Switch {
					return int(x.Switch) - int(y.Switch)
				}
				return int(x.Port) - int(y.Port)
			})
		}
	}
	return out, nil
}
