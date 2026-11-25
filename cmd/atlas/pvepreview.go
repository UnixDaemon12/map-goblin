package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/UnixDaemon12/atlas/internal/mapdemo"
	"github.com/UnixDaemon12/atlas/internal/proxmox"
	"github.com/UnixDaemon12/atlas/internal/redact"
)

type intList []int

func (l *intList) String() string { return fmt.Sprint(*l) }
func (l *intList) Set(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil || n < 100 || n > 999_999_999 {
		return fmt.Errorf("not a VM number")
	}
	*l = append(*l, n)
	return nil
}

// runPVEPreview makes one read-only QEMU read of the approved node and prints
// the preview. The alias legend (alias -> VM number and name) is printed
// locally for verification only; it never enters the preview or an export.
func runPVEPreview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pve-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("url", "", "Proxmox API base, https://host:8006")
	node := fs.String("node", "", "the approved node name")
	tokenFile := fs.String("token-file", "", "file with user@realm!tokenid=secret (owner-only)")
	fp := fs.String("fingerprint", "", "SHA-256 of the node's TLS certificate (hex)")
	serviceOn := fs.Int("service-on", 0, "VM number the declared service depends on (required; one of the --guest numbers)")
	var guests intList
	fs.Var(&guests, "guest", "a selected VM number (repeat)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	// The selection is local: refuse a bad one before the token file is read
	// or any request is made.
	sel := mapdemo.Selection{VMIDs: guests, ServiceOn: *serviceOn}
	if sel.Check() != nil {
		fmt.Fprintln(stderr, invalidSelection)
		return 2
	}
	c, err := proxmox.NewClient(proxmox.Config{BaseURL: *base, Node: *node, TokenFile: *tokenFile, Fingerprint: *fp})
	if err != nil {
		fmt.Fprintln(stderr, "atlas pve-preview:", redact.Text(err.Error()))
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	obs, err := c.ReadQEMU(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "atlas pve-preview:", redact.Text(err.Error()))
		return 1
	}
	p, err := mapdemo.FromObservation(obs, sel, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, invalidSelection)
		return 2
	}
	printPreview(stdout, p, obs, guests)
	// Least privilege check: the read needs VM.Audit on the selected guests
	// only. VM.Audit on any other guest makes the read list that guest too,
	// so it counts as extra. A selected guest without VM.Audit is reported on
	// its own line: the read will not list it. Atlas warns about anything
	// more; it never uses it.
	extra, missing, err := c.ExcessPrivileges(ctx, guests)
	if err != nil {
		fmt.Fprintln(stdout, "Token check: could not read the token's own permissions; its scope is unverified.")
		return 0
	}
	if len(extra) == 0 && len(missing) == 0 {
		fmt.Fprintln(stdout, "Token check: VM.Audit on the selected guests only, as narrow as Atlas needs.")
		return 0
	}
	if len(missing) > 0 {
		noun, them := "guests", "them"
		if len(missing) == 1 {
			noun, them = "guest", "it"
		}
		fmt.Fprintf(stdout, "Token check: WARNING, the token lacks VM.Audit on %d selected %s; the read will not list %s:\n", len(missing), noun, them)
		for _, id := range missing {
			fmt.Fprintf(stdout, "  /vms/%d VM.Audit missing\n", id)
		}
	}
	if len(extra) > 0 {
		fmt.Fprintf(stdout, "Token check: WARNING, the token can do more than Atlas needs (%d extra):\n", len(extra))
		for _, e := range extra {
			fmt.Fprintln(stdout, "  "+e)
		}
	}
	fmt.Fprintln(stdout, "  Give it a role with only VM.Audit, on the selected /vms/<id> paths.")
	return 0
}

const invalidSelection = "atlas pve-preview: invalid selection (at least one --guest, each once; --service-on is required and must be one of them)"

func printPreview(w io.Writer, p mapdemo.Preview, obs proxmox.Observation, guests []int) {
	fmt.Fprintf(w, "%s at %s. Recovery: %s.\n", p.Source, obs.At.UTC().Format(time.RFC3339), p.Recovery)
	for _, n := range p.Nodes {
		fmt.Fprintf(w, "%s\n", n.Alias)
		for _, g := range n.Guests {
			state := "process " + g.Process
			if g.Template {
				state = "template (not a runnable guest)"
			}
			if g.Lock != "" {
				state += ", locked (" + g.Lock + ")"
			}
			fmt.Fprintf(w, "  %s: %s\n", g.Alias, state)
		}
	}
	for _, g := range p.Unplaced {
		fmt.Fprintf(w, "  %s: selected but not listed, placement unknown\n", g.Alias)
	}
	fmt.Fprintln(w, "Links:")
	for _, l := range p.Links {
		fmt.Fprintf(w, "  %s %s %s [%s]\n", l.From, l.Rel, l.To, l.Basis)
	}
	fmt.Fprintf(w, "Modeled stop of %s (nothing is stopped):\n", p.Target)
	for _, e := range p.Effects {
		line := "  " + e.Alias + ": " + e.Effect
		if e.Via != "" {
			line += " via " + e.Via
		}
		if e.Uncertain {
			line += " (uncertain"
			if e.Why != "" {
				line += ": " + e.Why
			}
			line += ")"
		}
		fmt.Fprintln(w, line)
	}
	for _, g := range p.Gaps {
		fmt.Fprintln(w, "Coverage:", g)
	}
	// Legend: private, local only. Aliases follow sorted VM numbers.
	sorted := append([]int(nil), guests...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	fmt.Fprintln(w, "Legend (private, this terminal only):")
	fmt.Fprintf(w, "  Node 1 = %s\n", obs.Node)
	for i, id := range sorted {
		name := "(not listed)"
		if g, ok := obs.Guest(id); ok {
			name = g.Name
			if name == "" {
				name = "(no safe name)"
			}
		}
		fmt.Fprintf(w, "  VM %d = %d %s\n", i+1, id, strings.TrimSpace(name))
	}
}
