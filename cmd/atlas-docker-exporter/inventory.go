package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/UnixDaemon12/atlas/internal/docker"
)

// inventory builds the exporter's v2 document (A2 design 8.2.5): the
// engine read through the same v2 decoders Atlas uses, plus, when the
// host's sysfs is mounted read-only (ATLAS_EXPORTER_HOST_SYS), its
// universally administered interface MACs and its DMI product UUID. The
// SMBIOS value is guest-read: Atlas keeps it as supporting evidence only,
// never as a claim.
type inventory struct {
	src     inventoryReader
	hostSys string
	lg      *logger
}

const (
	// maxSysEntries caps the interfaces read from sysfs.
	maxSysEntries = 256
	// maxSysFile caps one sysfs value read.
	maxSysFile = 64
)

func (v *inventory) load(ctx context.Context) ([]byte, error) {
	o, st, err := v.src.ReadV2(ctx)
	if err != nil {
		v.lg.errorf("docker inventory failed: %v", err)
		return nil, errList
	}
	o.Source = docker.SourceExporter
	if v.hostSys != "" {
		macs, err := hostMACs(v.hostSys)
		if err != nil {
			o.Gaps = append(o.Gaps, docker.Gap{What: docker.GapHostMACs, Reason: docker.GapFailed})
		} else {
			o.Caps.HostMACs, o.Engine.HostMACs = true, macs
		}
		if b, err := readSysFile(filepath.Join(v.hostSys, "class", "dmi", "id", "product_uuid")); err == nil {
			if u, ok := docker.NormSMBIOS(strings.TrimSpace(string(b))); ok {
				o.SMBIOS = u
			}
		}
	}
	b, err := docker.EncodeExportV2(o, st)
	if err != nil {
		v.lg.errorf("docker inventory refused: %v", err)
		return nil, errList
	}
	return b, nil
}

// hostMACs reads <root>/class/net/*/address through the same filter as
// the SSH #mac section.
func hostMACs(root string) ([]string, error) {
	dir := filepath.Join(root, "class", "net")
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) > maxSysEntries {
		return nil, errList
	}
	var all []byte
	for _, e := range ents {
		b, err := readSysFile(filepath.Join(dir, e.Name(), "address"))
		if err != nil {
			continue // an interface gone since the listing
		}
		all = append(all, strings.TrimSpace(string(b))...)
		all = append(all, '\n')
	}
	return docker.ParseHostMACs(all)
}

// readSysFile reads one small regular file without blocking.
func readSysFile(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed sysfs path under the configured root
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errList
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSysFile+1))
	if err != nil || len(b) > maxSysFile {
		return nil, errList
	}
	return b, nil
}
