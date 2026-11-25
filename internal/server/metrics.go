package server

import (
	"fmt"
	"io"
	"runtime/metrics"
	"strings"
)

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// labelValue escapes a Prometheus label value.
func labelValue(s string) string { return labelEscaper.Replace(s) }

// WriteMetrics renders Atlas's metrics in Prometheus text format (version
// 0.0.4). There are no sources yet, so only that Atlas runs and its
// version, plus Go runtime metrics for leak checks (the goroutine and
// live-heap gauges and the GC cycle counter, each where this Go version has
// it, and the process's open file descriptors where the OS shows them).
// Metrics never describe the topology: counts and health only.
func WriteMetrics(w io.Writer, version string) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	help := func(name, typ, text string) { p("# HELP %s %s\n# TYPE %s %s\n", name, text, name, typ) }

	help("atlas_up", "gauge", "1 when Atlas is running.")
	p("atlas_up 1\n")
	help("atlas_build_info", "gauge", "Atlas version.")
	p("atlas_build_info{version=\"%s\"} 1\n", labelValue(version))

	writeRuntimeMetrics(w, runtimeMetrics)
	if n, ok := openFDs(); ok {
		help("atlas_process_open_fds", "gauge", "Open file descriptors of the Atlas process.")
		p("atlas_process_open_fds %d\n", n)
	}
}

// runtimeMetric is one Go runtime metric Atlas exports: its name, type
// and help, and the runtime/metrics sample it reads.
type runtimeMetric struct{ name, typ, help, sample string }

var runtimeMetrics = []runtimeMetric{
	{"atlas_go_goroutines", "gauge", "Goroutines that currently exist.", "/sched/goroutines:goroutines"},
	{"atlas_go_heap_objects_bytes", "gauge", "Bytes of live and not yet swept heap objects.", "/memory/classes/heap/objects:bytes"},
	{"atlas_go_gc_cycles_total", "counter", "Completed GC cycles.", "/gc/cycles/total:gc-cycles"},
}

// writeRuntimeMetrics writes each metric this Go version has. One it lacks
// (runtime/metrics answers KindBad for a name it does not know) is left
// out, as open file descriptors are where the OS does not show them: a
// missing series is noticed, while a flat 0 would read as "no growth" to a
// leak check.
func writeRuntimeMetrics(w io.Writer, ms []runtimeMetric) {
	samples := make([]metrics.Sample, len(ms))
	for i, m := range ms {
		samples[i].Name = m.sample
	}
	metrics.Read(samples)
	for i, m := range ms {
		if samples[i].Value.Kind() != metrics.KindUint64 {
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", m.name, m.help, m.name, m.typ, m.name, samples[i].Value.Uint64())
	}
}
