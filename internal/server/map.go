package server

import (
	"net/http"

	"github.com/UnixDaemon12/atlas/internal/mapdemo"
)

// mapData is the Map page's data: the offline example when it was asked
// for, else the graph's things and links.
type mapData struct {
	Example *mapdemo.Preview
	Graph   graphData
}

func (s *Server) mapPage(w http.ResponseWriter, r *http.Request, v viewer) {
	p := page{Title: "Map", Nav: "map", CSRF: v.sess.CSRF}
	code := http.StatusOK
	d := mapData{}
	if r.URL.RawQuery == "preview=example" {
		sample, err := mapdemo.Example()
		if err != nil {
			p.Error = "The offline example is unavailable."
			code = http.StatusServiceUnavailable
		} else {
			d.Example = &sample
		}
	} else {
		d.Graph = s.graphPageData(true)
	}
	p.Data = d
	s.render(w, r, "map", code, p)
}

// mapExampleSVG downloads the offline example as a share-safe SVG. A
// missing mode means share-safe; private is refused, never downgraded; any
// other or repeated mode is refused. Other parameters are ignored. Nothing is cached (no-store is on every response).
func (s *Server) mapExampleSVG(w http.ResponseWriter, r *http.Request, _ viewer) {
	modes, present := r.URL.Query()["mode"]
	switch {
	case !present:
	case len(modes) != 1:
		http.Error(w, "Unknown export request.", http.StatusBadRequest)
		return
	case modes[0] == "share-safe":
	case modes[0] == "private":
		http.Error(w, "Private export is not available for the offline example.", http.StatusForbidden)
		return
	default:
		http.Error(w, "Unknown export request.", http.StatusBadRequest)
		return
	}
	sample, err := mapdemo.Example()
	if err != nil {
		http.Error(w, "The offline example is unavailable.", http.StatusServiceUnavailable)
		return
	}
	b, err := sample.ExportSVG()
	if err != nil {
		http.Error(w, "The export is unavailable.", http.StatusServiceUnavailable)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("Content-Disposition", `attachment; filename="map-goblin-example-share-safe.svg"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}
