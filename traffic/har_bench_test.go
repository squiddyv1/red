package traffic

// Benchmarks for the HAR import/export paths. The survey's
// BenchmarkImportHAR200 opens a fresh store (and so a fresh MITM CA) inside its
// timed loop, which buries the import itself; these open every destination
// before the timer starts so a change to ImportHAR shows up on its own.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// benchHAR200 builds a 200-entry HAR document from a seeded store.
func benchHAR200(b *testing.B) []byte {
	b.Helper()
	seed := benchOpen(b)
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"User-Agent": {"nuclei/v3"}}, body: nil}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
		body: jsonBody(2 << 10)}
	for i := 0; i < 200; i++ {
		seed.recordViews(rq, rs, nil)
	}
	doc, _, err := seed.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		b.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	return raw
}

// BenchmarkImportHARBatch200 measures importing a 200-entry document into
// already-open stores: the per-entry commits this path used to make are the
// whole point, and one document is one burst.
func BenchmarkImportHARBatch200(b *testing.B) {
	raw := benchHAR200(b)
	dsts := make([]*Traffic, b.N)
	for i := range dsts {
		dsts[i] = benchOpen(b)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := dsts[i].ImportHAR(raw, HARImportOptions{})
		if err != nil {
			b.Fatal(err)
		}
		if res.Imported != 200 {
			b.Fatalf("imported %d entries, want 200", res.Imported)
		}
	}
}
