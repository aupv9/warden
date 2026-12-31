package metrics

import (
	"strings"
	"testing"
)

// Whatever a proxy reports, only Warden's own reasons become series, and a
// counter never goes down (Add panics on a negative value).
func TestDASTMetricsAreBounded(t *testing.T) {
	blocked := func(reason string) float64 {
		return Value("warden_dast_blocked_requests_total", map[string]string{"reason": reason})
	}
	scope, other, total := blocked("scope"), blocked("other"), Value("warden_dast_requests_total", nil)
	DASTTraffic(5, map[string]int64{"scope": 2, "https://shop.example.com/a": 3, "origin": -4}, 1)
	DASTTraffic(-9, nil, 1)
	if blocked("scope") != scope+2 || blocked("other") != other+3 || Value("warden_dast_requests_total", nil) != total+5 {
		t.Error(blocked("scope"), blocked("other"))
	}
	DASTHalted("max_requests")
	DASTHalted("shop.example.com")
	DASTScheduled(true)
	DASTStale(0)
	ScanFinished("dast", "partial", 1)
	if n := Value("warden_scans_total", map[string]string{"kind": "dast", "status": "partial"}); n != 1 {
		t.Error("kind dast isn't its own series", n)
	}
	mfs, err := Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if strings.Contains(mf.String(), "shop.example.com") {
			t.Error("a target became a label of", mf.GetName())
		}
	}
}
