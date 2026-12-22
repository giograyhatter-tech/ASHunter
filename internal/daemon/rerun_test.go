package daemon

import (
	"fmt"
	"testing"
)

func TestWithOptions(t *testing.T) {
	now := Params{Prefixes: []string{"192.0.2.0/24"}, Seed: 7, PermA: 3, PermB: 5, Ports: []uint16{9},
		Rate: 2000, Wait: "2s", Timeout: "3s", Threads: 200, Passes: 1, Egress: "auto", FWRatio: 0.95, FWMin: 64,
		EgressCheck: "15s", ProxyRate: 200, ProxyThreads: 512, ProxyTimeout: "10s"}
	old := Params{Prefixes: []string{"198.51.100.0/24"}, Seed: 1, PermA: 1, PermB: 1, Ports: []uint16{80, 443, 3389},
		Canary: 31000, Rate: 500, Wait: "1s", Timeout: "5s", Threads: 100, Passes: 2, Egress: "tor", FWRatio: 0.9, FWMin: 32,
		EgressKey: "locked"}
	q := withOptions(now, old)
	if fmt.Sprint(q.Prefixes) != "[192.0.2.0/24]" || q.Seed != 7 || q.PermA != 3 || q.PermB != 5 || q.EgressKey != "" {
		t.Fatalf("prefixes and order must be those of now: %+v", q)
	}
	if fmt.Sprint(q.Ports) != "[80 443 3389]" || q.Canary != 31000 || q.Rate != 500 || q.Timeout != "5s" ||
		q.Passes != 2 || q.Egress != "tor" || q.FWMin != 32 {
		t.Fatalf("options must be those of the old scan: %+v", q)
	}
	// The old scan predates the proxy options: those of now.
	if q.ProxyThreads != 512 || q.ProxyRate != 200 || q.ProxyTimeout != "10s" || q.EgressCheck != "15s" {
		t.Fatalf("missing options must be those of now: %+v", q)
	}
}
