package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

func TestTreeHasNoDuplicates(t *testing.T) {
	dir := t.TempDir()
	w := &Writer{Base: dir}
	p24, _ := cidr.ParsePrefix("203.0.113.0/24")
	p25, _ := cidr.ParsePrefix("203.0.113.128/25")
	tree := cidr.Tree([]cidr.Prefix{p24, p25})
	ip := func(s string) uint32 { v, _ := cidr.ParseIP(s); return v }
	alive := []HostInfo{
		{IP: ip("203.0.113.5"), V: analyze.Verdict{State: analyze.Alive, Conf: "high"}},
		{IP: ip("203.0.113.130"), V: analyze.Verdict{State: analyze.Alive, Conf: "high"}},
	}
	if err := w.WriteTree(64500, tree, alive, nil, ScanInfo{RunID: 1, Status: "done"}); err != nil {
		t.Fatal(err)
	}
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(dir, "AS64500", rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := read("203.0.113.0_24/alives.txt"); got != "203.0.113.5\n" {
		t.Fatalf("/24 alives = %q", got)
	}
	if got := read("203.0.113.0_24/203.0.113.128_25/alives.txt"); got != "203.0.113.130\n" {
		t.Fatalf("/25 alives = %q", got)
	}
	if !strings.Contains(read("203.0.113.0_24/203.0.113.128_25/metadata.json"), `"parent": "203.0.113.0/24"`) {
		t.Fatal("metadata.json must reference its parent")
	}
	if _, err := os.Stat(filepath.Join(dir, "AS64500", "alives.txt")); err == nil {
		t.Fatal("no aggregated alives.txt at AS level")
	}

	// a prefix removed from the AS disappears from disk
	if err := w.WriteTree(64500, cidr.Tree([]cidr.Prefix{p24}), alive, nil, ScanInfo{RunID: 2, Status: "done"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "AS64500", "203.0.113.0_24", "203.0.113.128_25")); !os.IsNotExist(err) {
		t.Fatal("stale prefix folder must be pruned")
	}
}

func TestHostsInIPOrder(t *testing.T) {
	m := byIP[string]{"203.0.113.10": "b", "203.0.113.2": "a", "203.0.113.100": "c"}
	js, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"203.0.113.2":"a","203.0.113.10":"b","203.0.113.100":"c"}`
	if string(js) != want {
		t.Fatalf("got %s, want %s", js, want)
	}
}

func TestHostMetaAndFiles(t *testing.T) {
	ip, _ := cidr.ParseIP("203.0.113.7")
	now := time.Unix(1797640086, 0)
	h := &analyze.Host{IP: ip, Obs: map[string]probe.Obs{
		probe.ProbeICMP: {Probe: probe.ProbeICMP, State: "echo", TTL: 57, RTT: 12300 * time.Microsecond, TS: now},
		"tcp:443":       {Probe: "tcp:443", State: "open", TTL: 57, RTT: 13 * time.Millisecond, TS: now},
		"tcp:22":        {Probe: "tcp:22", State: "closed", TTL: 57, TS: now},
	}}
	m := HostMeta(HostInfo{IP: ip, H: h, FirstSeen: now.Unix()})
	if m.TTL != 57 || m.RTTms != 12.3 || !m.ICMP || len(m.Open) != 1 || m.Open[0] != 443 || len(m.Closed) != 1 || m.Closed[0] != 22 {
		t.Fatalf("got %+v", m)
	}
	// Through Tor (no TTL): no ttl or rtt, only the ports.
	tor := &analyze.Host{IP: ip, Obs: map[string]probe.Obs{
		"tcp:80":   {Probe: "tcp:80", State: "open", RTT: time.Second, Opts: probe.KindHTTP, TS: now},
		"tcp:5001": {Probe: "tcp:5001", State: "open", RTT: time.Second, Opts: probe.KindHTTP, TS: now},
		"tcp:8443": {Probe: "tcp:8443", State: "open", RTT: time.Second, Opts: probe.KindTLS, TS: now},
		"tcp:22":   {Probe: "tcp:22", State: "open", RTT: time.Second, TS: now},
	}}
	if m := HostMeta(HostInfo{IP: ip, H: tor}); m.TTL != 0 || m.RTTms != 0 || len(m.Open) != 4 ||
		fmt.Sprint(m.HTTP) != "[80 5001]" || fmt.Sprint(m.TLS) != "[8443]" {
		t.Fatalf("got %+v", m)
	}

	// alives.txt only where there are alive IPs.
	dir := t.TempDir()
	w := &Writer{Base: dir}
	p, _ := cidr.ParsePrefix("203.0.113.0/24")
	tree := cidr.Tree([]cidr.Prefix{p})
	if err := w.WriteTree(64500, tree, nil, nil, ScanInfo{}); err != nil {
		t.Fatal(err)
	}
	alives := filepath.Join(w.ASDir(64500), "203.0.113.0_24", "alives.txt")
	if _, err := os.Stat(alives); !os.IsNotExist(err) {
		t.Fatalf("alives.txt written with no alive IPs (%v)", err)
	}
	if err := w.WriteTree(64500, tree, []HostInfo{{IP: ip, H: h}}, nil, ScanInfo{}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(alives); err != nil || string(b) != "203.0.113.7\n" {
		t.Fatalf("alives.txt = %q, %v", b, err)
	}
	js, _ := os.ReadFile(filepath.Join(w.ASDir(64500), "203.0.113.0_24", "metadata.json"))
	if !strings.Contains(string(js), `"open": [443]`) || strings.Contains(string(js), "confidence") {
		t.Fatalf("metadata.json:\n%s", js)
	}
	if err := w.WriteTree(64500, tree, nil, nil, ScanInfo{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(alives); !os.IsNotExist(err) {
		t.Fatal("alives.txt kept after its last IP left")
	}
}
