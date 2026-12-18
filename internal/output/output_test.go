package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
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
