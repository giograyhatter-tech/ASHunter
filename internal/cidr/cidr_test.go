package cidr

import "testing"

func mustP(t *testing.T, s string) Prefix {
	t.Helper()
	p, err := ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseNormalizes(t *testing.T) {
	p := mustP(t, "203.0.113.77/24")
	if p.String() != "203.0.113.0/24" || p.Dir() != "203.0.113.0_24" {
		t.Fatalf("got %s / %s", p, p.Dir())
	}
	if _, err := ParsePrefix("2001:db8::/32"); err == nil {
		t.Fatal("IPv6 must be rejected")
	}
}

func TestTreeNesting(t *testing.T) {
	ps := []Prefix{
		mustP(t, "203.0.113.128/25"),
		mustP(t, "198.51.100.0/24"),
		mustP(t, "203.0.113.0/24"),
		mustP(t, "203.0.113.0/24"), // duplicate
		mustP(t, "203.0.113.192/26"),
	}
	roots := Tree(ps)
	if len(roots) != 2 {
		t.Fatalf("want 2 roots, got %d", len(roots))
	}
	r := roots[1]
	if r.P.String() != "203.0.113.0/24" || len(r.Children) != 1 {
		t.Fatalf("bad root %s with %d children", r.P, len(r.Children))
	}
	c := r.Children[0]
	if c.P.String() != "203.0.113.128/25" || len(c.Children) != 1 || c.Children[0].P.String() != "203.0.113.192/26" {
		t.Fatalf("bad nesting under %s", c.P)
	}
	var paths []string
	Walk(roots, func(n *Node, path []string) { paths = append(paths, n.P.Dir()) })
	if len(paths) != 4 {
		t.Fatalf("walk visited %d nodes", len(paths))
	}
}

func TestSpaceCountsEachIPOnce(t *testing.T) {
	s := NewSpace([]Prefix{mustP(t, "203.0.113.0/24"), mustP(t, "203.0.113.128/25"), mustP(t, "198.51.100.0/30")})
	if s.N != 260 {
		t.Fatalf("want 260 IPs, got %d", s.N)
	}
	ip, _ := ParseIP("203.0.113.200")
	if !s.Contains(ip) {
		t.Fatal("must contain 203.0.113.200")
	}
	out, _ := ParseIP("203.0.114.1")
	if s.Contains(out) {
		t.Fatal("must not contain 203.0.114.1")
	}
}

func TestPermIsBijection(t *testing.T) {
	for _, n := range []uint64{1, 2, 3, 7, 256, 1000, 4096} {
		p := NewPerm(n, 42)
		seen := make(map[uint64]bool, n)
		for i := uint64(0); i < n; i++ {
			v := p.At(i)
			if v >= n || seen[v] {
				t.Fatalf("n=%d: not a permutation at %d", n, i)
			}
			seen[v] = true
		}
	}
}

func TestRangeAndExtract(t *testing.T) {
	a, _ := ParseIP("192.0.2.0")
	b, _ := ParseIP("192.0.2.9")
	got := RangeToPrefixes(a, b)
	if len(got) != 2 || got[0].String() != "192.0.2.0/29" || got[1].String() != "192.0.2.8/31" {
		t.Fatalf("got %v", got)
	}
	ps, _ := Extract("Prefix 203.0.113.0/24 ✓\nhost 198.51.100.7, range 192.0.2.0 - 192.0.2.3")
	if len(ps) != 3 {
		t.Fatalf("want 3 prefixes, got %v", ps)
	}
}

func TestParseASN(t *testing.T) {
	for _, s := range []string{"AS64500", "as64500", "64500"} {
		if n, err := ParseASN(s); err != nil || n != 64500 {
			t.Fatalf("%s: %d %v", s, n, err)
		}
	}
	if _, err := ParseASN("ASX"); err == nil {
		t.Fatal("ASX must fail")
	}
}
