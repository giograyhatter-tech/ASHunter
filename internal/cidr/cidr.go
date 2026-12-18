// Package cidr handles IPv4 prefixes: parsing, the nested (matryoshka) tree,
// a duplicate-free target space and a deterministic permutation.
package cidr

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Prefix is a normalized IPv4 prefix (host bits cleared).
type Prefix struct {
	Net  uint32
	Bits int
}

func mask(bits int) uint32 {
	if bits <= 0 {
		return 0
	}
	return ^uint32(0) << (32 - bits)
}

func IPStr(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", ip>>24, (ip>>16)&0xff, (ip>>8)&0xff, ip&0xff)
}

func ParseIP(s string) (uint32, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func (p Prefix) String() string { return fmt.Sprintf("%s/%d", IPStr(p.Net), p.Bits) }

// Dir is the folder name: 203.0.113.0_24
func (p Prefix) Dir() string { return fmt.Sprintf("%s_%d", IPStr(p.Net), p.Bits) }

func (p Prefix) First() uint32 { return p.Net }
func (p Prefix) Last() uint32  { return p.Net | ^mask(p.Bits) }
func (p Prefix) Size() uint64  { return uint64(1) << (32 - p.Bits) }

func (p Prefix) Contains(ip uint32) bool { return ip&mask(p.Bits) == p.Net }

// Covers reports whether p fully contains q.
func (p Prefix) Covers(q Prefix) bool { return p.Bits <= q.Bits && q.Net&mask(p.Bits) == p.Net }

// ParsePrefix accepts "a.b.c.d/n" or "a.b.c.d" (/32) and clears host bits.
func ParsePrefix(s string) (Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		ip, ok := ParseIP(s)
		if !ok {
			return Prefix{}, fmt.Errorf("invalid IP: %q", s)
		}
		return Prefix{ip, 32}, nil
	}
	pp, err := netip.ParsePrefix(s)
	if err != nil || !pp.Addr().Is4() {
		return Prefix{}, fmt.Errorf("invalid IPv4 prefix: %q", s)
	}
	pp = pp.Masked()
	b := pp.Addr().As4()
	return Prefix{binary.BigEndian.Uint32(b[:]), pp.Bits()}, nil
}

// RangeToPrefixes turns an a-b range into the minimal set of CIDRs.
func RangeToPrefixes(a, b uint32) []Prefix {
	var out []Prefix
	if a > b {
		a, b = b, a
	}
	cur := uint64(a)
	end := uint64(b)
	for cur <= end {
		bits := 32
		for bits > 0 {
			nb := bits - 1
			size := uint64(1) << (32 - nb)
			if cur%size != 0 || cur+size-1 > end {
				break
			}
			bits = nb
		}
		out = append(out, Prefix{uint32(cur), bits})
		cur += uint64(1) << (32 - bits)
	}
	return out
}

var tokRe = regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2}|\s*-\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})?`)

// Extract pulls every IPv4 prefix out of free text (CIDR, single IP or
// a-b range). Tolerates text pasted from web pages, CSV, etc.
func Extract(text string) (ps []Prefix, bad []string) {
	for _, m := range tokRe.FindAllString(text, -1) {
		if i := strings.Index(m, "-"); i > 0 {
			a, ok1 := ParseIP(m[:i])
			b, ok2 := ParseIP(m[i+1:])
			if !ok1 || !ok2 {
				bad = append(bad, m)
				continue
			}
			ps = append(ps, RangeToPrefixes(a, b)...)
			continue
		}
		p, err := ParsePrefix(m)
		if err != nil {
			bad = append(bad, m)
			continue
		}
		ps = append(ps, p)
	}
	return
}

// Sort orders by network and, for equal networks, the broadest first.
func Sort(ps []Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Net != ps[j].Net {
			return ps[i].Net < ps[j].Net
		}
		return ps[i].Bits < ps[j].Bits
	})
}

// Dedup sorts and removes exact duplicates.
func Dedup(ps []Prefix) []Prefix {
	cp := append([]Prefix(nil), ps...)
	Sort(cp)
	out := cp[:0]
	for i, p := range cp {
		if i > 0 && p == cp[i-1] {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Node is a matryoshka tree node: each prefix hangs from the smallest prefix
// that contains it.
type Node struct {
	P        Prefix
	Parent   *Node
	Children []*Node
}

// Tree builds the forest of nested prefixes. CIDRs can only be nested or
// disjoint, so a stack over the sorted list is enough.
func Tree(ps []Prefix) []*Node {
	ps = Dedup(ps)
	var roots []*Node
	var stack []*Node
	for _, p := range ps {
		n := &Node{P: p}
		for len(stack) > 0 && !stack[len(stack)-1].P.Covers(p) {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			roots = append(roots, n)
		} else {
			parent := stack[len(stack)-1]
			n.Parent = parent
			parent.Children = append(parent.Children, n)
		}
		stack = append(stack, n)
	}
	return roots
}

// Walk visits the tree depth-first, passing the relative folder path.
func Walk(nodes []*Node, fn func(n *Node, path []string)) {
	var rec func(ns []*Node, path []string)
	rec = func(ns []*Node, path []string) {
		for _, n := range ns {
			p := append(append([]string(nil), path...), n.P.Dir())
			fn(n, p)
			rec(n.Children, p)
		}
	}
	rec(nodes, nil)
}

// Roots returns only top-level prefixes (not contained in another).
func Roots(ps []Prefix) []Prefix {
	var out []Prefix
	for _, n := range Tree(ps) {
		out = append(out, n.P)
	}
	return out
}

// Space is the set of IPs to probe (union of roots, every IP once).
type Space struct {
	Roots []Prefix
	offs  []uint64
	N     uint64
}

func NewSpace(ps []Prefix) *Space {
	s := &Space{Roots: Roots(ps)}
	for _, r := range s.Roots {
		s.offs = append(s.offs, s.N)
		s.N += r.Size()
	}
	return s
}

// At returns the IP at position i (0..N-1).
func (s *Space) At(i uint64) uint32 {
	k := sort.Search(len(s.offs), func(j int) bool { return s.offs[j] > i }) - 1
	return s.Roots[k].Net + uint32(i-s.offs[k])
}

func (s *Space) Contains(ip uint32) bool {
	k := sort.Search(len(s.Roots), func(j int) bool { return s.Roots[j].Net > ip }) - 1
	return k >= 0 && s.Roots[k].Contains(ip)
}

// Blocks returns how many target IPs fall in each /24 (key ip>>8).
func (s *Space) Blocks() map[uint32]int {
	m := map[uint32]int{}
	for _, r := range s.Roots {
		if r.Bits >= 24 {
			m[r.Net>>8] += int(r.Size())
			continue
		}
		n := uint32(1) << (24 - r.Bits)
		for b := uint32(0); b < n; b++ {
			m[(r.Net>>8)+b] = 256
		}
	}
	return m
}

// Perm is a deterministic affine permutation of [0,N): i -> (A*i+B) mod N.
// It spreads load across blocks and allows resuming by storing just an index.
type Perm struct {
	N, A, B uint64
}

func gcd(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func NewPerm(n uint64, seed int64) Perm {
	if n <= 2 {
		return Perm{N: n, A: 1, B: 0}
	}
	r := rand.New(rand.NewSource(seed))
	var a uint64
	for {
		a = uint64(r.Int63n(int64(n-1))) + 1
		if gcd(a, n) == 1 && a != 1 {
			break
		}
		if n < 4 {
			a = 1
			break
		}
	}
	return Perm{N: n, A: a, B: uint64(r.Int63n(int64(n)))}
}

func (p Perm) At(i uint64) uint64 {
	if p.N <= 1 {
		return i
	}
	return (p.A*i + p.B) % p.N
}

// ParseASN accepts "AS12345", "as12345" or "12345".
func ParseASN(s string) (int, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimPrefix(s, "AS")
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || n > uint64(math.MaxInt) {
		return 0, fmt.Errorf("invalid ASN: %q", s)
	}
	return int(n), nil
}
