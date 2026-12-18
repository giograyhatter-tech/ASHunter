// Package cidr gestiona prefijos IPv4: parseo, árbol anidado (matrioska),
// espacio de objetivos sin duplicados y permutación determinista.
package cidr

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Prefix es un prefijo IPv4 normalizado (bits de host a cero).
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

// Dir es el nombre de carpeta: 203.0.113.0_24
func (p Prefix) Dir() string { return fmt.Sprintf("%s_%d", IPStr(p.Net), p.Bits) }

func (p Prefix) First() uint32 { return p.Net }
func (p Prefix) Last() uint32  { return p.Net | ^mask(p.Bits) }
func (p Prefix) Size() uint64  { return uint64(1) << (32 - p.Bits) }

func (p Prefix) Contains(ip uint32) bool { return ip&mask(p.Bits) == p.Net }

// Covers indica si p contiene completamente a q.
func (p Prefix) Covers(q Prefix) bool { return p.Bits <= q.Bits && q.Net&mask(p.Bits) == p.Net }

// ParsePrefix acepta "a.b.c.d/n" o "a.b.c.d" (/32). Normaliza bits de host.
func ParsePrefix(s string) (Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		ip, ok := ParseIP(s)
		if !ok {
			return Prefix{}, fmt.Errorf("IP no válida: %q", s)
		}
		return Prefix{ip, 32}, nil
	}
	pp, err := netip.ParsePrefix(s)
	if err != nil || !pp.Addr().Is4() {
		return Prefix{}, fmt.Errorf("prefijo IPv4 no válido: %q", s)
	}
	pp = pp.Masked()
	b := pp.Addr().As4()
	return Prefix{binary.BigEndian.Uint32(b[:]), pp.Bits()}, nil
}

// RangeToPrefixes convierte un rango a-b en el mínimo conjunto de CIDRs.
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

// Extract saca todos los prefijos IPv4 de un texto libre (CIDR, IP suelta o
// rango a-b). Tolera texto pegado de webs, CSV, etc.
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

// Sort ordena por red ascendente y, a igual red, el más general primero.
func Sort(ps []Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Net != ps[j].Net {
			return ps[i].Net < ps[j].Net
		}
		return ps[i].Bits < ps[j].Bits
	})
}

// Dedup ordena y elimina duplicados exactos.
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

// Node es un nodo del árbol matrioska: cada prefijo cuelga del menor prefijo
// que lo contiene.
type Node struct {
	P        Prefix
	Parent   *Node
	Children []*Node
}

// Tree construye el bosque de prefijos anidados. Los CIDR solo pueden estar
// anidados o ser disjuntos, así que una pila sobre la lista ordenada basta.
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

// Walk recorre el árbol en profundidad pasando la ruta relativa de carpetas.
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

// Roots devuelve solo los prefijos raíz (no contenidos en otro).
func Roots(ps []Prefix) []Prefix {
	var out []Prefix
	for _, n := range Tree(ps) {
		out = append(out, n.P)
	}
	return out
}

// Space es el conjunto de IPs a sondear (unión de raíces, cada IP una vez).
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

// At devuelve la IP en la posición i (0..N-1).
func (s *Space) At(i uint64) uint32 {
	k := sort.Search(len(s.offs), func(j int) bool { return s.offs[j] > i }) - 1
	return s.Roots[k].Net + uint32(i-s.offs[k])
}

func (s *Space) Contains(ip uint32) bool {
	k := sort.Search(len(s.Roots), func(j int) bool { return s.Roots[j].Net > ip }) - 1
	return k >= 0 && s.Roots[k].Contains(ip)
}

// Blocks devuelve cuántas IPs objetivo hay en cada /24 (clave ip>>8).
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

// Perm es una permutación afín determinista de [0,N): i -> (A*i+B) mod N.
// Reparte la carga entre bloques y permite reanudar guardando solo el índice.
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

// ParseASN acepta "AS12345", "as12345" o "12345".
func ParseASN(s string) (int, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimPrefix(s, "AS")
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 4294967295 {
		return 0, fmt.Errorf("ASN no válido: %q", s)
	}
	return n, nil
}
