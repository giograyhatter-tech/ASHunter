// Package output writes the results tree to disk:
//
//	<base>/AS64500/changes.log, _history/
//	<base>/AS64500/<prefix>/alives.txt + metadata.json   (nested: matryoshka)
//
// Writes are atomic (temp file + rename) and only files whose content changes
// are touched, so they can be read at any time. Every IP appears in exactly
// one alives.txt: the one of the most specific prefix that contains it.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

type Writer struct{ Base string }

// HostInfo bundles the verdict, observations and dates of one IP.
type HostInfo struct {
	IP        uint32
	V         analyze.Verdict
	H         *analyze.Host
	FirstSeen int64
}

type ScanInfo struct {
	RunID   int64
	Status  string // running | done | interrupted
	Egress  string
	Reduced bool
	Started time.Time
	Updated time.Time
}

func (w *Writer) ASDir(asn int) string { return filepath.Join(w.Base, fmt.Sprintf("AS%d", asn)) }

var prefixDirRe = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}_\d{1,2}$`)

// WriteFile writes atomically and only when the content changes.
func WriteFile(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ipList(hs []HostInfo) []byte {
	var b bytes.Buffer
	for _, h := range hs {
		b.WriteString(cidr.IPStr(h.IP))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// within returns the (IP-sorted) sub-slice contained in the prefix.
func within(hs []HostInfo, p cidr.Prefix) []HostInfo {
	lo := sort.Search(len(hs), func(i int) bool { return hs[i].IP >= p.First() })
	hi := sort.Search(len(hs), func(i int) bool { return hs[i].IP > p.Last() })
	return hs[lo:hi]
}

// own returns the node IPs that fall in NO child: every IP appears
// in a single alives.txt, the one of the most specific prefix.
func own(hs []HostInfo, n *cidr.Node) []HostInfo {
	in := within(hs, n.P)
	if len(n.Children) == 0 {
		return in
	}
	var out []HostInfo
	for _, h := range in {
		covered := false
		for _, c := range n.Children {
			if c.P.Contains(h.IP) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, h)
		}
	}
	return out
}

// PrefixTree renders the tree as text, indented by level.
func PrefixTree(tree []*cidr.Node, label func(cidr.Prefix) string) string {
	var b strings.Builder
	cidr.Walk(tree, func(n *cidr.Node, path []string) {
		b.WriteString(strings.Repeat("  ", len(path)-1))
		b.WriteString(n.P.String())
		if label != nil {
			if l := label(n.P); l != "" {
				b.WriteString("  " + l)
			}
		}
		b.WriteByte('\n')
	})
	return b.String()
}

// WriteTree writes metadata.json in every prefix folder, and alives.txt in
// those with alive IPs.
// No duplicates: each IP only lives in its most specific folder.
func (w *Writer) WriteTree(asn int, tree []*cidr.Node, alive, filtered []HostInfo, scan ScanInfo) error {
	asDir := w.ASDir(asn)
	if err := os.MkdirAll(asDir, 0o755); err != nil {
		return err
	}
	expected := map[string]bool{}
	var firstErr error
	cidr.Walk(tree, func(n *cidr.Node, path []string) {
		rel := filepath.Join(path...)
		expected[filepath.ToSlash(rel)] = true
		dir := filepath.Join(asDir, rel)
		a := own(alive, n)
		f := own(filtered, n)
		// alives.txt exists only where there are alive IPs: an empty or
		// unscanned prefix has none, so every alives.txt found has IPs.
		if len(a) > 0 {
			if err := WriteFile(filepath.Join(dir, "alives.txt"), ipList(a)); err != nil && firstErr == nil {
				firstErr = err
			}
		} else if err := os.Remove(filepath.Join(dir, "alives.txt")); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
		js := metaJSON(buildMeta(asn, n, a, f, scan))
		if err := WriteFile(filepath.Join(dir, "metadata.json"), append(js, '\n')); err != nil && firstErr == nil {
			firstErr = err
		}
	})
	if firstErr != nil {
		return firstErr
	}
	return pruneStale(asDir, expected)
}

// intList matches a JSON array of integers spread over several lines.
var intList = regexp.MustCompile(`\[\s*(-?\d+(?:,\s*-?\d+)*)\s*\]`)

// metaJSON indents metadata.json but keeps lists of ports on one line.
func metaJSON(m prefixMeta) []byte {
	js, _ := json.MarshalIndent(m, "", "  ")
	return intList.ReplaceAllFunc(js, func(b []byte) []byte {
		nums := strings.Fields(strings.NewReplacer("[", " ", "]", " ", ",", " ").Replace(string(b)))
		return []byte("[" + strings.Join(nums, ", ") + "]")
	})
}

// pruneStale removes prefix folders that no longer belong to the AS. It only
// touches folders named like a prefix (a.b.c.d_n); never _history or others.
func pruneStale(asDir string, expected map[string]bool) error {
	return filepath.WalkDir(asDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == asDir {
			return nil
		}
		if !prefixDirRe.MatchString(d.Name()) {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(asDir, path)
		if !expected[filepath.ToSlash(rel)] {
			os.RemoveAll(path)
			return filepath.SkipDir
		}
		return nil
	})
}

// hostMeta is what was measured on an alive IP. TTL and RTT come only from
// raw packets on a direct route: through Tor or a proxy the TCP session ends
// at the gateway or the exit, so neither exists there.
type hostMeta struct {
	TTL       int     `json:"ttl,omitempty"`
	RTTms     float64 `json:"rtt_ms,omitempty"`
	ICMP      bool    `json:"icmp,omitempty"`
	Open      []int   `json:"open,omitempty"`
	Closed    []int   `json:"closed,omitempty"`
	HTTP      []int   `json:"http,omitempty"` // open ports that answered HTTP (through the Tor gateway)
	TLS       []int   `json:"tls,omitempty"`  // open ports that answered TLS (through the Tor gateway)
	FirstSeen string  `json:"first_seen,omitempty"`
	LastSeen  string  `json:"last_seen,omitempty"`
}

type scanMeta struct {
	RunID   int64  `json:"run_id"`
	Status  string `json:"status"`
	Egress  string `json:"egress"`
	Reduced bool   `json:"reduced_mode"`
	Started string `json:"started"`
	Updated string `json:"updated"`
}

type prefixMeta struct {
	Prefix   string         `json:"prefix"`
	ASN      string         `json:"asn"`
	Parent   string         `json:"parent,omitempty"`
	Children []string       `json:"children,omitempty"`
	Scan     scanMeta       `json:"scan"`
	TotalIPs uint64         `json:"total_ips"`
	Alive    int            `json:"alive"`
	Filtered int            `json:"filtered"`
	Hosts    byIP[hostMeta] `json:"hosts"`
	FWHosts  byIP[string]   `json:"filtered_hosts,omitempty"`
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// HostMeta builds the metadata of an alive IP.
func HostMeta(h HostInfo) hostMeta {
	var m hostMeta
	if h.FirstSeen > 0 {
		m.FirstSeen = ts(time.Unix(h.FirstSeen, 0))
	}
	if h.H == nil {
		return m
	}
	var last time.Time
	var rtt time.Duration
	for name, o := range h.H.Obs {
		if o.TS.After(last) {
			last = o.TS
		}
		if name == probe.ProbeICMP {
			m.ICMP = true
		}
		// TTL != 0 means a raw reply: its TTL and RTT are the host's.
		if o.TTL == 0 || name == probe.ProbeCanary || name == probe.ProbeUnreach {
			continue
		}
		if m.TTL == 0 || name == probe.ProbeICMP {
			m.TTL = int(o.TTL)
		}
		if o.RTT > 0 && (rtt == 0 || o.RTT < rtt) {
			rtt = o.RTT
		}
	}
	if rtt > 0 {
		m.RTTms = float64(rtt.Microseconds()) / 1000
	}
	m.LastSeen = ts(last)
	// Ports, unless the canary showed that something answers on any port.
	if c, ok := h.H.Obs[probe.ProbeCanary]; !ok || c.State != "open" {
		for name, o := range h.H.Obs {
			if port, ok := strings.CutPrefix(name, "tcp:"); ok {
				var p int
				fmt.Sscan(port, &p)
				if o.State == "open" {
					m.Open = append(m.Open, p)
					switch o.Opts {
					case probe.KindHTTP:
						m.HTTP = append(m.HTTP, p)
					case probe.KindTLS:
						m.TLS = append(m.TLS, p)
					}
				} else {
					m.Closed = append(m.Closed, p)
				}
			}
		}
		sort.Ints(m.Open)
		sort.Ints(m.Closed)
		sort.Ints(m.HTTP)
		sort.Ints(m.TLS)
	}
	return m
}

func buildMeta(asn int, n *cidr.Node, alive, filtered []HostInfo, scan ScanInfo) prefixMeta {
	m := prefixMeta{
		Prefix:   n.P.String(),
		ASN:      fmt.Sprintf("AS%d", asn),
		TotalIPs: n.P.Size(),
		Alive:    len(alive),
		Filtered: len(filtered),
		Hosts:    byIP[hostMeta]{},
		Scan: scanMeta{
			RunID: scan.RunID, Status: scan.Status, Egress: scan.Egress, Reduced: scan.Reduced,
			Started: ts(scan.Started), Updated: ts(scan.Updated),
		},
	}
	if n.Parent != nil {
		m.Parent = n.Parent.P.String()
	}
	for _, c := range n.Children {
		m.Children = append(m.Children, c.P.String())
	}
	for _, h := range alive {
		m.Hosts[cidr.IPStr(h.IP)] = HostMeta(h)
	}
	if len(filtered) > 0 {
		m.FWHosts = byIP[string]{}
		for _, h := range filtered {
			m.FWHosts[cidr.IPStr(h.IP)] = h.V.Reason
		}
	}
	return m
}

// Final stores the _history snapshot and the change log.
func (w *Writer) Final(asn int, runID int64, when time.Time, alive []HostInfo, added, removed []string, stats any) (string, error) {
	asDir := w.ASDir(asn)
	hdir := filepath.Join(asDir, "_history", fmt.Sprintf("%s_run%d", when.Format("20060102-150405"), runID))
	if err := WriteFile(filepath.Join(hdir, "snapshot.txt"), ipList(alive)); err != nil {
		return "", err
	}
	var diff bytes.Buffer
	for _, ip := range added {
		fmt.Fprintf(&diff, "+%s\n", ip)
	}
	for _, ip := range removed {
		fmt.Fprintf(&diff, "-%s\n", ip)
	}
	if err := WriteFile(filepath.Join(hdir, "diff.txt"), diff.Bytes()); err != nil {
		return "", err
	}
	js, _ := json.MarshalIndent(stats, "", "  ")
	if err := WriteFile(filepath.Join(hdir, "stats.json"), append(js, '\n')); err != nil {
		return "", err
	}
	if len(added)+len(removed) > 0 {
		f, err := os.OpenFile(filepath.Join(asDir, "changes.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		defer f.Close()
		stamp := when.UTC().Format(time.RFC3339)
		for _, ip := range added {
			fmt.Fprintf(f, "%s +%s run=%d\n", stamp, ip, runID)
		}
		for _, ip := range removed {
			fmt.Fprintf(f, "%s -%s run=%d\n", stamp, ip, runID)
		}
	}
	return hdir, nil
}

// WriteTargets writes the list of possible IPs of the given prefixes.
func WriteTargets(path string, space *cidr.Space) (uint64, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	var b bytes.Buffer
	for i := uint64(0); i < space.N; i++ {
		b.WriteString(cidr.IPStr(space.At(i)))
		b.WriteByte('\n')
		if b.Len() > 1<<20 {
			if _, err := f.Write(b.Bytes()); err != nil {
				f.Close()
				return 0, err
			}
			b.Reset()
		}
	}
	if _, err := f.Write(b.Bytes()); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return space.N, os.Rename(tmp, path)
}

// byIP is a map keyed by IP that is written to JSON in numeric IP order
// (203.0.113.2 before 203.0.113.10), not in text order.
type byIP[V any] map[string]V

func (m byIP[V]) MarshalJSON() ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		x, _ := cidr.ParseIP(keys[a])
		y, _ := cidr.ParseIP(keys[b])
		return x < y
	})
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := json.Marshal(k)
		vj, err := json.Marshal(m[k])
		if err != nil {
			return nil, err
		}
		b.Write(kj)
		b.WriteByte(':')
		b.Write(vj)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
