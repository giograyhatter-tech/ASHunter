package daemon

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

// NmapPlan is what the 'nmap' command prepares: the alive IPs of an AS or of
// one of its prefixes as an input list, an output folder next to the results,
// and a suggested command. The console lets the user edit the command before
// running it; ASHunter itself never runs nmap on its own.
type NmapPlan struct {
	Scope   string `json:"scope"`           // "AS64500" or "AS64500 203.0.113.0/24"
	Dir     string `json:"dir"`             // <scope folder>/_nmap/<timestamp>
	Targets string `json:"targets"`         // <Dir>/targets.txt
	Count   int    `json:"count"`           // IPs in targets.txt
	Egress  string `json:"egress"`          // egress detected right now
	Proxy   string `json:"proxy,omitempty"` // proxychains config, when the egress is a SOCKS5 proxy
	Command string `json:"command"`         // suggested command
}

// cmdNmap serves the console's 'nmap' command:
//
//	__nmap plan [ASN] [prefix] [--uid N --gid N]
//	__nmap done <dir>      (nmap finished: <scope>/_nmap/latest points to it)
//	__nmap discard <dir>   (cancelled: the prepared folder is removed)
func (s *session) cmdNmap(args []string) {
	if len(args) == 0 {
		s.ef("usage: nmap [ASN] [prefix]")
		return
	}
	switch args[0] {
	case "plan":
		s.nmapPlan(args[1:])
	case "done", "discard":
		if len(args) != 2 {
			s.ef("usage: __nmap %s <dir>", args[0])
			return
		}
		dir, err := s.nmapDir(args[1])
		if err != nil {
			s.ef("%v", err)
			return
		}
		if args[0] == "discard" {
			os.RemoveAll(dir)
			os.Remove(filepath.Dir(dir)) // only if _nmap is now empty
			return
		}
		link := filepath.Join(filepath.Dir(dir), "latest")
		os.Remove(link)
		if err := os.Symlink(filepath.Base(dir), link); err != nil {
			s.ef("%v", err)
		}
	default:
		s.ef("usage: nmap [ASN] [prefix]")
	}
}

func (s *session) nmapPlan(args []string) {
	uid, gid := -1, -1
	var rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--uid" && i+1 < len(args):
			uid, _ = strconv.Atoi(args[i+1])
			i++
		case args[i] == "--gid" && i+1 < len(args):
			gid, _ = strconv.Atoi(args[i+1])
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	asn, rest, err := s.takeASN(rest)
	if err != nil {
		s.ef("%v", err)
		return
	}
	if len(rest) > 1 {
		s.ef("usage: nmap [ASN] [prefix]")
		return
	}
	ps, _ := s.asPrefixes(asn)
	if len(ps) == 0 {
		s.ef("AS%d has no prefixes", asn)
		return
	}
	asDir := s.d.w.ASDir(asn)
	scopeDir, scope := asDir, fmt.Sprintf("AS%d", asn)
	if len(rest) == 1 {
		p, err := cidr.ParsePrefix(rest[0])
		if err != nil {
			s.ef("%v", err)
			return
		}
		found := false
		cidr.Walk(cidr.Tree(ps), func(n *cidr.Node, path []string) {
			if n.P == p {
				scopeDir = filepath.Join(append([]string{asDir}, path...)...)
				found = true
			}
		})
		if !found {
			s.ef("%s is not a prefix of AS%d (see 'prefix list')", p, asn)
			return
		}
		scope += " " + p.String()
	}

	ips, err := aliveUnder(scopeDir)
	if err != nil && !os.IsNotExist(err) {
		s.ef("%v", err)
		return
	}
	if len(ips) == 0 {
		s.ef("no alive IPs in %s yet: run 'scan' first", scope)
		return
	}

	// The egress decides how nmap must leave the machine, so it is checked now.
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(asn, "egress"), true)
	if err != nil {
		s.ef("egress: %v (nothing prepared)", err)
		return
	}

	dir := filepath.Join(scopeDir, "_nmap", time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.ef("%v", err)
		return
	}
	plan := NmapPlan{Scope: scope, Dir: dir, Targets: filepath.Join(dir, "targets.txt"), Count: len(ips), Egress: eg.String()}
	if err := os.WriteFile(plan.Targets, []byte(strings.Join(ips, "\n")+"\n"), 0o644); err != nil {
		s.ef("%v", err)
		return
	}
	owned := []string{dir, plan.Targets}

	var cmd []string
	if eg.Socks != nil {
		// nmap cannot speak SOCKS5 itself: a private proxychains config
		// pointing at the detected proxy, without touching the system one.
		host, port, _ := net.SplitHostPort(eg.Socks.Addr)
		line := fmt.Sprintf("socks5 %s %s", host, port)
		if eg.Socks.User != "" {
			line += " " + eg.Socks.User + " " + eg.Socks.Pass
		}
		conf := "# written by ASHunter for this nmap run\nstrict_chain\nquiet_mode\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n\n[ProxyList]\n" + line + "\n"
		plan.Proxy = filepath.Join(dir, "proxychains.conf")
		if err := os.WriteFile(plan.Proxy, []byte(conf), 0o600); err != nil {
			s.ef("%v", err)
			return
		}
		owned = append(owned, plan.Proxy)
		cmd = []string{"proxychains4", "-q", "-f", shq(plan.Proxy), "nmap", "-sT"}
	} else {
		cmd = []string{"nmap"}
	}
	cmd = append(cmd, "-sV", "-Pn", "-n", "-iL", shq(plan.Targets), "-oA", shq(filepath.Join(dir, "nmap")))
	plan.Command = strings.Join(cmd, " ")

	// The console runs nmap as the user who typed the command: give them
	// the folder so nmap can write its output there.
	if uid >= 0 {
		for _, f := range owned {
			os.Chown(f, uid, gid)
		}
	}
	js, _ := json.Marshal(plan)
	s.pf("%s", js)
}

// aliveUnder reads every alives.txt below dir (the folder of an AS or of a
// prefix and all its sub-prefixes), sorted by IP.
func aliveUnder(dir string) ([]string, error) {
	var nums []uint32
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "alives.txt" {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if ip, ok := cidr.ParseIP(strings.TrimSpace(sc.Text())); ok {
				nums = append(nums, ip)
			}
		}
		return sc.Err()
	})
	sort.Slice(nums, func(a, b int) bool { return nums[a] < nums[b] })
	ips := make([]string, 0, len(nums))
	for i, n := range nums {
		if i > 0 && n == nums[i-1] {
			continue
		}
		ips = append(ips, cidr.IPStr(n))
	}
	return ips, err
}

// nmapDir accepts only a run folder prepared by nmapPlan.
func (s *session) nmapDir(dir string) (string, error) {
	dir = filepath.Clean(dir)
	base := filepath.Clean(s.d.w.Base) + string(filepath.Separator)
	if !strings.HasPrefix(dir, base) || filepath.Base(filepath.Dir(dir)) != "_nmap" {
		return "", fmt.Errorf("%s is not an nmap folder of ASHunter", dir)
	}
	return dir, nil
}

// shq quotes a path for sh only when it needs it.
func shq(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
