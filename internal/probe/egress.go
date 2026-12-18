package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/netx"
)

// Egress test targets (highly available anycast).
var testHosts = []uint32{0x01010101, 0x08080808, 0x09090909}

// DetectEgress decides how to probe from the `egress` option:
//
//	auto   : raw if ICMP/SYN get out directly; otherwise a detected SOCKS5
//	         (environment, proxychains, local Tor); otherwise direct connect
//	         (e.g. a transparent proxy). No egress => error (nothing is scanned).
//	raw    : force raw.  direct : force direct connect.
//	socks5://h:p : force that proxy; if it does not answer, nothing is scanned (fail-closed).
func DetectEgress(ctx context.Context, setting string) (Egress, error) {
	now := time.Now()
	switch {
	case strings.HasPrefix(setting, "socks5"):
		s, err := netx.ParseSocks(setting)
		if err != nil {
			return Egress{}, err
		}
		if err := socksWorks(ctx, s); err != nil {
			return Egress{}, fmt.Errorf("proxy %s is not answering, egress denied: %w", s.Addr, err)
		}
		return Egress{Mode: "socks", Socks: s, Detail: "configured proxy", At: now}, nil
	case setting == "direct":
		return Egress{Mode: "direct", Detail: "forced by configuration", At: now}, nil
	case setting == "raw":
		if !RawAvailable() {
			return Egress{}, fmt.Errorf("raw mode unavailable (needs Linux and root)")
		}
		if !rawSelfTest(ctx) {
			return Egress{}, fmt.Errorf("raw mode forced but no ICMP/SYN replies: is egress anonymized or blocked?")
		}
		return Egress{Mode: "raw", Detail: "forced by configuration", At: now}, nil
	}

	// auto
	if RawAvailable() && rawSelfTest(ctx) {
		return Egress{Mode: "raw", Detail: "direct egress with ICMP/SYN", At: now}, nil
	}
	for _, c := range socksCandidates() {
		s, err := netx.ParseSocks(c.url)
		if err != nil {
			continue
		}
		if socksWorks(ctx, s) == nil {
			return Egress{Mode: "socks", Socks: s, Detail: "found in " + c.from + " (reduced mode)", At: now}, nil
		}
	}
	for _, h := range testHosts {
		c, err := net.DialTimeout("tcp4", cidr.IPStr(h)+":443", 4*time.Second)
		if err == nil {
			c.Close()
			return Egress{Mode: "direct", Detail: "TCP gets out but ICMP/raw does not (transparent proxy?) (reduced mode)", At: now}, nil
		}
	}
	return Egress{}, fmt.Errorf("no egress: neither raw, SOCKS5 nor direct TCP")
}

type candidate struct{ url, from string }

func socksCandidates() []candidate {
	var out []candidate
	for _, k := range []string{"ASHUNTER_SOCKS", "ALL_PROXY", "all_proxy", "SOCKS_PROXY", "socks_proxy"} {
		if v := os.Getenv(k); strings.HasPrefix(v, "socks5") {
			out = append(out, candidate{v, "$" + k})
		}
	}
	for _, f := range []string{"/etc/proxychains4.conf", "/etc/proxychains.conf"} {
		if u := proxychainsSocks(f); u != "" {
			out = append(out, candidate{u, f})
		}
	}
	out = append(out, candidate{"socks5://127.0.0.1:9050", "local Tor 9050"}, candidate{"socks5://127.0.0.1:9150", "Tor Browser 9150"})
	return out
}

// proxychainsSocks returns the first "socks5 host port [user pass]" in [ProxyList].
func proxychainsSocks(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			in = strings.EqualFold(line, "[ProxyList]")
			continue
		}
		if !in {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) >= 3 && fs[0] == "socks5" {
			if len(fs) >= 5 {
				return fmt.Sprintf("socks5://%s:%s@%s", fs[3], fs[4], net.JoinHostPort(fs[1], fs[2]))
			}
			return "socks5://" + net.JoinHostPort(fs[1], fs[2])
		}
	}
	return ""
}

func socksWorks(ctx context.Context, s *netx.Socks) error {
	cp := *s
	cp.Timeout = 20 * time.Second
	c, _, err := cp.Connect(ctx, "1.1.1.1", 443)
	if c != nil {
		c.Close()
	}
	return err
}

// rawSelfTest sends ICMP and SYN to anycast hosts and waits for any reply.
func rawSelfTest(ctx context.Context) bool {
	var ps []cidr.Prefix
	for _, h := range testHosts {
		ps = append(ps, cidr.Prefix{Net: h, Bits: 32})
	}
	space := cidr.NewSpace(ps)
	plan := Plan{Ports: []uint16{443}, ICMP: true, Rate: 100, Wait: 2 * time.Second}
	eng, err := newRaw(plan, space)
	if err != nil {
		return false
	}
	defer eng.Close()
	for i := uint64(0); i < space.N; i++ {
		if eng.Probe(ctx, i, space.At(i)) != nil {
			return false
		}
	}
	timeout := time.NewTimer(4 * time.Second)
	defer timeout.Stop()
	done := uint64(0)
	for {
		select {
		case o := <-eng.Results():
			switch o.Probe {
			case ProbeDone:
				done++
				if done == space.N {
					return false
				}
			case ProbeUnreach:
			default:
				return true
			}
		case <-timeout.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// HTTPClient returns an HTTP client that leaves through the same path as scans.
func HTTPClient(eg Egress, timeout time.Duration) *http.Client {
	tr := &http.Transport{TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout}
	if eg.Mode == "socks" && eg.Socks != nil {
		tr.DialContext = eg.Socks.DialContext
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// Dialer returns the TCP dial function matching the egress.
func Dialer(eg Egress) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if eg.Mode == "socks" && eg.Socks != nil {
		return eg.Socks.DialContext
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	return d.DialContext
}

// TorInfo asks check.torproject.org through the given egress.
func TorInfo(ctx context.Context, eg Egress) (isTor bool, ip string, err error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://check.torproject.org/api/ip", nil)
	resp, err := HTTPClient(eg, 20*time.Second).Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	var v struct {
		IsTor bool   `json:"IsTor"`
		IP    string `json:"IP"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return false, "", err
	}
	return v.IsTor, v.IP, nil
}
