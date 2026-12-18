package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/netx"
)

// Egress policies (the `egress` option):
//
//	auto          detect: direct network -> raw; Tor or a transparent proxy on the
//	              default route -> SOCKS5 (env, proxychains, default gateway:9050,
//	              localhost 9050/9150). Never falls back to a direct connection.
//	direct        require a direct, non-intercepted route; refuse otherwise.
//	tor           require Tor through a SOCKS5 port; refuse otherwise.
//	socks5://h:p  require that proxy; refuse if it does not answer.
//
// Detection never changes interfaces, routes, firewall, DNS or Tor settings.

// Addresses that must never accept a TCP connection (RFC 5737 TEST-NET).
// If a handshake with them completes, something on the path intercepts TCP.
var interceptTargets = []string{"192.0.2.1:443", "198.51.100.1:80"}

// Highly available anycast hosts used for reachability and raw self-tests.
var testHosts = []uint32{0x01010101, 0x08080808, 0x09090909}

// DetectEgress classifies the egress path and returns the one scans will use.
func DetectEgress(ctx context.Context, setting string) (Egress, error) {
	now := time.Now()
	policy := setting
	if policy == "raw" {
		policy = "direct"
	}
	var explicit *netx.Socks
	if strings.HasPrefix(setting, "socks5") {
		s, err := netx.ParseSocks(setting)
		if err != nil {
			return Egress{}, err
		}
		explicit, policy = s, "socks"
	}
	switch policy {
	case "auto", "direct", "tor", "socks":
	default:
		return Egress{}, fmt.Errorf("unknown egress policy %q (auto | direct | tor | socks5://host:port)", setting)
	}

	// 1. Explicit proxy: verify it and classify it. Nothing goes direct.
	if explicit != nil {
		return viaSocks(ctx, explicit, "configured proxy", now)
	}

	// 2. Look at the default route: is TCP intercepted? does it exit through Tor?
	intercepted := interceptTest(ctx)
	isTor, exitIP, torErr := TorInfo(ctx, Egress{})
	if intercepted || isTor {
		what := "a transparent proxy"
		if isTor {
			what = "Tor"
		}
		if policy == "direct" {
			return Egress{}, fmt.Errorf("egress=direct but the default route goes through %s: refusing to scan", what)
		}
		var tried []string
		for _, c := range socksCandidates() {
			s, err := netx.ParseSocks(c.url)
			if err != nil {
				continue
			}
			tried = append(tried, s.Addr)
			eg, err := viaSocks(ctx, s, "default route goes through "+what+"; SOCKS5 found in "+c.from, now)
			if err != nil {
				continue
			}
			if policy == "tor" && !eg.IsTor {
				continue
			}
			eg.Transparent = true
			return eg, nil
		}
		return Egress{}, fmt.Errorf("the default route goes through %s, which cannot be used for probing, and no usable SOCKS5 port was found (tried %s). Set it explicitly, e.g.: setg egress socks5://<gateway>:9050",
			what, strings.Join(tried, ", "))
	}

	// 3. Plain route, not intercepted.
	if policy == "tor" {
		ip := exitIP
		if ip == "" {
			ip = "unknown"
		}
		return Egress{}, fmt.Errorf("egress=tor but the default route is not Tor (exit IP %s): refusing to scan", ip)
	}
	if torErr != nil && !tcpReachable(ctx) {
		return Egress{}, errors.New("no connectivity: refusing to scan")
	}
	eg := Egress{Mode: "direct", ExitIP: exitIP, At: now}
	switch {
	case RawAvailable() && rawSelfTest(ctx):
		eg.Engine, eg.Detail = "raw", "direct route, ICMP/SYN answered"
	case tcpReachable(ctx):
		eg.Engine, eg.Detail = "connect", "direct route, raw probes unavailable (not root or ICMP/SYN filtered)"
	default:
		return Egress{}, errors.New("no connectivity: refusing to scan")
	}
	return eg, nil
}

// viaSocks verifies a proxy with a real CONNECT and asks check.torproject.org
// through it, so the reported exit is the one scans will actually use.
func viaSocks(ctx context.Context, s *netx.Socks, detail string, now time.Time) (Egress, error) {
	if err := socksWorks(ctx, s); err != nil {
		return Egress{}, fmt.Errorf("proxy %s is not answering, refusing to scan (no direct fallback): %w", s.Addr, err)
	}
	eg := Egress{Mode: "socks", Engine: "connect", Socks: s, Detail: detail, At: now}
	if isTor, ip, err := TorInfo(ctx, eg); err == nil {
		eg.IsTor, eg.ExitIP = isTor, ip
	}
	if eg.IsTor {
		eg.Mode = "tor-socks"
	}
	return eg, nil
}

// Verify is the watchdog check run periodically during a scan. It returns an
// error if the egress path changed or connectivity was lost.
func Verify(ctx context.Context, eg Egress) error {
	switch eg.Mode {
	case "direct":
		if interceptTest(ctx) {
			return errors.New("egress changed: TCP is now intercepted (Tor or a transparent proxy was turned on)")
		}
		if !tcpReachable(ctx) {
			return errors.New("connectivity lost on the direct route")
		}
	case "socks", "tor-socks":
		if err := eg.Socks.Greet(ctx); err != nil {
			return fmt.Errorf("proxy %s unreachable: %v", eg.Socks.Addr, err)
		}
	default:
		return fmt.Errorf("unknown egress mode %q", eg.Mode)
	}
	return nil
}

// interceptTest reports whether a TCP handshake with TEST-NET completes.
func interceptTest(ctx context.Context) bool {
	var wg sync.WaitGroup
	var mu sync.Mutex
	hit := false
	for _, a := range interceptTargets {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			d := net.Dialer{Timeout: 3 * time.Second}
			if c, err := d.DialContext(ctx, "tcp4", addr); err == nil {
				c.Close()
				mu.Lock()
				hit = true
				mu.Unlock()
			}
		}(a)
	}
	wg.Wait()
	return hit
}

func tcpReachable(ctx context.Context) bool {
	for _, h := range testHosts {
		d := net.Dialer{Timeout: 4 * time.Second}
		if c, err := d.DialContext(ctx, "tcp4", cidr.IPStr(h)+":443"); err == nil {
			c.Close()
			return true
		}
	}
	return false
}

type candidate struct{ url, from string }

// socksCandidates lists SOCKS5 endpoints to try. It never assumes Tor runs
// locally: the default gateway is tried before localhost.
func socksCandidates() []candidate {
	var out []candidate
	seen := map[string]bool{}
	add := func(u, from string) {
		if !seen[u] {
			seen[u] = true
			out = append(out, candidate{u, from})
		}
	}
	for _, k := range []string{"ASHUNTER_SOCKS", "ALL_PROXY", "all_proxy", "SOCKS_PROXY", "socks_proxy"} {
		if v := os.Getenv(k); strings.HasPrefix(v, "socks5") {
			add(v, "$"+k)
		}
	}
	for _, f := range []string{"/etc/proxychains4.conf", "/etc/proxychains.conf"} {
		if u := proxychainsSocks(f); u != "" {
			add(u, f)
		}
	}
	if gw, ok := netx.DefaultGateway(); ok {
		add("socks5://"+net.JoinHostPort(gw, "9050"), "default gateway "+gw)
	}
	add("socks5://127.0.0.1:9050", "localhost 9050")
	add("socks5://127.0.0.1:9150", "localhost 9150")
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
	cp.Timeout = 30 * time.Second
	c, _, err := cp.Connect(ctx, "1.1.1.1", 443)
	if c != nil {
		c.Close()
	}
	return err
}

// rawSelfTest sends ICMP and SYN to anycast hosts and waits for any reply.
// Only called once the route is known not to be intercepted.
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
	if eg.Socks != nil {
		tr.DialContext = eg.Socks.DialContext
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// Dialer returns the TCP dial function matching the egress.
func Dialer(eg Egress) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if eg.Socks != nil {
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
