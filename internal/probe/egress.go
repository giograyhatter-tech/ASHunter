package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/netx"
)

// Egress policies (the `egress` option):
//
//	auto          use what the machine has: DIRECT or TOR_TRANSPARENT.
//	direct        only DIRECT.
//	tor           only TOR_TRANSPARENT.
//	socks5://h:p  SOCKS5_EXPLICIT through that proxy, and nothing else.
//
// OFFLINE and UNKNOWN always refuse to scan, and nothing ever falls back to a
// direct connection. No proxy is looked for or used unless it is configured,
// and detection never changes interfaces, routes, firewall, DNS or Tor.

// Addresses that must never accept a TCP connection (RFC 5737 TEST-NET).
// If a handshake with them completes, something on the path intercepts TCP.
var interceptTargets = []string{"192.0.2.1:443", "198.51.100.1:80"}

// Highly available anycast hosts used for reachability and raw self-tests.
var testHosts = []uint32{0x01010101, 0x08080808, 0x09090909}

// DetectEgress classifies the egress and returns the one scans will use, or
// an error saying why scanning is refused.
func DetectEgress(ctx context.Context, setting string) (Egress, error) {
	now := time.Now()
	if strings.HasPrefix(setting, "socks5") {
		s, err := netx.ParseSocks(setting)
		if err != nil {
			return Egress{Mode: ModeUnknown, At: now}, err
		}
		return explicitSocks(ctx, s, now)
	}
	policy := setting
	if policy == "raw" {
		policy = "direct"
	}
	switch policy {
	case "auto", "direct", "tor":
	default:
		return Egress{Mode: ModeUnknown, At: now}, fmt.Errorf("unknown egress policy %q (auto | direct | tor | socks5://host:port)", setting)
	}
	eg := classify(ctx)
	eg.At = now
	switch {
	case eg.Mode == ModeOffline:
		return eg, fmt.Errorf("%s: %s: refusing to scan", eg.Mode, eg.Detail)
	case eg.Mode == ModeUnknown:
		return eg, fmt.Errorf("%s egress: %s: refusing to scan", eg.Mode, eg.Detail)
	case policy == "direct" && eg.Mode != ModeDirect:
		return eg, fmt.Errorf("egress=direct but the machine is in %s: refusing to scan", eg.Mode)
	case policy == "tor" && eg.Mode != ModeTorTransparent:
		return eg, fmt.Errorf("egress=tor but the machine is in %s (exit %s): refusing to scan", eg.Mode, orUnknown(eg.ExitIP))
	}
	return eg, nil
}

// classify looks at the system route as it is, without any proxy.
func classify(ctx context.Context) Egress {
	intercepted := interceptTest(ctx)
	isTor, exitIP, torErr := TorInfo(ctx, Egress{})
	switch {
	case intercepted && torErr == nil && isTor:
		return Egress{Mode: ModeTorTransparent, Engine: "transparent", IsTor: true, ExitIP: exitIP,
			Detail: "TCP is intercepted on the path and leaves through Tor (transparent gateway)"}
	case intercepted && torErr != nil:
		return Egress{Mode: ModeUnknown, Detail: "TCP is intercepted on the path and the exit could not be checked (" + torErr.Error() + ")"}
	case intercepted:
		return Egress{Mode: ModeUnknown, ExitIP: exitIP, Detail: "TCP is intercepted on the path but the exit is not Tor"}
	case torErr == nil && isTor:
		return Egress{Mode: ModeUnknown, IsTor: true, ExitIP: exitIP, Detail: "the exit is Tor but TCP is not intercepted as a transparent gateway does"}
	}
	if !tcpReachable(ctx) {
		if torErr == nil {
			return Egress{Mode: ModeUnknown, ExitIP: exitIP, Detail: "HTTPS works but plain TCP reachability tests fail"}
		}
		return Egress{Mode: ModeOffline, Detail: "no TCP connectivity"}
	}
	eg := Egress{Mode: ModeDirect, ExitIP: exitIP}
	if RawAvailable() && rawSelfTest(ctx) {
		eg.Engine, eg.Detail = "raw", "direct route, ICMP/SYN answered"
	} else {
		eg.Engine, eg.Detail = "connect", "direct route, raw probes unavailable (not root or ICMP/SYN filtered)"
	}
	return eg
}

// explicitSocks verifies a configured proxy with a real CONNECT and asks
// check.torproject.org through it, so the exit shown is the one scans use.
func explicitSocks(ctx context.Context, s *netx.Socks, now time.Time) (Egress, error) {
	eg := Egress{Mode: ModeSocks, Engine: "connect", Socks: s, Detail: "proxy configured with egress socks5://", At: now}
	if err := socksWorks(ctx, s); err != nil {
		return eg, fmt.Errorf("SOCKS5 proxy %s is not answering: refusing to scan (no direct fallback): %w", s.Addr, err)
	}
	if isTor, ip, err := TorInfo(ctx, eg); err == nil {
		eg.IsTor, eg.ExitIP = isTor, ip
	}
	return eg, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// Verify is the watchdog check run during scans and nmap runs. It returns an
// error if the egress changed or connectivity was lost.
func Verify(ctx context.Context, eg Egress) error {
	switch eg.Mode {
	case ModeDirect:
		if interceptTest(ctx) {
			return errors.New("egress changed: TCP is now intercepted (a Tor gateway or transparent proxy was switched on)")
		}
		if !tcpReachable(ctx) {
			return errors.New("connectivity lost on the direct route")
		}
	case ModeTorTransparent:
		// Tor switched off, the gateway gone or the kill switch blocking: in
		// every case TCP stops being intercepted.
		if !interceptTest(ctx) {
			return errors.New("egress changed: TCP is no longer intercepted by the Tor gateway (Tor off, or the kill switch blocking)")
		}
	case ModeSocks:
		if err := eg.Socks.Greet(ctx); err != nil {
			return fmt.Errorf("SOCKS5 proxy %s unreachable: %v", eg.Socks.Addr, err)
		}
	default:
		return fmt.Errorf("refusing egress mode %s", eg.Mode)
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
