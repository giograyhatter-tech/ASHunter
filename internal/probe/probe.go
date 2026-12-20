// Package probe contains the probing engines:
//   - raw (Linux, root): ICMP echo + SYN + ACK with hand-built packets, TTL/RTT/window.
//   - connect: full TCP connection, direct or through SOCKS5/Tor.
package probe

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/netx"
)

// Probe names used in observations and metadata.
const (
	ProbeICMP    = "icmp"    // state: echo
	ProbeCanary  = "canary"  // state: open | closed
	ProbeUnreach = "unreach" // state: ICMP type/code
	ProbeDone    = "_done"   // internal marker: IP settled
)

func TCPProbe(port uint16) string { return fmt.Sprintf("tcp:%d", port) }
func ACKProbe(port uint16) string { return fmt.Sprintf("ack:%d", port) }

// Obs is a network observation about a target IP.
type Obs struct {
	Idx   uint64 // only for ProbeDone
	IP    uint32
	Probe string
	State string
	TTL   uint8
	Win   uint16
	RTT   time.Duration
	Opts  string // TCP options of a raw reply; KindHTTP/KindTLS from the transparent engine
	Src   uint32 // who answered (routers in ICMP unreachable)
	TS    time.Time
}

// Plan describes which probes to send and how fast.
type Plan struct {
	Ports   []uint16
	AckPort uint16 // 0 = no ACK probe
	Canary  uint16 // 0 = no canary
	ICMP    bool
	Rate    int
	Wait    time.Duration
	Timeout time.Duration
	Threads int
}

// PacketsPerIP is the packet cost of probing one IP in raw mode.
func (p Plan) PacketsPerIP() int {
	n := len(p.Ports)
	if p.AckPort != 0 {
		n++
	}
	if p.Canary != 0 {
		n++
	}
	if p.ICMP {
		n++
	}
	if n == 0 {
		n = 1
	}
	return n
}

// Engine sends probes and delivers observations. For every IP passed to Probe
// it eventually emits exactly one Obs with Probe == ProbeDone.
type Engine interface {
	Name() string
	Probe(ctx context.Context, idx uint64, ip uint32) error
	Results() <-chan Obs
	Close()
}

// Egress modes. ASHunter never changes the network: it only observes which
// of these the machine is in and probes accordingly.
const (
	ModeDirect         = "DIRECT"          // conventional route, nothing intercepts TCP
	ModeTorTransparent = "TOR_TRANSPARENT" // TCP intercepted and sent to Tor by a gateway
	ModeSocks          = "SOCKS5_EXPLICIT" // a SOCKS5 proxy the user configured (egress socks5://...)
	ModeOffline        = "OFFLINE"         // no connectivity
	ModeUnknown        = "UNKNOWN"         // the path cannot be classified safely
)

// Egress describes where traffic leaves from and which engine probes it.
type Egress struct {
	Mode   string      // one of the Mode* constants
	Engine string      // raw | connect | transparent
	Socks  *netx.Socks // only in SOCKS5_EXPLICIT
	IsTor  bool
	ExitIP string
	Detail string
	At     time.Time
}

func (e Egress) String() string {
	s := e.Mode + " (" + e.Engine + ")"
	if e.Socks != nil {
		s = e.Mode + " via " + e.Socks.Addr
	}
	if e.ExitIP != "" {
		s += " · exit " + e.ExitIP
	}
	return s
}

// Key identifies the egress path; a scan only resumes on the same key.
func (e Egress) Key() string {
	k := e.Mode + "/" + e.Engine
	if e.Socks != nil {
		k += "/" + e.Socks.Addr
	}
	return k
}

// Reduced reports reduced mode (TCP only: no ICMP, no TTL, no ACK).
func (e Egress) Reduced() bool { return e.Engine != "raw" }

// New builds the engine that matches the detected egress. Each mode only
// gets the engine its protocols allow; nothing ever falls back to direct.
func New(eg Egress, plan Plan, space *cidr.Space) (Engine, error) {
	switch {
	case eg.Mode == ModeDirect && eg.Engine == "raw":
		return newRaw(plan, space)
	case eg.Mode == ModeDirect && eg.Engine == "connect":
		return newConnect(plan, nil, false), nil
	case eg.Mode == ModeTorTransparent && eg.Engine == "transparent":
		return newConnect(plan, nil, true), nil
	case eg.Mode == ModeSocks && eg.Engine == "connect" && eg.Socks != nil:
		return newConnect(plan, eg.Socks, false), nil
	}
	return nil, fmt.Errorf("refusing to probe: egress %s with engine %q", eg.Mode, eg.Engine)
}

// pacer limits the global rate (packets or connections per second).
type pacer struct {
	mu   sync.Mutex
	next time.Time
	iv   time.Duration
}

func newPacer(rate int) *pacer {
	if rate <= 0 {
		rate = 1
	}
	return &pacer{iv: time.Second / time.Duration(rate)}
}

func (p *pacer) Wait(ctx context.Context, n int) error {
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	t := p.next
	p.next = p.next.Add(time.Duration(n) * p.iv)
	p.mu.Unlock()
	d := time.Until(t)
	if d <= time.Millisecond {
		return ctx.Err()
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// splitmix64, used for reply-validation cookies.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func cookie(key uint64, ip uint32, port uint16, kind byte) uint32 {
	return uint32(mix(key ^ uint64(ip)<<16 ^ uint64(port) ^ uint64(kind)<<56))
}

// InitialTTL estimates the initial TTL of the remote system. The firewall
// heuristic uses it to compare the hop count of ICMP and TCP answers.
func InitialTTL(ttl uint8) int {
	switch {
	case ttl == 0:
		return 0
	case ttl <= 32:
		return 32
	case ttl <= 64:
		return 64
	case ttl <= 128:
		return 128
	default:
		return 255
	}
}
