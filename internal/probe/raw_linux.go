//go:build linux

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

const (
	flFIN = 0x01
	flSYN = 0x02
	flRST = 0x04
	flPSH = 0x08
	flACK = 0x10
)

// rawEngine sends hand-built IPv4 packets (IP_HDRINCL) and listens for
// replies on raw TCP and ICMP sockets. Replies are validated with cookies
// in seq/ack/payload, so no per-probe state has to be kept.
type rawEngine struct {
	plan   Plan
	space  *cidr.Space
	sfd    int
	tfd    int
	ifd    int
	src    uint32
	sport  uint16
	icmpID uint16
	key    uint64
	pace   *pacer

	mu    sync.Mutex
	sent  map[uint32]int64 // ip -> send time (ns)
	fifo  chan pend
	out   chan Obs
	stop  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup
	ipID  atomic.Uint32
	errMu sync.Mutex
	err   error
}

type pend struct {
	idx uint64
	ip  uint32
	dl  time.Time
}

// RawAvailable reports whether raw sockets can be opened (root or CAP_NET_RAW).
func RawAvailable() bool {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return false
	}
	syscall.Close(fd)
	return true
}

// sourceIP picks the local IP the kernel would use towards dst (sends nothing).
func sourceIP(dst uint32) (uint32, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(cidr.IPStr(dst), "53"))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP.To4()
	if ip == nil {
		return 0, errors.New("no local IPv4")
	}
	return binary.BigEndian.Uint32(ip), nil
}

func newRaw(plan Plan, space *cidr.Space) (Engine, error) {
	if space.N == 0 {
		return nil, errors.New("no targets")
	}
	src, err := sourceIP(space.At(0))
	if err != nil {
		return nil, fmt.Errorf("no route out: %w", err)
	}
	sfd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw socket (are you root?): %w", err)
	}
	tfd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		syscall.Close(sfd)
		return nil, err
	}
	ifd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		syscall.Close(sfd)
		syscall.Close(tfd)
		return nil, err
	}
	tv := syscall.Timeval{Usec: 300000}
	for _, fd := range []int{tfd, ifd} {
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	}
	syscall.SetsockoptInt(sfd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8<<20)

	r := rand.New(rand.NewSource(time.Now().UnixNano() ^ int64(os.Getpid())))
	e := &rawEngine{
		plan:   plan,
		space:  space,
		sfd:    sfd,
		tfd:    tfd,
		ifd:    ifd,
		src:    src,
		sport:  uint16(40000 + r.Intn(20000)),
		icmpID: uint16(r.Intn(65535) + 1),
		key:    r.Uint64(),
		pace:   newPacer(plan.Rate),
		sent:   map[uint32]int64{},
		fifo:   make(chan pend, 1<<17),
		out:    make(chan Obs, 1<<15),
		stop:   make(chan struct{}),
	}
	e.ipID.Store(uint32(r.Intn(65535)))
	e.wg.Add(3)
	go e.recvTCP()
	go e.recvICMP()
	go e.settle()
	return e, nil
}

func (e *rawEngine) Name() string        { return "raw" }
func (e *rawEngine) Results() <-chan Obs { return e.out }

func (e *rawEngine) emit(o Obs) {
	select {
	case e.out <- o:
	case <-e.stop:
	}
}

func (e *rawEngine) Probe(ctx context.Context, idx uint64, ip uint32) error {
	if err := e.pace.Wait(ctx, e.plan.PacketsPerIP()); err != nil {
		return err
	}
	e.mu.Lock()
	e.sent[ip] = time.Now().UnixNano()
	e.mu.Unlock()

	var buf [64]byte
	var firstErr error
	send := func(n int) {
		sa := &syscall.SockaddrInet4{}
		binary.BigEndian.PutUint32(sa.Addr[:], ip)
		if err := syscall.Sendto(e.sfd, buf[:n], 0, sa); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.plan.ICMP {
		send(e.buildICMP(buf[:], ip))
	}
	for _, p := range e.plan.Ports {
		send(e.buildTCP(buf[:], ip, p, flSYN, cookie(e.key, ip, p, 'S'), 0))
	}
	if e.plan.Canary != 0 {
		send(e.buildTCP(buf[:], ip, e.plan.Canary, flSYN, cookie(e.key, ip, e.plan.Canary, 'S'), 0))
	}
	if e.plan.AckPort != 0 {
		p := e.plan.AckPort
		send(e.buildTCP(buf[:], ip, p, flACK, cookie(e.key, ip, p, 'Q'), cookie(e.key, ip, p, 'A')))
	}
	if firstErr != nil {
		// EPERM usually means a local firewall / kill-switch: no raw egress.
		if errors.Is(firstErr, syscall.EPERM) || errors.Is(firstErr, syscall.EACCES) || errors.Is(firstErr, syscall.ENETUNREACH) {
			e.setErr(fmt.Errorf("raw send blocked: %w", firstErr))
		}
	}
	select {
	case e.fifo <- pend{idx, ip, time.Now().Add(e.plan.Wait)}:
	case <-ctx.Done():
		return ctx.Err()
	case <-e.stop:
		return errors.New("engine closed")
	}
	return nil
}

func (e *rawEngine) setErr(err error) {
	e.errMu.Lock()
	if e.err == nil {
		e.err = err
	}
	e.errMu.Unlock()
}

// SendErr returns the first fatal send error, if any.
func (e *rawEngine) SendErr() error {
	e.errMu.Lock()
	defer e.errMu.Unlock()
	return e.err
}

// settle emits ProbeDone for every IP once its wait expires.
func (e *rawEngine) settle() {
	defer e.wg.Done()
	for {
		var p pend
		select {
		case p = <-e.fifo:
		case <-e.stop:
			return
		}
		if d := time.Until(p.dl); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-e.stop:
				t.Stop()
				return
			}
		}
		e.mu.Lock()
		delete(e.sent, p.ip)
		e.mu.Unlock()
		e.emit(Obs{Idx: p.idx, IP: p.ip, Probe: ProbeDone, TS: time.Now()})
	}
}

func (e *rawEngine) rtt(ip uint32, now time.Time) time.Duration {
	e.mu.Lock()
	t, ok := e.sent[ip]
	e.mu.Unlock()
	if !ok {
		return 0
	}
	return time.Duration(now.UnixNano() - t)
}

func csum(b []byte, initial uint32) uint16 {
	s := initial
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func (e *rawEngine) ipHeader(b []byte, dst uint32, proto byte, total int) {
	b[0] = 0x45
	b[1] = 0
	binary.BigEndian.PutUint16(b[2:], uint16(total))
	binary.BigEndian.PutUint16(b[4:], uint16(e.ipID.Add(1)))
	binary.BigEndian.PutUint16(b[6:], 0)
	b[8] = 64
	b[9] = proto
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint32(b[12:], e.src)
	binary.BigEndian.PutUint32(b[16:], dst)
	binary.BigEndian.PutUint16(b[10:], csum(b[:20], 0))
}

func (e *rawEngine) buildTCP(b []byte, dst uint32, dport uint16, flags byte, seq, ack uint32) int {
	hl := 20
	if flags&flSYN != 0 {
		hl = 24 // MSS
	}
	total := 20 + hl
	e.ipHeader(b, dst, syscall.IPPROTO_TCP, total)
	t := b[20:total]
	binary.BigEndian.PutUint16(t[0:], e.sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ack)
	t[12] = byte(hl/4) << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:], 64240)
	t[16], t[17] = 0, 0
	t[18], t[19] = 0, 0
	if hl == 24 {
		t[20], t[21], t[22], t[23] = 2, 4, 0x05, 0xb4
	}
	// pseudo-header
	var ps uint32
	ps += e.src>>16 + e.src&0xffff
	ps += dst>>16 + dst&0xffff
	ps += syscall.IPPROTO_TCP
	ps += uint32(hl)
	binary.BigEndian.PutUint16(t[16:], csum(t, ps))
	return total
}

func (e *rawEngine) buildICMP(b []byte, dst uint32) int {
	total := 20 + 8 + 8
	e.ipHeader(b, dst, syscall.IPPROTO_ICMP, total)
	m := b[20:total]
	m[0], m[1] = 8, 0
	m[2], m[3] = 0, 0
	binary.BigEndian.PutUint16(m[4:], e.icmpID)
	binary.BigEndian.PutUint16(m[6:], uint16(dst))
	binary.BigEndian.PutUint32(m[8:], cookie(e.key, dst, 0, 'I'))
	binary.BigEndian.PutUint32(m[12:], 0)
	binary.BigEndian.PutUint16(m[2:], csum(m, 0))
	return total
}

func tcpOpts(o []byte) string {
	var parts []string
	for i := 0; i < len(o); {
		k := o[i]
		if k == 0 {
			break
		}
		if k == 1 {
			parts = append(parts, "N")
			i++
			continue
		}
		if i+1 >= len(o) {
			break
		}
		l := int(o[i+1])
		if l < 2 || i+l > len(o) {
			break
		}
		switch k {
		case 2:
			if l == 4 {
				parts = append(parts, fmt.Sprintf("M%d", binary.BigEndian.Uint16(o[i+2:])))
			}
		case 3:
			if l == 3 {
				parts = append(parts, fmt.Sprintf("W%d", o[i+2]))
			}
		case 4:
			parts = append(parts, "S")
		case 8:
			parts = append(parts, "T")
		default:
			parts = append(parts, fmt.Sprintf("K%d", k))
		}
		i += l
	}
	return strings.Join(parts, ",")
}

func (e *rawEngine) closed() bool {
	select {
	case <-e.stop:
		return true
	default:
		return false
	}
}

func (e *rawEngine) recvTCP() {
	defer e.wg.Done()
	buf := make([]byte, 65536)
	for !e.closed() {
		n, _, err := syscall.Recvfrom(e.tfd, buf, 0)
		if err != nil || n < 40 {
			continue
		}
		now := time.Now()
		ihl := int(buf[0]&0x0f) * 4
		if buf[9] != syscall.IPPROTO_TCP || n < ihl+20 {
			continue
		}
		src := binary.BigEndian.Uint32(buf[12:16])
		ttl := buf[8]
		t := buf[ihl:n]
		sp := binary.BigEndian.Uint16(t[0:])
		dp := binary.BigEndian.Uint16(t[2:])
		if dp != e.sport || !e.space.Contains(src) {
			continue
		}
		seq := binary.BigEndian.Uint32(t[4:])
		ack := binary.BigEndian.Uint32(t[8:])
		off := int(t[12]>>4) * 4
		fl := t[13]
		win := binary.BigEndian.Uint16(t[14:])
		opts := ""
		if off > 20 && off <= len(t) {
			opts = tcpOpts(t[20:off])
		}
		o := Obs{IP: src, TTL: ttl, Win: win, Opts: opts, TS: now, RTT: e.rtt(src, now)}
		switch {
		case fl&flACK != 0 && ack == cookie(e.key, src, sp, 'S')+1:
			o.Probe = TCPProbe(sp)
			if e.plan.Canary != 0 && sp == e.plan.Canary {
				o.Probe = ProbeCanary
			}
			if fl&flSYN != 0 {
				o.State = "open"
			} else if fl&flRST != 0 {
				o.State = "closed"
			} else {
				continue
			}
		case fl&flRST != 0 && sp == e.plan.AckPort && seq == cookie(e.key, src, sp, 'A'):
			o.Probe = ACKProbe(sp)
			o.State = "rst"
		default:
			continue
		}
		e.emit(o)
	}
}

func (e *rawEngine) recvICMP() {
	defer e.wg.Done()
	buf := make([]byte, 65536)
	for !e.closed() {
		n, _, err := syscall.Recvfrom(e.ifd, buf, 0)
		if err != nil || n < 28 {
			continue
		}
		now := time.Now()
		ihl := int(buf[0]&0x0f) * 4
		if buf[9] != syscall.IPPROTO_ICMP || n < ihl+8 {
			continue
		}
		src := binary.BigEndian.Uint32(buf[12:16])
		ttl := buf[8]
		m := buf[ihl:n]
		typ, code := m[0], m[1]
		switch typ {
		case 0: // echo reply
			if len(m) < 16 || binary.BigEndian.Uint16(m[4:]) != e.icmpID || !e.space.Contains(src) {
				continue
			}
			if binary.BigEndian.Uint32(m[8:]) != cookie(e.key, src, 0, 'I') {
				continue
			}
			e.emit(Obs{IP: src, Probe: ProbeICMP, State: "echo", TTL: ttl, RTT: e.rtt(src, now), TS: now})
		case 3, 11: // unreachable / TTL exceeded: identify the original packet
			in := m[8:]
			if len(in) < 28 {
				continue
			}
			iihl := int(in[0]&0x0f) * 4
			if len(in) < iihl+8 {
				continue
			}
			dst := binary.BigEndian.Uint32(in[16:20])
			if !e.space.Contains(dst) {
				continue
			}
			ours := false
			switch in[9] {
			case syscall.IPPROTO_TCP:
				ours = binary.BigEndian.Uint16(in[iihl:]) == e.sport
			case syscall.IPPROTO_ICMP:
				ours = in[iihl] == 8 && binary.BigEndian.Uint16(in[iihl+4:]) == e.icmpID
			}
			if !ours {
				continue
			}
			e.emit(Obs{IP: dst, Probe: ProbeUnreach, State: fmt.Sprintf("%d/%d", typ, code), Src: src, TTL: ttl, TS: now})
		}
	}
}

func (e *rawEngine) Close() {
	e.once.Do(func() {
		close(e.stop)
		e.wg.Wait()
		syscall.Close(e.sfd)
		syscall.Close(e.tfd)
		syscall.Close(e.ifd)
	})
}
