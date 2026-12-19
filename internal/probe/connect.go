package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/netx"
)

// connectEngine: reduced mode. One full TCP connection per port.
// "open" (connects) and "closed" (RST / proxy reports refused) both prove the IP
// exists. No ICMP, no TTL; the RTT includes the proxy if there is one.
type connectEngine struct {
	plan        Plan
	socks       *netx.Socks
	transparent bool // TOR_TRANSPARENT: the gateway completes every handshake
	pace        *pacer
	jobs        chan job
	out         chan Obs
	wg          sync.WaitGroup
	once        sync.Once
	stop        chan struct{}
}

type job struct {
	idx uint64
	ip  uint32
}

func newConnect(plan Plan, socks *netx.Socks, transparent bool) *connectEngine {
	if plan.Threads <= 0 {
		plan.Threads = 100
	}
	if plan.Timeout <= 0 {
		plan.Timeout = 3 * time.Second
	}
	e := &connectEngine{
		plan:        plan,
		socks:       socks,
		transparent: transparent,
		pace:        newPacer(plan.Rate),
		jobs:        make(chan job, plan.Threads),
		out:         make(chan Obs, 4096),
		stop:        make(chan struct{}),
	}
	if socks != nil {
		cp := *socks
		cp.Timeout = plan.Timeout
		e.socks = &cp
	}
	// Threads counts connections; each worker opens one per port at once.
	workers := plan.Threads / max(1, len(plan.Ports))
	for i := 0; i < max(1, workers); i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

func (e *connectEngine) Name() string {
	if e.transparent {
		return "transparent (through the gateway)"
	}
	if e.socks != nil {
		return "connect via " + e.socks.String()
	}
	return "connect direct"
}

func (e *connectEngine) Results() <-chan Obs { return e.out }

func (e *connectEngine) Probe(ctx context.Context, idx uint64, ip uint32) error {
	select {
	case e.jobs <- job{idx, ip}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-e.stop:
		return errors.New("engine closed")
	}
}

func (e *connectEngine) emit(o Obs) {
	select {
	case e.out <- o:
	case <-e.stop:
	}
}

func (e *connectEngine) worker() {
	defer e.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-e.stop
		cancel()
	}()
	for {
		var j job
		select {
		case j = <-e.jobs:
		case <-e.stop:
			return
		}
		// The ports of one IP are tried at the same time: a silent IP costs
		// one timeout, not one per port (through Tor that is most of the
		// time of a scan).
		var (
			wg        sync.WaitGroup
			mu        sync.Mutex
			responded bool
		)
		for _, p := range e.plan.Ports {
			if e.pace.Wait(ctx, 1) != nil {
				wg.Wait()
				return
			}
			wg.Add(1)
			go func(p uint16) {
				defer wg.Done()
				state, rtt := e.try(ctx, j.ip, p)
				if state == "" {
					return
				}
				mu.Lock()
				responded = true
				mu.Unlock()
				e.emit(Obs{IP: j.ip, Probe: TCPProbe(p), State: state, RTT: rtt, TS: time.Now()})
			}(p)
		}
		wg.Wait()
		// The canary only matters when there is TCP evidence to judge.
		if responded && e.plan.Canary != 0 {
			if e.pace.Wait(ctx, 1) != nil {
				return
			}
			if state, rtt := e.try(ctx, j.ip, e.plan.Canary); state != "" {
				e.emit(Obs{IP: j.ip, Probe: ProbeCanary, State: state, RTT: rtt, TS: time.Now()})
			}
		}
		e.emit(Obs{Idx: j.idx, IP: j.ip, Probe: ProbeDone, TS: time.Now()})
	}
}

func (e *connectEngine) try(ctx context.Context, ip uint32, port uint16) (string, time.Duration) {
	t0 := time.Now()
	if e.transparent {
		return e.tryTransparent(ctx, ip, port)
	}
	if e.socks != nil {
		c, rep, err := e.socks.Connect(ctx, cidr.IPStr(ip), port)
		rtt := time.Since(t0)
		if err != nil {
			return "", 0
		}
		switch rep {
		case netx.RepOK:
			c.Close()
			return "open", rtt
		case netx.RepRefused:
			return "closed", rtt
		}
		return "", 0
	}
	d := net.Dialer{Timeout: e.plan.Timeout}
	c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("%s:%d", cidr.IPStr(ip), port))
	rtt := time.Since(t0)
	if err == nil {
		c.Close()
		return "open", rtt
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed", rtt
	}
	return "", 0
}

func (e *connectEngine) Close() {
	e.once.Do(func() { close(e.stop) })
	e.wg.Wait()
}

// tryTransparent probes one port through a transparent gateway (Tor
// TransPort). The gateway completes the TCP handshake itself, so connecting
// proves nothing; only bytes from the far end do. So a small request the
// service answers is sent (an HTTP HEAD, or a TLS ClientHello on TLS ports;
// services that speak first, like SSH, answer anyway) and:
//
//	data before the timeout          -> "open"   (the host exists)
//	closed with no data, quickly     -> "closed" (the target refused)
//	anything else                    -> no evidence
//
// When the target refuses, the exit sends CONNECTREFUSED and Tor closes the
// stream at once (one circuit round trip). Streams Tor could not open (exit
// timeouts, no route, circuit failures) are retried first, from 10s on, and
// then closed the same way, even to TEST-NET addresses; so only a close
// within transparentRefused counts.
func (e *connectEngine) tryTransparent(ctx context.Context, ip uint32, port uint16) (string, time.Duration) {
	t0 := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("%s:%d", cidr.IPStr(ip), port))
	if err != nil {
		return "", 0 // the gateway itself refused: no information about the target
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	c.SetDeadline(t0.Add(e.plan.Timeout))
	if _, err := c.Write(appProbe(port)); err != nil {
		return "", 0
	}
	var b [1]byte
	n, err := c.Read(b[:])
	rtt := time.Since(t0)
	switch {
	case n > 0:
		return "open", rtt
	case rtt < transparentRefused && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)):
		return "closed", rtt
	}
	return "", 0
}

// transparentRefused is how soon a close must come to mean "refused": under
// the 10s after which Tor starts retrying a stream it could not open (closes
// from those retries were measured at 13-23s, TEST-NET included). Not lower:
// under load real refusals take 3-5s and more.
const transparentRefused = 9 * time.Second

var tlsPorts = map[uint16]bool{443: true, 465: true, 636: true, 853: true, 993: true, 995: true, 8443: true, 9443: true}

// appProbe returns the first bytes sent to a port in transparent mode.
func appProbe(port uint16) []byte {
	if tlsPorts[port] {
		return tlsHello()
	}
	return []byte("HEAD / HTTP/1.0\r\n\r\n")
}

// tlsHello is a TLS ClientHello, captured once from crypto/tls.
var tlsHello = sync.OnceValue(func() []byte {
	var cc captureConn
	tls.Client(&cc, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}).Handshake()
	return cc.buf.Bytes()
})

// captureConn records what is written to it and reads nothing.
type captureConn struct{ buf bytes.Buffer }

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }
