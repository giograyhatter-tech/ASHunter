package probe

import (
	"context"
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
	lim         *adaptive // through Tor or a proxy; nil on a direct route
	bcn         beacons
	addr        func(ip uint32, port uint16) string // where to connect (tests point it elsewhere)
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
	e.addr = func(ip uint32, port uint16) string { return fmt.Sprintf("%s:%d", cidr.IPStr(ip), port) }
	if socks != nil {
		cp := *socks
		cp.Timeout = plan.Timeout
		e.socks = &cp
	}
	if transparent || socks != nil {
		// Threads is the ceiling; the limit in use follows the latency.
		e.lim = newAdaptive(plan.Threads)
		e.wg.Add(2)
		go e.adapt()
		go e.beacon()
	}
	// Threads counts connections; each worker opens one per port at once.
	ports := max(1, len(plan.Ports))
	workers := (plan.Threads + ports - 1) / ports
	for i := 0; i < max(1, workers); i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// Concurrency is the number of connections currently allowed (0 when fixed).
func (e *connectEngine) Concurrency() int {
	if e.lim == nil {
		return 0
	}
	return e.lim.Limit()
}

func (e *connectEngine) adapt() {
	defer e.wg.Done()
	t := time.NewTicker(adaptEvery)
	defer t.Stop()
	for {
		select {
		case <-e.stop:
			return
		case <-t.C:
			e.lim.tick()
		}
	}
}

// beacon probes, about once a second, a port that answered with data, to
// measure the gateway's latency even when almost every IP is silent.
func (e *connectEngine) beacon() {
	defer e.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var running sync.WaitGroup
	defer running.Wait()
	for i := 0; ; i++ {
		select {
		case <-e.stop:
			cancel()
			return
		case <-t.C:
		}
		b, ok := e.bcn.pick(i)
		if !ok {
			continue
		}
		running.Add(1)
		go func() {
			defer running.Done()
			if state, rtt, _ := e.try(ctx, b.ip, b.port); state == "open" {
				e.lim.sample(rtt)
			}
		}()
	}
}

// probePort is one connection of the scan: limited, and measured.
func (e *connectEngine) probePort(ctx context.Context, ip uint32, port uint16) (string, time.Duration, string) {
	if e.lim != nil {
		if e.lim.acquire(ctx) != nil {
			return "", 0, ""
		}
		defer e.lim.release()
	}
	state, rtt, kind := e.try(ctx, ip, port)
	if e.lim != nil && state != "" {
		e.lim.sample(rtt)
		if state == "open" && rtt < 3*time.Second {
			e.bcn.add(ip, port)
		}
	}
	return state, rtt, kind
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
				state, rtt, kind := e.probePort(ctx, j.ip, p)
				if state == "" {
					return
				}
				mu.Lock()
				responded = true
				mu.Unlock()
				e.emit(Obs{IP: j.ip, Probe: TCPProbe(p), State: state, RTT: rtt, Opts: kind, TS: time.Now()})
			}(p)
		}
		wg.Wait()
		// The canary only matters when there is TCP evidence to judge.
		if responded && e.plan.Canary != 0 {
			if e.pace.Wait(ctx, 1) != nil {
				return
			}
			if state, rtt, _ := e.probePort(ctx, j.ip, e.plan.Canary); state != "" {
				e.emit(Obs{IP: j.ip, Probe: ProbeCanary, State: state, RTT: rtt, TS: time.Now()})
			}
		}
		e.emit(Obs{Idx: j.idx, IP: j.ip, Probe: ProbeDone, TS: time.Now()})
	}
}

func (e *connectEngine) try(ctx context.Context, ip uint32, port uint16) (string, time.Duration, string) {
	t0 := time.Now()
	if e.transparent {
		return e.tryTransparent(ctx, ip, port)
	}
	if e.socks != nil {
		c, rep, err := e.socks.Connect(ctx, cidr.IPStr(ip), port)
		rtt := time.Since(t0)
		if err != nil {
			return "", 0, ""
		}
		switch rep {
		case netx.RepOK:
			c.Close()
			return "open", rtt, ""
		case netx.RepRefused:
			return "closed", rtt, ""
		}
		return "", 0, ""
	}
	d := net.Dialer{Timeout: e.plan.Timeout}
	c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("%s:%d", cidr.IPStr(ip), port))
	rtt := time.Since(t0)
	if err == nil {
		c.Close()
		return "open", rtt, ""
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed", rtt, ""
	}
	return "", 0, ""
}

func (e *connectEngine) Close() {
	e.once.Do(func() { close(e.stop) })
	e.wg.Wait()
}

// tryTransparent probes one port through a transparent gateway (Tor
// TransPort). The gateway completes the TCP handshake itself, so connecting
// proves nothing; only the far end's answer does. Each port gets the first
// message of its usual protocol (see appprobe.go); services that speak first
// get time to send their banner, then the generic HTTP probe. Then:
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
func (e *connectEngine) tryTransparent(ctx context.Context, ip uint32, port uint16) (string, time.Duration, string) {
	t0 := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", e.addr(ip, port))
	if err != nil {
		return "", 0, "" // the gateway itself refused: no information about the target
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	end := t0.Add(e.plan.Timeout)
	c.SetDeadline(end)
	ap := probeFor(port)
	var b [16]byte
	var n int
	if ap.Banner {
		c.SetReadDeadline(minTime(t0.Add(bannerWait), end))
		n, err = c.Read(b[:])
		var ne net.Error
		if n == 0 && errors.As(err, &ne) && ne.Timeout() && time.Now().Before(end) && ctx.Err() == nil {
			// No banner yet: maybe not the usual service. Ask over HTTP and
			// keep listening (a late banner counts too).
			c.SetReadDeadline(end)
			if _, err = c.Write(httpReq.Payload(ip, port)); err == nil {
				n, err = c.Read(b[:])
			}
		}
	} else {
		payload := httpReq.Payload
		if ap.Payload != nil {
			payload = ap.Payload
		}
		// A write that fails is the far end hanging up already: judged below.
		if _, err = c.Write(payload(ip, port)); err == nil {
			n, err = c.Read(b[:])
		}
	}
	rtt := time.Since(t0)
	switch {
	case n > 0:
		return "open", rtt, answerKind(c, b[:], n, end)
	case rtt < transparentRefused && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)):
		return "closed", rtt, ""
	}
	return "", 0, ""
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// transparentRefused is how soon a close must come to mean "refused": under
// the 10s after which Tor starts retrying a stream it could not open (closes
// from those retries were measured at 13-23s, TEST-NET included). Not lower:
// under load real refusals take 3-5s and more.
const transparentRefused = 9 * time.Second

// answerKind tells what kind of service sent the first bytes of an answer
// (probe.KindHTTP, probe.KindTLS or ""). Those bytes may come in pieces: when
// they could still be the start of an HTTP or TLS answer, it waits a little
// more (at most 1s, never past end) for the rest.
func answerKind(c net.Conn, b []byte, n int, end time.Time) string {
	for n < 5 && couldBeKind(b[:n]) {
		c.SetReadDeadline(minTime(time.Now().Add(time.Second), end))
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			break
		}
	}
	return kindOf(b[:n])
}
