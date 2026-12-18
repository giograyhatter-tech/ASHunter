package probe

import (
	"context"
	"errors"
	"fmt"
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
	plan  Plan
	socks *netx.Socks
	pace  *pacer
	jobs  chan job
	out   chan Obs
	wg    sync.WaitGroup
	once  sync.Once
	stop  chan struct{}
}

type job struct {
	idx uint64
	ip  uint32
}

func newConnect(plan Plan, socks *netx.Socks) *connectEngine {
	if plan.Threads <= 0 {
		plan.Threads = 100
	}
	if plan.Timeout <= 0 {
		plan.Timeout = 3 * time.Second
	}
	e := &connectEngine{
		plan:  plan,
		socks: socks,
		pace:  newPacer(plan.Rate),
		jobs:  make(chan job, plan.Threads),
		out:   make(chan Obs, 4096),
		stop:  make(chan struct{}),
	}
	if socks != nil {
		cp := *socks
		cp.Timeout = plan.Timeout
		e.socks = &cp
	}
	for i := 0; i < plan.Threads; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

func (e *connectEngine) Name() string {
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
	ports := append([]uint16(nil), e.plan.Ports...)
	if e.plan.Canary != 0 {
		ports = append(ports, e.plan.Canary)
	}
	for {
		var j job
		select {
		case j = <-e.jobs:
		case <-e.stop:
			return
		}
		for _, p := range ports {
			if e.pace.Wait(ctx, 1) != nil {
				return
			}
			state, rtt := e.try(ctx, j.ip, p)
			if state == "" {
				continue
			}
			name := TCPProbe(p)
			if p == e.plan.Canary {
				name = ProbeCanary
			}
			e.emit(Obs{IP: j.ip, Probe: name, State: state, RTT: rtt, TS: time.Now()})
		}
		e.emit(Obs{Idx: j.idx, IP: j.ip, Probe: ProbeDone, TS: time.Now()})
	}
}

func (e *connectEngine) try(ctx context.Context, ip uint32, port uint16) (string, time.Duration) {
	t0 := time.Now()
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
