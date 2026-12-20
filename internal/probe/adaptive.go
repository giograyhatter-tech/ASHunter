package probe

import (
	"context"
	"slices"
	"sync"
	"time"
)

// adaptive limits the connections in flight through Tor or a proxy and moves
// that limit with the latency of the answers. Too many connections slow the
// gateway down until real answers come too late to count (measured: at 512
// connections refusals that take 3-5s at 64 went past the 9s window, and a
// quarter of the hosts were missed); too few waste time on silent IPs.
//
// Every adaptEvery the median latency of the answers is compared with the
// best median seen recently (the latency of an idle gateway):
//
//	much slower than that  -> fewer connections (x0.7)
//	as fast, and the limit was reached -> more connections (+25%)
//
// Answers are scarce (most IPs are silent), so a few known responsive ports
// are probed on purpose as beacons, about one per second.
type adaptive struct {
	mu       sync.Mutex
	cond     *sync.Cond
	limit    int
	min, max int
	inflight int
	waited   bool
	samples  []time.Duration
	medians  []time.Duration // last window medians, for the baseline
}

const (
	adaptEvery      = 10 * time.Second
	adaptMinSamples = 5
	adaptKeep       = 30 // windows kept for the baseline (5 minutes)
)

func newAdaptive(max int) *adaptive {
	a := &adaptive{max: max, min: min(16, max), limit: min(64, max)}
	a.cond = sync.NewCond(&a.mu)
	return a
}

// Limit is the current number of connections allowed.
func (a *adaptive) Limit() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limit
}

func (a *adaptive) acquire(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() {
		a.mu.Lock()
		a.cond.Broadcast()
		a.mu.Unlock()
	})
	defer stop()
	a.mu.Lock()
	defer a.mu.Unlock()
	for a.inflight >= a.limit {
		if err := ctx.Err(); err != nil {
			return err
		}
		a.waited = true
		a.cond.Wait()
	}
	a.inflight++
	return nil
}

func (a *adaptive) release() {
	a.mu.Lock()
	a.inflight--
	a.cond.Signal()
	a.mu.Unlock()
}

// sample records how long an answer took (data, or a refusal).
func (a *adaptive) sample(d time.Duration) {
	a.mu.Lock()
	a.samples = append(a.samples, d)
	a.mu.Unlock()
}

// tick closes a window and moves the limit. It returns the new limit.
func (a *adaptive) tick() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	samples, saturated := a.samples, a.waited
	a.samples, a.waited = nil, false
	if len(samples) < adaptMinSamples {
		return a.limit // not enough answers to judge: keep it
	}
	med := median(samples)
	a.medians = append(a.medians, med)
	if len(a.medians) > adaptKeep {
		a.medians = a.medians[1:]
	}
	base := slices.Min(a.medians)
	old := a.limit
	a.limit = decide(a.limit, a.min, a.max, med, base, saturated)
	if a.limit > old {
		a.cond.Broadcast()
	}
	return a.limit
}

// decide is the rule of tick, kept apart to be tested.
func decide(limit, lo, hi int, med, base time.Duration, saturated bool) int {
	switch {
	case med > 2*base && med > base+750*time.Millisecond:
		return max(lo, limit*7/10)
	case saturated:
		return min(hi, limit+max(16, limit/4))
	}
	return limit
}

func median(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[len(s)/2]
}

// beacons are ports that recently answered with data, probed again to
// measure the gateway's latency.
type beacons struct {
	mu   sync.Mutex
	list []beacon
	next int
}

type beacon struct {
	ip   uint32
	port uint16
}

const maxBeacons = 32

func (b *beacons) add(ip uint32, port uint16) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.list) < maxBeacons {
		b.list = append(b.list, beacon{ip, port})
		return
	}
	b.list[b.next%maxBeacons] = beacon{ip, port} // replace the oldest
	b.next++
}

func (b *beacons) pick(i int) (beacon, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.list) == 0 {
		return beacon{}, false
	}
	return b.list[i%len(b.list)], true
}
