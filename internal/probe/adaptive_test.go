package probe

import (
	"context"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	ms := time.Millisecond
	cases := []struct {
		name      string
		limit     int
		med, base time.Duration
		saturated bool
		want      int
	}{
		{"idle and saturated: grow", 64, 400 * ms, 350 * ms, true, 80},
		{"idle, not saturated: hold", 64, 400 * ms, 350 * ms, false, 64},
		{"latency doubled: shrink", 256, 3 * time.Second, 400 * ms, true, 179},
		{"small jitter is not congestion", 128, 700 * ms, 300 * ms, true, 160},
		{"never below the floor", 20, 5 * time.Second, 300 * ms, false, 16},
		{"never above the ceiling", 500, 300 * ms, 300 * ms, true, 512},
	}
	for _, c := range cases {
		if got := decide(c.limit, 16, 512, c.med, c.base, c.saturated); got != c.want {
			t.Errorf("%s: decide = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestAdaptiveLimitsAndTicks(t *testing.T) {
	a := newAdaptive(512)
	if a.Limit() != 64 {
		t.Fatalf("start = %d", a.Limit())
	}
	ctx := context.Background()
	for i := 0; i < 64; i++ {
		if err := a.acquire(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// The 65th waits until one is released.
	done := make(chan struct{})
	go func() { a.acquire(ctx); close(done) }()
	select {
	case <-done:
		t.Fatal("acquired above the limit")
	case <-time.After(50 * time.Millisecond):
	}
	a.release()
	<-done

	// A cancelled context gives up.
	cctx, cancel := context.WithCancel(ctx)
	errc := make(chan error)
	go func() { errc <- a.acquire(cctx) }()
	cancel()
	if err := <-errc; err == nil {
		t.Fatal("acquire ignored the cancelled context")
	}

	// Fast answers and waiting workers: the limit grows.
	for i := 0; i < 10; i++ {
		a.sample(300 * time.Millisecond)
	}
	if got := a.tick(); got != 80 {
		t.Fatalf("after a good window: %d, want 80", got)
	}
	// Answers four times slower: it shrinks.
	for i := 0; i < 10; i++ {
		a.sample(1200 * time.Millisecond)
	}
	if got := a.tick(); got != 56 {
		t.Fatalf("after a slow window: %d, want 56", got)
	}
	// Too few answers: no change.
	a.sample(5 * time.Second)
	if got := a.tick(); got != 56 {
		t.Fatalf("with one sample: %d, want 56", got)
	}
}
