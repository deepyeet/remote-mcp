package worker

import (
	"context"
	"testing"
	"time"
)

// Per-principal cap counts busy holders, not just queued waiters:
// a principal holding both slots plus a full queue share must not
// admit more by converting queued places into busy holders.
func TestR6PerPrincipalBusyHoldersCounted(t *testing.T) {
	p := NewPool(PoolConfig{LightSlots: 2, HeavySlots: 1, MaxLightQueue: 4, MaxHeavyQueue: 4})
	// cap = (4+1)/2 + 2 = 4 admitted per principal.
	ctx := context.Background()
	r1, err := p.Acquire(ctx, "light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	r2, err := p.Acquire(ctx, "light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r2()
	// Two busy + two queued = cap. Third queue place refused.
	q1, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer q1.Release()
	q2, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer q2.Release()
	if _, err := p.Reserve("light", "alice"); err != ErrQueueFull {
		t.Fatalf("reserve past busy+queued cap: %v, want ErrQueueFull", err)
	}
	// Bob still gets a place.
	qb, err := p.Reserve("light", "bob")
	if err != nil {
		t.Fatalf("bob reserve starved: %v", err)
	}
	defer qb.Release()
	// Sync acquire for alice also refused (busy holders counted).
	sctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := p.Acquire(sctx, "light", "alice"); err != ErrQueueFull {
		t.Fatalf("sync acquire past busy+queued cap: %v, want ErrQueueFull", err)
	}
}

// Ready FIFO: a not-ready reservation that becomes ready later must
// not jump a waiter that was ready earlier; same within a principal.
func TestR6FairQueueReadyFIFO(t *testing.T) {
	p := NewPool(PoolConfig{LightSlots: 1, HeavySlots: 1, MaxLightQueue: 8, MaxHeavyQueue: 8})
	ctx := context.Background()
	hold, err := p.Acquire(ctx, "light", "holder")
	if err != nil {
		t.Fatal(err)
	}
	// Alice reserves first but is not ready; Bob reserves and
	// becomes ready (blocks in Acquire).
	ra, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	rb, err := p.Reserve("light", "bob")
	if err != nil {
		t.Fatal(err)
	}
	granted := make(chan string, 2)
	go func() {
		rel, err := rb.Acquire(ctx)
		if err == nil {
			granted <- "bob"
			time.Sleep(20 * time.Millisecond)
			rel()
		}
	}()
	time.Sleep(30 * time.Millisecond) // bob ready first
	go func() {
		rel, err := ra.Acquire(ctx)
		if err == nil {
			granted <- "alice"
			rel()
		}
	}()
	time.Sleep(30 * time.Millisecond) // alice ready second
	hold()
	first := <-granted
	second := <-granted
	if first != "bob" || second != "alice" {
		t.Fatalf("ready FIFO violated: grant order %s then %s, want bob then alice", first, second)
	}

	// Within one principal: second reservation ready first wins.
	p2 := NewPool(PoolConfig{LightSlots: 1, HeavySlots: 1, MaxLightQueue: 8, MaxHeavyQueue: 8})
	hold2, err := p2.Acquire(ctx, "light", "holder")
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := p2.Reserve("light", "alice")
	r2, _ := p2.Reserve("light", "alice")
	order := make(chan string, 2)
	go func() {
		rel, err := r2.Acquire(ctx)
		if err == nil {
			order <- "r2"
			time.Sleep(20 * time.Millisecond)
			rel()
		}
	}()
	time.Sleep(30 * time.Millisecond)
	go func() {
		rel, err := r1.Acquire(ctx)
		if err == nil {
			order <- "r1"
			rel()
		}
	}()
	time.Sleep(30 * time.Millisecond)
	hold2()
	if got := <-order; got != "r2" {
		t.Fatalf("within-principal ready FIFO: first grant %s, want r2", got)
	}
	if got := <-order; got != "r1" {
		t.Fatalf("within-principal ready FIFO: second grant %s, want r1", got)
	}
}
