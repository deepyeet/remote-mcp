package worker

import (
	"context"
	"testing"
	"time"
)

// Sync queue bound: ready sync acquire counts against total admitted
// bound (capacity+queue) and per-principal cap.
func TestR5SyncQueueBound(t *testing.T) {
	p := NewPool(PoolConfig{LightSlots: 1, HeavySlots: 1, MaxLightQueue: 4, MaxHeavyQueue: 4})
	// Fill total bound 1+4=5 with not-ready reservations from
	// distinct principals (per-principal cap is 3).
	var res []*QueueReservation
	for _, princ := range []string{"a", "b", "c", "d", "e"} {
		r, err := p.Reserve("light", princ)
		if err != nil {
			t.Fatalf("reserve %s: %v", princ, err)
		}
		res = append(res, r)
		defer r.Release()
	}
	if !p.QueueFull("light") {
		t.Fatal("QueueFull false at total bound")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := p.Acquire(ctx, "light", "carol"); err != ErrQueueFull {
		t.Fatalf("sync acquire past total bound: %v", err)
	}
	// Release one reservation: within bound, ready sync jumps
	// not-ready reservations for the free slot (round 4 headline).
	res[4].Release()
	rel, err := p.Acquire(ctx, "light", "carol")
	if err != nil {
		t.Fatalf("sync acquire within bound blocked: %v", err)
	}
	rel()
}
