package worker

import (
	"context"
	"testing"
	"time"
)

func TestR4PoolPerPrincipalCapAndHeadline(t *testing.T) {
	p := NewPool(PoolConfig{LightSlots: 1, HeavySlots: 1, MaxLightQueue: 4, MaxHeavyQueue: 4})
	// One principal may hold at most ceil(4/2)+1=3 places.
	r1, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r1.Release()
	r2, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Release()
	r3, err := p.Reserve("light", "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Release()
	if _, err := p.Reserve("light", "alice"); err != ErrQueueFull {
		t.Fatalf("fourth alice reservation: %v", err)
	}
	rb, err := p.Reserve("light", "bob")
	if err != nil {
		t.Fatalf("bob starved by alice queue fill: %v", err)
	}
	defer rb.Release()
	// Not-ready reservations do not block a ready sync acquire.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rel, err := p.Acquire(ctx, "light", "carol")
	if err != nil {
		t.Fatalf("ready acquire blocked by not-ready reservations: %v", err)
	}
	rel()
	// Bob's reservation, once ready, takes the freed slot.
	rel2, err := rb.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rel2()
}

func TestR4CancelReasonToken(t *testing.T) {
	if got := sanitizeCancelReason("/home/user/secret hunter2"); got != "cancelled" {
		t.Fatalf("cancel reason leaked: %q", got)
	}
	if got := sanitizeCancelReason("job_cancelled"); got != "job_cancelled" {
		t.Fatalf("token reason changed: %q", got)
	}
}
