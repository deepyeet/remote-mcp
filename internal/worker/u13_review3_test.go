package worker

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Queue reservation is atomic: filling slot+queue via Reserve makes
// the next Reserve fail immediately, and releasing a queued
// reservation frees its place (M2 round 3).
func TestR3QueueReservationAtomic(t *testing.T) {
	pool := NewPool(PoolConfig{LightSlots: 1, MaxLightQueue: 1, HeavySlots: 1, MaxHeavyQueue: 1})
	r1, err := pool.Reserve("light", "node:alice")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := pool.Reserve("light", "node:alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Reserve("light", "node:alice"); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("third reserve: %v, want ErrQueueFull", err)
	}
	// Releasing the queued reservation frees the queue place.
	r2.Release()
	r3, err := pool.Reserve("light", "node:alice")
	if err != nil {
		t.Fatalf("reserve after queued release: %v", err)
	}
	// Acquire on the granted reservation returns immediately.
	rel1, err := r1.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// r3 waits until rel1 is released.
	done := make(chan func(), 1)
	go func() {
		rel, err := r3.Acquire(context.Background())
		if err != nil {
			t.Error(err)
		}
		done <- rel
	}()
	select {
	case <-done:
		t.Fatal("queued reservation acquired while slot held")
	case <-time.After(50 * time.Millisecond):
	}
	rel1()
	select {
	case rel := <-done:
		rel()
	case <-time.After(2 * time.Second):
		t.Fatal("queued reservation never acquired")
	}
	// Double release / acquire-after-release are safe no-ops.
	r3.Release()
	r1.Release()
}
