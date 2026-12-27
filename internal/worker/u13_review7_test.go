package worker

import "testing"

// Pool FIFO (round 7): ready order decides grant order across
// principals. A1 and A2 ready before B1 must both be granted
// before B1; ring rotation previously granted B1 second.
func TestR7PoolReadyFIFOAcrossPrincipals(t *testing.T) {
	q := newFairQueue(1, 16)
	q.busy = 1
	q.busyByPrinc["holder"] = 1
	reserveReady := func(principal string) *QueueReservation {
		res, err := q.reserve(principal)
		if err != nil {
			t.Fatal(err)
		}
		q.mu.Lock()
		q.markReadyLocked(res.waiter)
		q.grantLocked()
		q.mu.Unlock()
		return res
	}
	a1 := reserveReady("alice")
	a2 := reserveReady("alice")
	b1 := reserveReady("bob")
	if a1.waiter.grantedFlag || a2.waiter.grantedFlag || b1.waiter.grantedFlag {
		t.Fatal("waiter granted while slot busy")
	}
	q.mu.Lock()
	q.releaseLocked("holder")
	q.mu.Unlock()
	if !a1.waiter.grantedFlag || a2.waiter.grantedFlag || b1.waiter.grantedFlag {
		t.Fatal("first grant was not A1")
	}
	q.mu.Lock()
	q.releaseLocked("alice")
	q.mu.Unlock()
	if !a2.waiter.grantedFlag || b1.waiter.grantedFlag {
		t.Fatal("ready FIFO violated: B1 granted before earlier-ready A2")
	}
	q.mu.Lock()
	q.releaseLocked("alice")
	q.mu.Unlock()
	if !b1.waiter.grantedFlag {
		t.Fatal("B1 not granted last")
	}
}
