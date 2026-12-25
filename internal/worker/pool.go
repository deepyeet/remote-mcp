package worker

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrQueueFull indicates the bounded light or heavy slot queue is full
// or insufficient sync deadline remains after acquiring a slot.
var ErrQueueFull = errors.New("worker: queue full")

// PoolConfig configures the separate bounded light and heavy execution
// pools with per-principal round-robin fairness (plan section 5.2).
type PoolConfig struct {
	LightSlots    int
	HeavySlots    int
	MaxLightQueue int
	MaxHeavyQueue int
	// MinSyncRemaining is the fail-fast remaining sync budget threshold
	// after slot acquisition (plan M-01: default 5s).
	MinSyncRemaining time.Duration
	Now              func() time.Time
}

type slotWaiter struct {
	principal string
	granted   chan struct{}
	cancelled bool
	// grantedFlag is set under fairQueue.mu when the slot is handed
	// to this waiter (the channel close mirrors it for blocking
	// waits), so a queue reservation can tell a granted slot from a
	// still-queued place without racing the channel.
	grantedFlag bool
	// ready is false for a queue reservation whose job has not
	// finished ingest/submit yet: it holds a queue place but must
	// not consume a slot or head-of-line block ready work.
	ready bool
	// readySeq orders waiters by when they became ready, so a
	// reservation that turns ready late cannot jump work that was
	// ready earlier (ready FIFO, round 6).
	readySeq uint64
}

type fairQueue struct {
	mu       sync.Mutex
	capacity int
	maxQueue int
	busy     int
	queued   int
	order    []string                 // round-robin principal ring
	byPrinc  map[string][]*slotWaiter // FIFO per principal
	// busyByPrinc counts slot holders per principal: the
	// per-principal cap covers busy+queued admitted work, or a
	// principal converts queued places into busy holders and
	// admits past its cap (per-principal busy holders, round 6).
	busyByPrinc  map[string]int
	nextReadySeq uint64
}

func newFairQueue(capacity, maxQueue int) *fairQueue {
	return &fairQueue{
		capacity:    capacity,
		maxQueue:    maxQueue,
		byPrinc:     map[string][]*slotWaiter{},
		busyByPrinc: map[string]int{},
	}
}

// admittedLocked is the principal's total admitted work: busy slot
// holders plus queued waiters/reservations.
func (q *fairQueue) admittedLocked(principal string) int {
	return q.busyByPrinc[principal] + len(q.byPrinc[principal])
}

func (q *fairQueue) hasReadyLocked(principal string) bool {
	for _, w := range q.byPrinc[principal] {
		if w.ready && !w.cancelled {
			return true
		}
	}
	return false
}

// moveToReadyTailLocked moves principal behind every other
// principal with a ready waiter: ready arrival order, not
// reservation order, decides the ring position (ready FIFO).
func (q *fairQueue) moveToReadyTailLocked(principal string) {
	for i, p := range q.order {
		if p == principal {
			q.order = append(q.order[:i], q.order[i+1:]...)
			break
		}
	}
	insert := 0
	for i, p := range q.order {
		if q.hasReadyLocked(p) {
			insert = i + 1
		}
	}
	q.order = append(q.order, "")
	copy(q.order[insert+1:], q.order[insert:])
	q.order[insert] = principal
}

// markReadyLocked stamps the waiter's ready sequence and, when its
// principal had no ready waiter before, moves the principal to the
// tail of the ready segment of the ring.
func (q *fairQueue) markReadyLocked(w *slotWaiter) {
	if w.ready {
		return
	}
	hadReady := q.hasReadyLocked(w.principal)
	w.ready = true
	q.nextReadySeq++
	w.readySeq = q.nextReadySeq
	if !hadReady {
		q.moveToReadyTailLocked(w.principal)
	}
}

func (q *fairQueue) acquire(ctx context.Context, principal string) (func(), error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if principal == "" {
		principal = "_anon"
	}

	q.mu.Lock()
	if q.busy < q.capacity && !q.hasReadyWaiterLocked() {
		// A ready sync acquire may jump not-ready reservations
		// for a free slot, but it still counts against the
		// total admitted bound (capacity + queue) and the
		// per-principal cap: reservations already filling the
		// system must not let sync work exceed the bound by
		// the slot count (sync queue bound, round 5).
		if q.busy+q.queued >= q.capacity+q.maxQueue ||
			q.admittedLocked(principal) >= q.perPrincipalCap() {
			q.mu.Unlock()
			return nil, ErrQueueFull
		}
		q.busy++
		q.busyByPrinc[principal]++
		q.mu.Unlock()
		return q.makeRelease(principal), nil
	}
	if q.queued >= q.maxQueue || q.busy+q.queued >= q.capacity+q.maxQueue ||
		q.admittedLocked(principal) >= q.perPrincipalCap() {
		q.mu.Unlock()
		return nil, ErrQueueFull
	}
	w := &slotWaiter{
		principal: principal,
		granted:   make(chan struct{}),
	}
	if len(q.byPrinc[principal]) == 0 {
		q.order = append(q.order, principal)
	}
	q.byPrinc[principal] = append(q.byPrinc[principal], w)
	q.queued++
	q.markReadyLocked(w)
	q.grantLocked()
	q.mu.Unlock()

	select {
	case <-w.granted:
		return q.makeRelease(principal), nil
	case <-ctx.Done():
		q.mu.Lock()
		select {
		case <-w.granted:
			// Slot was handed to us concurrently with cancellation; hand it off immediately.
			q.releaseLocked(principal)
			q.mu.Unlock()
			return nil, ctx.Err()
		default:
			w.cancelled = true
			q.removeWaiterLocked(w)
			q.grantLocked()
			q.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

// QueueReservation is a queue place (or an immediately granted slot)
// held from submit time, before ingest/secrets/job creation, so a
// queue-full rejection is decided atomically at reservation instead
// of by a racy QueueFull snapshot followed by a later Acquire that
// fails after side effects (M2 round 3). The async worker consumes
// it with Acquire; Release returns the place/slot if the submission
// is rejected or replayed before launch. Exactly one of Acquire /
// Release takes effect; both are idempotent after that.
type QueueReservation struct {
	q         *fairQueue
	principal string
	waiter    *slotWaiter // nil when the slot was granted immediately

	mu       sync.Mutex
	consumed bool // Acquire or Release already ran
	release  func()
}

// reserve enqueues a waiter (or grants immediately) exactly like
// acquire, but returns without blocking: the place counts against
// the bounded queue from this moment.
func (q *fairQueue) reserve(principal string) (*QueueReservation, error) {
	if principal == "" {
		principal = "_anon"
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	// A reservation holds a queue place only; the slot is taken
	// when Acquire marks it ready, so ingest time never idles a
	// slot or blocks ready sync work (headline, round 4).
	if q.effectiveQueuedLocked() >= q.maxQueue || q.admittedLocked(principal) >= q.perPrincipalCap() {
		return nil, ErrQueueFull
	}
	w := &slotWaiter{principal: principal, granted: make(chan struct{})}
	if len(q.byPrinc[principal]) == 0 {
		q.order = append(q.order, principal)
	}
	q.byPrinc[principal] = append(q.byPrinc[principal], w)
	q.queued++
	return &QueueReservation{q: q, principal: principal, waiter: w}, nil
}

// Acquire blocks until the reserved place is granted a slot (or ctx
// ends) and returns the slot release func.
func (r *QueueReservation) Acquire(ctx context.Context) (func(), error) {
	if r == nil {
		return nil, ErrQueueFull
	}
	r.mu.Lock()
	if r.consumed {
		rel := r.release
		r.mu.Unlock()
		if rel != nil {
			return rel, nil
		}
		return nil, ErrQueueFull
	}
	r.consumed = true
	r.mu.Unlock()
	if r.waiter == nil {
		rel := r.q.makeRelease(r.principal)
		r.mu.Lock()
		r.release = rel
		r.mu.Unlock()
		return rel, nil
	}
	r.q.mu.Lock()
	r.q.markReadyLocked(r.waiter)
	r.q.grantLocked()
	r.q.mu.Unlock()
	select {
	case <-r.waiter.granted:
		rel := r.q.makeRelease(r.principal)
		r.mu.Lock()
		r.release = rel
		r.mu.Unlock()
		return rel, nil
	case <-ctx.Done():
		r.q.mu.Lock()
		select {
		case <-r.waiter.granted:
			r.q.releaseLocked(r.principal)
		default:
			r.waiter.cancelled = true
			r.q.removeWaiterLocked(r.waiter)
			r.q.grantLocked()
		}
		r.q.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Release returns an unconsumed reservation: a queued place is
// removed, a granted slot is handed to the next waiter.
func (r *QueueReservation) Release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.consumed {
		r.mu.Unlock()
		return
	}
	r.consumed = true
	r.mu.Unlock()
	if r.waiter == nil {
		r.q.makeRelease(r.principal)()
		return
	}
	r.q.mu.Lock()
	if r.waiter.grantedFlag {
		r.q.releaseLocked(r.principal)
	} else {
		r.waiter.cancelled = true
		r.q.removeWaiterLocked(r.waiter)
		r.q.grantLocked()
	}
	r.q.mu.Unlock()
}

func (q *fairQueue) removeWaiterLocked(target *slotWaiter) {
	list := q.byPrinc[target.principal]
	for i, w := range list {
		if w == target {
			list = append(list[:i], list[i+1:]...)
			q.queued--
			break
		}
	}
	if len(list) == 0 {
		delete(q.byPrinc, target.principal)
		for i, p := range q.order {
			if p == target.principal {
				q.order = append(q.order[:i], q.order[i+1:]...)
				break
			}
		}
	} else {
		q.byPrinc[target.principal] = list
	}
}

func (q *fairQueue) makeRelease(principal string) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			q.releaseLocked(principal)
			q.mu.Unlock()
		})
	}
}

// perPrincipalCap bounds one principal's share of the queue so a
// single submitter cannot fill every place and starve later
// principals (async queue per-principal, round 4).
func (q *fairQueue) perPrincipalCap() int {
	return (q.maxQueue+1)/2 + q.capacity
}

// effectiveQueuedLocked counts queue places beyond free slots: a
// not-ready reservation that could take a free slot when ready does
// not consume queue capacity, preserving slot+queue admission.
func (q *fairQueue) effectiveQueuedLocked() int {
	free := q.capacity - q.busy
	if free < 0 {
		free = 0
	}
	if q.queued <= free {
		return 0
	}
	return q.queued - free
}

func (q *fairQueue) hasReadyWaiterLocked() bool {
	for _, list := range q.byPrinc {
		for _, w := range list {
			if w.ready && !w.cancelled {
				return true
			}
		}
	}
	return false
}

// grantLocked hands free slots to ready waiters in strict
// ready-FIFO order: the waiter that became ready earliest is
// granted first, across and within principals (pool FIFO,
// round 7). Ring rotation let a later-ready waiter of another
// principal jump an earlier-ready waiter (A1, A2 ready before
// B1, yet B1 granted second); per-principal admission caps
// still bound one principal's share of the queue. Not-ready
// reservations are skipped without blocking.
func (q *fairQueue) grantLocked() {
	for q.busy < q.capacity {
		var best *slotWaiter
		for _, list := range q.byPrinc {
			for _, w := range list {
				if w.cancelled || !w.ready {
					continue
				}
				if best == nil || w.readySeq < best.readySeq {
					best = w
				}
			}
		}
		if best == nil {
			return
		}
		p := best.principal
		list := q.byPrinc[p]
		for i, w := range list {
			if w == best {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		q.queued--
		if len(list) > 0 {
			q.byPrinc[p] = list
		} else {
			delete(q.byPrinc, p)
			for i, op := range q.order {
				if op == p {
					q.order = append(q.order[:i], q.order[i+1:]...)
					break
				}
			}
		}
		q.busy++
		q.busyByPrinc[p]++
		best.grantedFlag = true
		close(best.granted)
	}
}

// releaseLocked frees one slot and promotes the next ready waiter.
func (q *fairQueue) releaseLocked(principal string) {
	if q.busy > 0 {
		q.busy--
	}
	if q.busyByPrinc[principal] > 0 {
		q.busyByPrinc[principal]--
		if q.busyByPrinc[principal] == 0 {
			delete(q.busyByPrinc, principal)
		}
	}
	q.grantLocked()
}

func (q *fairQueue) stats() (busy, capacity, queued int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.busy, q.capacity, q.queued
}

// Pool manages separate light and heavy execution slot pools with
// bounded per-principal round-robin queues.
type Pool struct {
	light            *fairQueue
	heavy            *fairQueue
	minSyncRemaining time.Duration
	now              func() time.Time
}

// NewPool creates a slot pool with validated bounds.
func NewPool(cfg PoolConfig) *Pool {
	if cfg.LightSlots < 1 {
		cfg.LightSlots = 2
	}
	if cfg.HeavySlots < 1 {
		cfg.HeavySlots = 1
	}
	if cfg.MaxLightQueue < 1 {
		cfg.MaxLightQueue = 16
	}
	if cfg.MaxHeavyQueue < 1 {
		cfg.MaxHeavyQueue = 16
	}
	if cfg.MinSyncRemaining <= 0 {
		cfg.MinSyncRemaining = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Pool{
		light:            newFairQueue(cfg.LightSlots, cfg.MaxLightQueue),
		heavy:            newFairQueue(cfg.HeavySlots, cfg.MaxHeavyQueue),
		minSyncRemaining: cfg.MinSyncRemaining,
		now:              cfg.Now,
	}
}

// Acquire reserves a slot in the named pool ("light" or "heavy").
func (p *Pool) Acquire(ctx context.Context, slot, principal string) (func(), error) {
	switch slot {
	case "light":
		return p.light.acquire(ctx, principal)
	case "heavy":
		return p.heavy.acquire(ctx, principal)
	default:
		return nil, ErrInvalidFrame
	}
}

// Reserve atomically takes a queue place (or a slot) in the named
// pool without blocking, or returns ErrQueueFull. See
// QueueReservation (M2 round 3).
func (p *Pool) Reserve(slot, principal string) (*QueueReservation, error) {
	switch slot {
	case "light":
		return p.light.reserve(principal)
	case "heavy":
		return p.heavy.reserve(principal)
	default:
		return nil, ErrInvalidFrame
	}
}

// QueueFull reports whether a new arrival for slot would be refused
// immediately (all slots busy and the bounded queue full), so callers
// can reject before ingest or other side effects (M2 round 2). It is
// a snapshot: the queue can still fill before Acquire.
func (p *Pool) QueueFull(slot string) bool {
	var q *fairQueue
	switch slot {
	case "light":
		q = p.light
	case "heavy":
		q = p.heavy
	default:
		return true
	}
	busy, capacity, queued := q.stats()
	return busy+queued >= capacity+q.maxQueue
}

// AcquireSync reserves a light slot for a sync tool bounded by deadline,
// enforcing plan M-01 fail-fast: if fewer than MinSyncRemaining (5s)
// remain after acquiring the slot, releases the slot immediately and
// returns ErrQueueFull so the worker is never dispatched on a doomed budget.
func (p *Pool) AcquireSync(ctx context.Context, principal string, deadline time.Time) (func(), time.Duration, error) {
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	release, err := p.light.acquire(waitCtx, principal)
	if err != nil {
		return nil, 0, err
	}
	remaining := deadline.Sub(p.now())
	if remaining < p.minSyncRemaining {
		release()
		return nil, remaining, ErrQueueFull
	}
	return release, remaining, nil
}

// PoolStats reports current slot occupancy and queue depths.
type PoolStats struct {
	LightBusy  int
	LightSlots int
	LightQueue int
	HeavyBusy  int
	HeavySlots int
	HeavyQueue int
}

// Stats returns a snapshot of light and heavy pool utilization.
func (p *Pool) Stats() PoolStats {
	lb, lc, lq := p.light.stats()
	hb, hc, hq := p.heavy.stats()
	return PoolStats{
		LightBusy: lb, LightSlots: lc, LightQueue: lq,
		HeavyBusy: hb, HeavySlots: hc, HeavyQueue: hq,
	}
}
