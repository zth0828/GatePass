package web

import (
	"sync"
	"time"
)

// IdleTracker supervises automatic graceful shutdown of `gatepass serve` when
// idle. While any approval request (or enroll token) is active, the idle timer
// never fires. Once all active items settle, it waits PostDecisionGrace (so the
// phone browser finishes fetching and rendering the execution receipt) or
// IdleTimeout before invoking OnShutdown.
type IdleTracker struct {
	idleTimeout       time.Duration
	postDecisionGrace time.Duration
	activeCount       func() int
	onShutdown        func()

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
	settled bool
}

// NewIdleTracker creates an IdleTracker. If idleTimeout <= 0, auto-exit is disabled.
func NewIdleTracker(idleTimeout, postDecisionGrace time.Duration, activeCount func() int, onShutdown func()) *IdleTracker {
	if postDecisionGrace < 0 {
		postDecisionGrace = 0
	}
	return &IdleTracker{
		idleTimeout:       idleTimeout,
		postDecisionGrace: postDecisionGrace,
		activeCount:       activeCount,
		onShutdown:        onShutdown,
	}
}

// Start begins idle monitoring. Safe to call when disabled (no-op).
func (t *IdleTracker) Start() {
	if t == nil || t.idleTimeout <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	t.armLocked(t.idleTimeout)
}

// Stop cancels any armed timer and prevents future shutdown triggers.
func (t *IdleTracker) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

// NotifyActivity pauses shutdown while activeCount() > 0, or resets the idle
// timer when idle.
func (t *IdleTracker) NotifyActivity() {
	if t == nil || t.idleTimeout <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	if t.activeCount != nil && t.activeCount() > 0 {
		if t.timer != nil {
			t.timer.Stop()
			t.timer = nil
		}
		return
	}
	delay := t.idleTimeout
	if t.settled && t.postDecisionGrace > 0 && t.postDecisionGrace < delay {
		delay = t.postDecisionGrace
	}
	t.armLocked(delay)
}

// NotifySettled is called when a request (or enrollment) completes. If no
// active items remain, it arms the shorter post-decision grace window so the
// phone browser can finish loading the receipt before shutdown.
func (t *IdleTracker) NotifySettled() {
	if t == nil || t.idleTimeout <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	t.settled = true
	if t.activeCount != nil && t.activeCount() > 0 {
		if t.timer != nil {
			t.timer.Stop()
			t.timer = nil
		}
		return
	}
	delay := t.idleTimeout
	if t.postDecisionGrace > 0 && t.postDecisionGrace < delay {
		delay = t.postDecisionGrace
	}
	t.armLocked(delay)
}

func (t *IdleTracker) armLocked(d time.Duration) {
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(d, func() {
		t.mu.Lock()
		if t.stopped {
			t.mu.Unlock()
			return
		}
		if t.activeCount != nil && t.activeCount() > 0 {
			// Active request arrived right as timer fired; do not shut down.
			t.timer = nil
			t.mu.Unlock()
			return
		}
		t.stopped = true
		t.timer = nil
		cb := t.onShutdown
		t.mu.Unlock()
		if cb != nil {
			cb()
		}
	})
}
