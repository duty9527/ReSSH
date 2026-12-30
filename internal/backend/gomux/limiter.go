package gomux

import (
	"context"
	"sync"

	"ssh-continue/internal/ipc"
)

const defaultMaxSessionsPerConn = 8

type limitWaiter struct {
	ready   chan struct{}
	granted bool
	removed bool
}

// sessionLimiter enforces a per-master-connection concurrency cap with a fair FIFO
// cancellable wait queue and AIMD dynamic quota adaptation when a remote server
// enforces a lower MaxSessions limit than maxLimit.
type sessionLimiter struct {
	mu             sync.Mutex
	maxLimit       int
	effectiveLimit int
	active         int
	cleanStreak    int
	closed         bool
	closeCh        chan struct{}
	releaseCh      chan struct{}
	queue          []*limitWaiter
}

func newSessionLimiter(limit int) *sessionLimiter {
	if limit <= 0 {
		limit = defaultMaxSessionsPerConn
	}
	return &sessionLimiter{
		maxLimit:       limit,
		effectiveLimit: limit,
		closeCh:        make(chan struct{}),
		releaseCh:      make(chan struct{}),
	}
}

// Acquire reserves one channel slot, waiting fairly in FIFO order if full.
// The returned release function is idempotent and must always be called when done.
func (l *sessionLimiter) Acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		ce := ipc.ClassifyError(err)
		ce.ResultUnknown = false
		return nil, ce
	}

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, &ipc.CodedError{
			Kind:      ipc.ErrConnectionLost,
			Code:      1,
			Retryable: false,
			Message:   "master SSH session is closed",
		}
	}
	if l.active < l.effectiveLimit && len(l.queue) == 0 {
		l.active++
		l.mu.Unlock()
		return l.makeRelease(), nil
	}

	w := &limitWaiter{ready: make(chan struct{})}
	l.queue = append(l.queue, w)
	closeCh := l.closeCh
	l.mu.Unlock()

	select {
	case <-w.ready:
		return l.makeRelease(), nil
	case <-closeCh:
		l.mu.Lock()
		granted := w.granted
		l.removeWaiterLocked(w)
		l.mu.Unlock()
		if granted {
			l.releaseOne()
		}
		return nil, &ipc.CodedError{
			Kind:      ipc.ErrConnectionLost,
			Code:      1,
			Retryable: false,
			Message:   "master SSH session closed while queued",
		}
	case <-ctx.Done():
		l.mu.Lock()
		granted := w.granted
		l.removeWaiterLocked(w)
		l.mu.Unlock()
		if granted {
			l.releaseOne()
		}
		ce := ipc.ClassifyError(ctx.Err())
		ce.ResultUnknown = false // never started on remote while waiting in local queue
		return nil, ce
	}
}

func (l *sessionLimiter) makeRelease() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			l.releaseOne()
		})
	}
}

func (l *sessionLimiter) notifyReleaseLocked() {
	close(l.releaseCh)
	l.releaseCh = make(chan struct{})
}

// ReleaseNotify returns a channel that closes as soon as any active channel slot is released
// or the limiter closes, allowing pre-execution quota backoff to wake immediately.
func (l *sessionLimiter) ReleaseNotify() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.closeCh
	}
	return l.releaseCh
}

// OnQuotaRejected dynamically lowers effectiveLimit when the remote sshd rejects a channel
// open with ssh.ResourceShortage, preventing repeated quota storms while preserving FIFO order.
func (l *sessionLimiter) OnQuotaRejected() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cleanStreak = 0
	if l.active > 1 && l.effectiveLimit > l.active-1 {
		l.effectiveLimit = l.active - 1
	} else if l.effectiveLimit > 1 && l.active <= 1 {
		l.effectiveLimit = 1
	}
}

// OnQuotaSuccess records a clean channel open and gently recovers effectiveLimit toward maxLimit.
func (l *sessionLimiter) OnQuotaSuccess() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.effectiveLimit >= l.maxLimit {
		return
	}
	l.cleanStreak++
	threshold := l.effectiveLimit * 2
	if threshold < 2 {
		threshold = 2
	}
	if l.cleanStreak >= threshold {
		l.effectiveLimit++
		l.cleanStreak = 0
		l.wakeWaitersLocked()
	}
}

func (l *sessionLimiter) wakeWaitersLocked() {
	if l.closed {
		return
	}
	for l.active < l.effectiveLimit && len(l.queue) > 0 {
		w := l.queue[0]
		l.queue[0] = nil
		l.queue = l.queue[1:]
		if w.removed {
			continue
		}
		l.active++
		w.granted = true
		close(w.ready)
	}
}

func (l *sessionLimiter) releaseOne() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active <= 0 {
		return
	}
	l.active--
	l.notifyReleaseLocked()
	l.wakeWaitersLocked()
}

func (l *sessionLimiter) removeWaiterLocked(target *limitWaiter) {
	if target.removed {
		return
	}
	target.removed = true
	for i, w := range l.queue {
		if w == target {
			copy(l.queue[i:], l.queue[i+1:])
			l.queue[len(l.queue)-1] = nil
			l.queue = l.queue[:len(l.queue)-1]
			return
		}
	}
}

// Close wakes all queued waiters and rejects future Acquire calls.
func (l *sessionLimiter) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	close(l.closeCh)
	l.queue = nil
	l.mu.Unlock()
}

func (l *sessionLimiter) stats() (active, queued, effective int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active, len(l.queue), l.effectiveLimit
}
