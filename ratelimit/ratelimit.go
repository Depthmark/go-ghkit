// Package ratelimit paces one GitHub App installation's requests within a
// budget the service names, and stops sending when GitHub says to wait. It
// fills a gap in go-github, which refuses a call only after it saw a limit,
// one client at a time, and neither paces, caps nor orders requests; GitHub
// warns that requests sent while limited may get an integration banned.
//
// Build one Limiter per installation, since GitHub counts its limits per
// installation, and wrap each of that installation's transports with it.
// A request waits for budget in the order of the priority on its context,
// or fails at once with a *WaitError when GitHub paused the installation,
// so the service can requeue the work. Nothing is retried, and nothing
// sleeps through a pause. Its Trace also reports what GitHub's headers say
// of each answer, so a service sees GitHub's own count before a limit.
//
// The package imports the standard library only.
package ratelimit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	// readCost and writeCost are GitHub's documented charges against its
	// 900 points a minute per installation: 1 for GET, HEAD and OPTIONS, 5
	// for any other method.
	readCost  = 1
	writeCost = 5

	// window is the span GitHub's points budget covers. The Limiter counts
	// the points of the last window, so no minute ever spends more than the
	// budget, whatever the request rate.
	window = time.Minute

	// maxPointsPerMinute bounds the log of spent points, one entry per
	// request: GitHub allows 900, and GitHub Enterprise Server lets an
	// administrator raise it.
	maxPointsPerMinute = 10000

	// maxMaxInFlight bounds MaxInFlight: GitHub allows 100 concurrent
	// requests, and GitHub Enterprise Server lets an administrator raise it.
	maxMaxInFlight = 1000
)

// ErrInvalidConfig marks a Config that New refuses.
var ErrInvalidConfig = errors.New("invalid rate limit configuration")

// Priority orders the requests waiting for budget: a lower one goes first,
// and requests of one priority go in their order of arrival. A request
// without one has priority 0.
type Priority int

type priorityKey struct{}

// WithPriority returns ctx carrying priority p for the requests sent on it.
func WithPriority(ctx context.Context, p Priority) context.Context {
	return context.WithValue(ctx, priorityKey{}, p)
}

func priorityOf(ctx context.Context) Priority {
	p, _ := ctx.Value(priorityKey{}).(Priority)
	return p
}

// Reason says why a request may not be sent yet.
type Reason string

const (
	// ReasonRetryAfter is a pause for as long as GitHub's Retry-After said.
	ReasonRetryAfter Reason = "retry_after"
	// ReasonReset is a pause until x-ratelimit-reset, GitHub having
	// answered with x-ratelimit-remaining: 0.
	ReasonReset Reason = "reset"
	// ReasonSecondary is a pause after a secondary rate limit that named no
	// time: 60 seconds, doubled on each new one, to at most 16 minutes.
	ReasonSecondary Reason = "secondary"
	// ReasonBudget is a request whose context ends before the budget frees
	// up for it. It pauses nothing.
	ReasonBudget Reason = "budget"
)

// Outcome says how a request's wait ended.
type Outcome string

const (
	// OutcomeSent is a request let through to the base transport.
	OutcomeSent Outcome = "sent"
	// OutcomePaused is a request refused because GitHub paused the
	// installation, on arrival or while it waited.
	OutcomePaused Outcome = "paused"
	// OutcomeDeadline is a request whose context's deadline passed, or
	// would pass before the budget frees up.
	OutcomeDeadline Outcome = "deadline"
	// OutcomeCanceled is a request whose context was cancelled while it
	// waited.
	OutcomeCanceled Outcome = "canceled"
)

// WaitError is a request refused before it was sent: GitHub paused the
// installation until Until, or the budget frees up at Until, after the
// request's deadline. Requeue the work for Until.
type WaitError struct {
	Until  time.Time
	Reason Reason
}

func (e *WaitError) Error() string {
	if e.Reason == ReasonBudget {
		return fmt.Sprintf("GitHub rate limit: the budget frees up at %s, after the request's deadline", e.Until.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("GitHub rate limit: the installation is paused until %s (%s)", e.Until.UTC().Format(time.RFC3339), e.Reason)
}

// Trace receives a Limiter's events, so a service builds its own spans and
// metrics. Every field is optional. No argument carries a request, a header
// or a credential.
type Trace struct {
	// WaitStart runs when a request arrives, on its context, before it waits
	// for budget. The context it returns goes to WaitDone; the base
	// transport still gets the request's own.
	WaitStart func(ctx context.Context, p Priority) context.Context
	// WaitDone runs when the wait ends, with the context WaitStart returned,
	// how it ended and how long it took.
	WaitDone func(ctx context.Context, outcome Outcome, waited time.Duration)
	// Queue reports how many requests wait at priority p, after each change.
	Queue func(p Priority, waiting int)
	// Budget reports the points left in the last minute, after each request
	// is let through.
	Budget func(left int)
	// Pause reports each pause GitHub's answer starts or extends, with its
	// end and its reason.
	Pause func(until time.Time, reason Reason)
	// Response reports what GitHub's headers say of each answer the base
	// transport returns, on the request's own context, before the answer
	// reaches the caller. A request refused before it is sent, or one the
	// base transport fails, reports none.
	Response func(ctx context.Context, a Answer)
}

// Config is a Limiter's budget.
type Config struct {
	// PointsPerMinute is what the installation's requests may spend in any
	// minute: 1 point for GET, HEAD and OPTIONS, 5 for any other method.
	// GitHub allows 900. A service with several replicas gives each a share.
	PointsPerMinute int
	// MaxInFlight caps the requests sent and not yet answered. GitHub
	// allows 100, shared with GraphQL.
	MaxInFlight int
	// Trace receives the Limiter's events. New copies it.
	Trace *Trace
}

// Limiter paces one installation's requests. It is safe for concurrent use.
type Limiter struct {
	budget      int
	maxInFlight int
	trace       Trace

	mu          sync.Mutex
	spent       []spend          // guarded by mu: the last window's requests, oldest first
	spentPoints int              // guarded by mu: the sum of spent
	inFlight    int              // guarded by mu
	queue       []*waiter        // guarded by mu: by priority, then arrival
	waiting     map[Priority]int // guarded by mu: len(queue) by priority
	seq         uint64           // guarded by mu: the next arrival's number
	pausedUntil time.Time        // guarded by mu
	pauseReason Reason           // guarded by mu
	streak      int              // guarded by mu: secondary pauses in a row
}

type spend struct {
	at   time.Time
	cost int
}

type waiter struct {
	priority Priority
	seq      uint64
	cost     int
	ready    chan struct{} // closed when the waiter leaves the queue
	err      error         // set before ready closes, when it was refused
}

// New returns a Limiter for cfg. It refuses a budget under one write's 5
// points or over 10,000, and a cap on requests in flight under 1 or over
// 1,000, with ErrInvalidConfig.
func New(cfg Config) (*Limiter, error) {
	if cfg.PointsPerMinute < writeCost || cfg.PointsPerMinute > maxPointsPerMinute {
		return nil, fmt.Errorf("%w: PointsPerMinute must be from %d, one write, to %d (got %d)",
			ErrInvalidConfig, writeCost, maxPointsPerMinute, cfg.PointsPerMinute)
	}
	if cfg.MaxInFlight < 1 || cfg.MaxInFlight > maxMaxInFlight {
		return nil, fmt.Errorf("%w: MaxInFlight must be from 1 to %d (got %d)", ErrInvalidConfig, maxMaxInFlight, cfg.MaxInFlight)
	}
	l := &Limiter{budget: cfg.PointsPerMinute, maxInFlight: cfg.MaxInFlight, waiting: make(map[Priority]int)}
	if cfg.Trace != nil {
		// A copy: a caller that changes its Trace later cannot race the Limiter.
		l.trace = *cfg.Trace
	}
	return l, nil
}

// costOf is GitHub's charge for a request of method.
func costOf(method string) int {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return readCost
	}
	return writeCost
}

// events are the hook calls a change under mu leads to, made after mu is
// released, so a slow hook never holds the Limiter.
type events struct {
	queue  []Priority // priorities whose count changed
	budget bool
	pause  bool
	counts map[Priority]int
	left   int
	until  time.Time
	reason Reason
}

func (l *Limiter) queueChangedLocked(ev *events, p Priority) {
	if ev.counts == nil {
		ev.counts = make(map[Priority]int)
	}
	ev.queue = append(ev.queue, p)
	ev.counts[p] = l.waiting[p]
}

func (l *Limiter) emit(ev events) {
	if l.trace.Queue != nil {
		for _, p := range ev.queue {
			l.trace.Queue(p, ev.counts[p])
		}
	}
	if ev.budget && l.trace.Budget != nil {
		l.trace.Budget(ev.left)
	}
	if ev.pause && l.trace.Pause != nil {
		l.trace.Pause(ev.until, ev.reason)
	}
}

// acquire waits until a request of cost may be sent, and takes its points
// and its slot. It fails at once while the installation is paused, or when
// ctx ends before the budget frees up.
func (l *Limiter) acquire(ctx context.Context, p Priority, cost int) error {
	var ev events
	l.mu.Lock()
	now := time.Now()
	if now.Before(l.pausedUntil) {
		err := &WaitError{Until: l.pausedUntil, Reason: l.pauseReason}
		l.mu.Unlock()
		return err
	}
	l.expireLocked(now)
	if len(l.queue) == 0 && l.canSendLocked(cost) {
		l.takeLocked(&ev, now, cost)
		l.mu.Unlock()
		l.emit(ev)
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok {
		if free, wait := l.freeAtLocked(now, cost); wait && free.After(deadline) {
			l.mu.Unlock()
			return &WaitError{Until: free, Reason: ReasonBudget}
		}
	}
	w := &waiter{priority: p, seq: l.seq, cost: cost, ready: make(chan struct{})}
	l.seq++
	i, _ := slices.BinarySearchFunc(l.queue, w, compareWaiters)
	l.queue = slices.Insert(l.queue, i, w)
	l.waiting[p]++
	l.queueChangedLocked(&ev, p)
	l.mu.Unlock()
	l.emit(ev)

	for {
		// Wake when the budget frees up for this request; a slot freed or
		// a waiter ahead let through wakes the queue through dispatch.
		l.mu.Lock()
		free, wait := l.freeAtLocked(time.Now(), cost)
		l.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if wait {
			timer = time.NewTimer(time.Until(free))
			timeout = timer.C
		}
		select {
		case <-w.ready:
			stop(timer)
			return w.err
		case <-ctx.Done():
			stop(timer)
			if l.leave(w) {
				return fmt.Errorf("waiting for GitHub rate limit budget: %w", ctx.Err())
			}
			// Let through while ctx ended: send it, and the base transport
			// fails at once on ctx.
			<-w.ready
			return w.err
		case <-timeout:
			l.dispatch()
		}
	}
}

func stop(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

func compareWaiters(a, b *waiter) int {
	if c := cmp.Compare(a.priority, b.priority); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

// leave takes w out of the queue, and reports false when it had already
// left it.
func (l *Limiter) leave(w *waiter) bool {
	var ev events
	l.mu.Lock()
	i := slices.Index(l.queue, w)
	if i < 0 {
		l.mu.Unlock()
		return false
	}
	l.queue = slices.Delete(l.queue, i, i+1)
	l.waiting[w.priority]--
	l.queueChangedLocked(&ev, w.priority)
	// The head may have changed.
	l.dispatchLocked(&ev, time.Now())
	l.mu.Unlock()
	l.emit(ev)
	return true
}

// dispatch lets through the waiters at the head of the queue that the
// budget and the cap on requests in flight allow.
func (l *Limiter) dispatch() {
	var ev events
	l.mu.Lock()
	l.dispatchLocked(&ev, time.Now())
	l.mu.Unlock()
	l.emit(ev)
}

func (l *Limiter) dispatchLocked(ev *events, now time.Time) {
	l.expireLocked(now)
	// A pause empties the queue, so a waiter here arrived after it ended.
	for len(l.queue) > 0 && l.canSendLocked(l.queue[0].cost) {
		w := l.queue[0]
		l.queue = slices.Delete(l.queue, 0, 1)
		l.waiting[w.priority]--
		l.queueChangedLocked(ev, w.priority)
		l.takeLocked(ev, now, w.cost)
		close(w.ready)
	}
}

// release frees the slot of a request that was answered or failed.
func (l *Limiter) release() {
	var ev events
	l.mu.Lock()
	l.inFlight--
	l.dispatchLocked(&ev, time.Now())
	l.mu.Unlock()
	l.emit(ev)
}

func (l *Limiter) canSendLocked(cost int) bool {
	return l.inFlight < l.maxInFlight && l.spentPoints+cost <= l.budget
}

func (l *Limiter) takeLocked(ev *events, now time.Time, cost int) {
	l.inFlight++
	l.spent = append(l.spent, spend{at: now, cost: cost})
	l.spentPoints += cost
	ev.budget, ev.left = true, l.budget-l.spentPoints
}

// expireLocked forgets the requests sent a window or more ago.
func (l *Limiter) expireLocked(now time.Time) {
	n := 0
	for n < len(l.spent) && !now.Before(l.spent[n].at.Add(window)) {
		l.spentPoints -= l.spent[n].cost
		n++
	}
	l.spent = slices.Delete(l.spent, 0, n)
}

// freeAtLocked returns when the budget has room for cost, and false when it
// has room now.
func (l *Limiter) freeAtLocked(now time.Time, cost int) (time.Time, bool) {
	l.expireLocked(now)
	over := l.spentPoints + cost - l.budget
	if over <= 0 {
		return time.Time{}, false
	}
	for _, s := range l.spent {
		over -= s.cost
		if over <= 0 {
			return s.at.Add(window), true
		}
	}
	// New refuses a budget under one request's cost, so the whole log
	// always makes room before this.
	return time.Time{}, false
}
