package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// firstSecondaryPause is the pause after a secondary rate limit that
	// names no time: GitHub says to wait at least a minute.
	firstSecondaryPause = time.Minute

	// maxSecondaryPause caps the doubling GitHub asks for when a secondary
	// limit repeats: 60 seconds, then 2, 4, 8 and 16 minutes.
	maxSecondaryPause = 16 * time.Minute

	// maxPause bounds a pause GitHub names: a primary limit resets within
	// the hour, so a longer Retry-After or reset comes from a proxy or a
	// bug, and must not stop the installation for days.
	maxPause = time.Hour

	// maxSniffBytes bounds the body of a 403 read for its documentation_url;
	// GitHub's rate limit answer is a few hundred bytes.
	maxSniffBytes = 64 << 10
)

// Transport returns an http.RoundTripper that sends each request through
// base once the Limiter lets it through, and pauses the Limiter when
// GitHub's answer says to wait. Wrap every transport of the installation
// with the same Limiter. A nil base is http.DefaultTransport.
//
// A request waits for budget behind those of a lower priority and those of
// its own that arrived first. It fails before it is sent, with a
// *WaitError, while GitHub paused the installation or when its context's
// deadline comes before the budget frees up, and with its context's error
// when that ends while it waits. Its body is then closed, as the
// http.RoundTripper contract requires. Nothing is retried.
//
// A 429, or a 403 carrying Retry-After, x-ratelimit-remaining: 0 or a
// secondary rate limit's documentation_url, pauses the Limiter: for
// Retry-After seconds, until x-ratelimit-reset, or else 60 seconds, doubled
// on each new pause to at most 16 minutes; never past an hour. The answer
// reaches the caller byte for byte. A 403 for a missing permission pauses
// nothing.
//
// The base transport gets the request unchanged, on its own context, not
// the one a Trace hook returned.
func (l *Limiter) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{l: l, base: base}
}

type transport struct {
	l    *Limiter
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	p := priorityOf(ctx)
	hookCtx := ctx
	if t.l.trace.WaitStart != nil {
		hookCtx = t.l.trace.WaitStart(ctx, p)
	}
	start := time.Now()
	if err := t.l.acquire(ctx, p, costOf(req.Method)); err != nil {
		closeBody(req)
		t.l.waitDone(hookCtx, outcomeOf(err), time.Since(start))
		return nil, err
	}
	t.l.waitDone(hookCtx, OutcomeSent, time.Since(start))

	resp, err := t.base.RoundTrip(req)
	if err != nil {
		t.l.release()
		return nil, err
	}
	// Read the answer before freeing the slot, so a waiter let through by
	// the release never goes out after a 429.
	resp = t.l.observe(resp)
	t.l.release()
	if t.l.trace.Response != nil {
		t.l.trace.Response(ctx, answerOf(resp))
	}
	return resp, nil
}

func (l *Limiter) waitDone(ctx context.Context, outcome Outcome, waited time.Duration) {
	if l.trace.WaitDone != nil {
		l.trace.WaitDone(ctx, outcome, waited)
	}
}

func outcomeOf(err error) Outcome {
	var waitErr *WaitError
	switch {
	case errors.As(err, &waitErr) && waitErr.Reason == ReasonBudget:
		return OutcomeDeadline
	case errors.As(err, &waitErr):
		return OutcomePaused
	case errors.Is(err, context.DeadlineExceeded):
		return OutcomeDeadline
	}
	return OutcomeCanceled
}

// observe pauses the Limiter when resp is a rate limit, and returns resp
// with its body intact.
func (l *Limiter) observe(resp *http.Response) *http.Response {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusForbidden {
		l.clearStreak()
		return resp
	}
	now := time.Now()
	if d, ok := retryAfter(resp.Header.Get("Retry-After"), now); ok {
		l.pause(now, now.Add(min(d, maxPause)), ReasonRetryAfter)
		return resp
	}
	if resp.Header.Get("X-Ratelimit-Remaining") == "0" {
		if reset, ok := resetAt(resp.Header.Get("X-Ratelimit-Reset")); ok {
			if latest := now.Add(maxPause); reset.After(latest) {
				reset = latest
			}
			l.pause(now, reset, ReasonReset)
			return resp
		}
	}
	if resp.StatusCode == http.StatusForbidden {
		var secondary bool
		resp, secondary = sniffSecondary(resp)
		if !secondary {
			l.clearStreak()
			return resp
		}
	}
	l.pause(now, time.Time{}, ReasonSecondary)
	return resp
}

// retryAfter parses a Retry-After value: seconds, as GitHub sends it, or an
// HTTP date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 || n > int64(maxPause/time.Second) {
			return maxPause, n >= 0
		}
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

// resetAt parses x-ratelimit-reset, in UTC epoch seconds.
func resetAt(v string) (time.Time, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// sniffSecondary reports whether a 403 is a secondary rate limit, as
// go-github's CheckResponse does: by its documentation_url. It reads at
// most maxSniffBytes and gives resp back a body that still holds them.
func sniffSecondary(resp *http.Response) (*http.Response, bool) {
	head, _ := io.ReadAll(io.LimitReader(resp.Body, maxSniffBytes))
	resp.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), Closer: resp.Body}
	var answer struct {
		DocumentationURL string `json:"documentation_url"`
	}
	if json.Unmarshal(head, &answer) != nil {
		return resp, false
	}
	u := answer.DocumentationURL
	return resp, strings.HasSuffix(u, "secondary-rate-limits") || strings.HasSuffix(u, "#abuse-rate-limits")
}

type readCloser struct {
	io.Reader
	io.Closer
}

// pause starts or extends a pause, and refuses every request waiting. A
// secondary limit names no time, so its pause is computed here: 60 seconds,
// doubled for each new one in a row.
func (l *Limiter) pause(now, until time.Time, reason Reason) {
	var ev events
	l.mu.Lock()
	if reason == ReasonSecondary {
		// A 403 for a request sent before the pause began is the same
		// limit, not a new one.
		if !now.Before(l.pausedUntil) {
			l.streak++
		}
		// The streak is still 0 when the pause running is not a secondary one.
		doublings := min(max(l.streak-1, 0), 5)
		until = now.Add(min(firstSecondaryPause<<doublings, maxSecondaryPause))
	}
	if !until.After(now) || !until.After(l.pausedUntil) {
		l.mu.Unlock()
		return
	}
	l.pausedUntil, l.pauseReason = until, reason
	ev.pause, ev.until, ev.reason = true, until, reason
	for _, w := range l.queue {
		w.err = &WaitError{Until: until, Reason: reason}
		l.waiting[w.priority]--
		l.queueChangedLocked(&ev, w.priority)
		close(w.ready)
	}
	l.queue = nil
	l.mu.Unlock()
	l.emit(ev)
}

// clearStreak records an answer that is no rate limit, so the next
// secondary limit pauses for 60 seconds again. An answer during a pause is
// for a request sent before it, and says nothing of whether the limit ended.
func (l *Limiter) clearStreak() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !time.Now().Before(l.pausedUntil) {
		l.streak = 0
	}
}

// closeBody closes the body of a request RoundTrip does not send, as the
// http.RoundTripper contract requires.
func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
