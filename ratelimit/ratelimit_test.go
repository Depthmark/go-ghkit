package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fakeBase records the requests it receives and answers each with answer,
// or 200. When hold is set, each request waits for it to close.
type fakeBase struct {
	answer func(n int, r *http.Request) *http.Response
	hold   chan struct{}

	mu       sync.Mutex
	sent     []string          // guarded by mu: each request's X-Test-Name, in order
	times    []time.Time       // guarded by mu
	ctxs     []context.Context // guarded by mu
	inFlight int               // guarded by mu
	peak     int               // guarded by mu
}

func (b *fakeBase) RoundTrip(r *http.Request) (*http.Response, error) {
	b.mu.Lock()
	n := len(b.sent)
	b.sent = append(b.sent, r.Header.Get("X-Test-Name"))
	b.times = append(b.times, time.Now())
	b.ctxs = append(b.ctxs, r.Context())
	b.inFlight++
	b.peak = max(b.peak, b.inFlight)
	b.mu.Unlock()
	if b.hold != nil {
		<-b.hold
	}
	b.mu.Lock()
	b.inFlight--
	b.mu.Unlock()
	if b.answer != nil {
		return b.answer(n, r), nil
	}
	return answer(http.StatusOK, nil, ""), nil
}

func (b *fakeBase) names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.sent)
}

func (b *fakeBase) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sent)
}

func answer(status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

// closeRecorder is a request body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (b *closeRecorder) Close() error {
	b.closed.Store(true)
	return nil
}

func newLimiter(t *testing.T, points, inFlight int, trace *Trace) *Limiter {
	t.Helper()
	l, err := New(Config{PointsPerMinute: points, MaxInFlight: inFlight, Trace: trace})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

// send sends one request named name through rt, with a body when one is
// given, and reads and closes the answer's body.
func send(ctx context.Context, rt http.RoundTripper, method, name string, body io.ReadCloser) (status int, answerBody string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com/repos/depthmark/go-ghkit/check-runs", body)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("X-Test-Name", name)
	req.Header.Set("Authorization", "Bearer ghs_secret")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func TestLimiter_SpendsTheBudgetOfAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &fakeBase{}
		rt := newLimiter(t, 750, 200, nil).Transport(base)
		start := time.Now()

		var wg sync.WaitGroup
		for i := range 151 {
			wg.Go(func() {
				if _, _, err := send(t.Context(), rt, http.MethodPost, strconv.Itoa(i), nil); err != nil {
					t.Errorf("POST %d: %v", i, err)
				}
			})
		}
		synctest.Wait()
		if got := base.count(); got != 150 {
			t.Fatalf("%d POSTs went out at once for 750 points, want 150", got)
		}
		time.Sleep(time.Minute)
		wg.Wait()
		if got := base.count(); got != 151 {
			t.Fatalf("%d POSTs went out after a minute, want 151", got)
		}
		if waited := base.times[150].Sub(start); waited != time.Minute {
			t.Fatalf("the 151st POST went out after %s, want a minute, when the first one's points free up", waited)
		}
	})
}

func TestLimiter_ReadsCostOnePoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &fakeBase{}
		rt := newLimiter(t, 5, 10, nil).Transport(base)
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodGet, http.MethodGet} {
			if _, _, err := send(t.Context(), rt, method, method, nil); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
		}
		if got := base.count(); got != 5 {
			t.Fatalf("%d reads went out for 5 points, want 5", got)
		}
		go func() { _, _, _ = send(t.Context(), rt, http.MethodPatch, "patch", nil) }()
		synctest.Wait()
		if got := base.count(); got != 5 {
			t.Fatal("a PATCH went out with no point left")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := base.names(); got[len(got)-1] != "patch" {
			t.Fatalf("after a minute the requests are %v, want the PATCH last", got)
		}
	})
}

func TestLimiter_CapsRequestsInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &fakeBase{hold: make(chan struct{})}
		rt := newLimiter(t, 900, 3, nil).Transport(base)
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Go(func() { _, _, _ = send(t.Context(), rt, http.MethodGet, strconv.Itoa(i), nil) })
		}
		synctest.Wait()
		if got := base.count(); got != 3 {
			t.Fatalf("%d requests reached the base, want the cap of 3", got)
		}
		close(base.hold)
		wg.Wait()
		if base.count() != 10 || base.peak != 3 {
			t.Fatalf("%d requests sent, at most %d at once; want 10, at most 3", base.count(), base.peak)
		}
	})
}

func TestLimiter_OrdersByPriorityThenArrival(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &fakeBase{}
		rt := newLimiter(t, 5, 10, nil).Transport(base)
		if _, _, err := send(t.Context(), rt, http.MethodPost, "first", nil); err != nil {
			t.Fatalf("first POST: %v", err)
		}
		var wg sync.WaitGroup
		for _, w := range []struct {
			name     string
			priority Priority
		}{{"rerun-1", 1}, {"live", 0}, {"rerun-2", 1}} {
			wg.Go(func() {
				_, _, _ = send(WithPriority(t.Context(), w.priority), rt, http.MethodPost, w.name, nil)
			})
			synctest.Wait() // fix the order of arrival
		}
		for range 3 {
			time.Sleep(time.Minute)
			synctest.Wait()
		}
		wg.Wait()
		if want := []string{"first", "live", "rerun-1", "rerun-2"}; !slices.Equal(base.names(), want) {
			t.Fatalf("sent %v, want %v: priority first, then arrival", base.names(), want)
		}
	})
}

const (
	secondaryBody  = `{"message":"You have exceeded a secondary rate limit.","documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api#about-secondary-rate-limits"}`
	abuseBody      = `{"message":"You have triggered an abuse detection mechanism.","documentation_url":"https://developer.github.com/v3/#abuse-rate-limits"}`
	permissionBody = `{"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest/checks/runs#create-a-check-run"}`
)

func TestLimiter_PausesOnGitHubsAnswer(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		header     func(start time.Time) http.Header
		body       string
		wantPause  time.Duration
		wantReason Reason
	}{
		{name: "429 with Retry-After", status: 429, header: retryAfterHeader("30"), wantPause: 30 * time.Second, wantReason: ReasonRetryAfter},
		{name: "403 with Retry-After", status: 403, header: retryAfterHeader("30"), body: secondaryBody, wantPause: 30 * time.Second, wantReason: ReasonRetryAfter},
		{name: "403 with no request left", status: 403, header: resetHeader(2 * time.Minute), wantPause: 2 * time.Minute, wantReason: ReasonReset},
		{name: "429 with no request left", status: 429, header: resetHeader(5 * time.Minute), wantPause: 5 * time.Minute, wantReason: ReasonReset},
		{name: "403 secondary limit", status: 403, body: secondaryBody, wantPause: time.Minute, wantReason: ReasonSecondary},
		{name: "403 abuse limit", status: 403, body: abuseBody, wantPause: time.Minute, wantReason: ReasonSecondary},
		{name: "429 naming no time", status: 429, wantPause: time.Minute, wantReason: ReasonSecondary},
		{name: "a Retry-After of years", status: 429, header: retryAfterHeader("999999999"), wantPause: time.Hour, wantReason: ReasonRetryAfter},
		{name: "a reset in a year", status: 403, header: resetHeader(365 * 24 * time.Hour), wantPause: time.Hour, wantReason: ReasonReset},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var header http.Header
				if tt.header != nil {
					header = tt.header(start)
				}
				base := &fakeBase{answer: func(n int, _ *http.Request) *http.Response {
					if n == 0 {
						return answer(tt.status, header, tt.body)
					}
					return answer(http.StatusOK, nil, "")
				}}
				var pauses []string
				rt := newLimiter(t, 900, 10, &Trace{Pause: func(until time.Time, reason Reason) {
					pauses = append(pauses, fmt.Sprintf("%s %s", until.Sub(start), reason))
				}}).Transport(base)

				status, body, err := send(t.Context(), rt, http.MethodPost, "limited", nil)
				if err != nil || status != tt.status || body != tt.body {
					t.Fatalf("the caller got %d %q, %v; want GitHub's %d %q unchanged", status, body, err, tt.status, tt.body)
				}
				if want := []string{fmt.Sprintf("%s %s", tt.wantPause, tt.wantReason)}; !slices.Equal(pauses, want) {
					t.Fatalf("pauses %v, want %v", pauses, want)
				}

				time.Sleep(tt.wantPause - time.Second)
				_, _, err = send(t.Context(), rt, http.MethodGet, "during", nil)
				var waitErr *WaitError
				if !errors.As(err, &waitErr) || !waitErr.Until.Equal(start.Add(tt.wantPause)) || waitErr.Reason != tt.wantReason {
					t.Fatalf("a request during the pause got %v, want a *WaitError until %s for %s", err, tt.wantPause, tt.wantReason)
				}
				time.Sleep(time.Second)
				if _, _, err := send(t.Context(), rt, http.MethodGet, "after", nil); err != nil {
					t.Fatalf("a request at the end of the pause: %v", err)
				}
				if want := []string{"limited", "after"}; !slices.Equal(base.names(), want) {
					t.Fatalf("the base got %v, want %v", base.names(), want)
				}
			})
		})
	}
}

func retryAfterHeader(v string) func(time.Time) http.Header {
	return func(time.Time) http.Header { return http.Header{"Retry-After": {v}} }
}

func resetHeader(in time.Duration) func(time.Time) http.Header {
	return func(start time.Time) http.Header {
		return http.Header{
			"X-Ratelimit-Remaining": {"0"},
			"X-Ratelimit-Reset":     {strconv.FormatInt(start.Add(in).Unix(), 10)},
		}
	}
}

func TestLimiter_SecondaryPausesDouble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limited := true
		base := &fakeBase{answer: func(int, *http.Request) *http.Response {
			if limited {
				return answer(http.StatusTooManyRequests, nil, "")
			}
			return answer(http.StatusOK, nil, "")
		}}
		rt := newLimiter(t, 900, 10, nil).Transport(base)
		pauseAfter := func() time.Duration {
			start := time.Now()
			if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
				t.Fatalf("request: %v", err)
			}
			_, _, err := send(t.Context(), rt, http.MethodGet, "", nil)
			var waitErr *WaitError
			if !errors.As(err, &waitErr) {
				t.Fatalf("the request after a 429 got %v, want a *WaitError", err)
			}
			time.Sleep(time.Until(waitErr.Until))
			return waitErr.Until.Sub(start)
		}
		var got []time.Duration
		for range 6 {
			got = append(got, pauseAfter())
		}
		limited = false
		if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
			t.Fatalf("request: %v", err)
		}
		limited = true
		got = append(got, pauseAfter())
		want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 16 * time.Minute, time.Minute}
		if !slices.Equal(got, want) {
			t.Fatalf("pauses %v, want %v: doubling to 16 minutes, and 60 seconds again after an answer that is no limit", got, want)
		}
	})
}

// Each round sends its requests at once, so an answer after the round's first
// limit is for a request sent before the pause.
func TestLimiter_AnswersDuringAPauseKeepTheCount(t *testing.T) {
	type reply struct {
		after      time.Duration
		status     int
		retryAfter string
	}
	limitThenSuccess := []reply{{after: time.Second, status: 429}, {after: 2 * time.Second, status: 200}}
	limitThenForbidden := []reply{{after: time.Second, status: 429}, {after: 2 * time.Second, status: 403}}
	oneLimit := []reply{{after: time.Second, status: 429}}
	tests := []struct {
		name   string
		rounds [][]reply
		want   []time.Duration // each round's end of the pause, from its start
	}{
		{
			name:   "a success during each pause",
			rounds: [][]reply{limitThenSuccess, limitThenSuccess, limitThenSuccess, limitThenSuccess},
			want:   []time.Duration{time.Second + time.Minute, time.Second + 2*time.Minute, time.Second + 4*time.Minute, time.Second + 8*time.Minute},
		},
		{
			name:   "a missing permission during each pause",
			rounds: [][]reply{limitThenForbidden, limitThenForbidden},
			want:   []time.Duration{time.Second + time.Minute, time.Second + 2*time.Minute},
		},
		{
			name: "a burst of limits",
			rounds: [][]reply{
				{{after: 1 * time.Second, status: 429}, {after: 2 * time.Second, status: 429}, {after: 3 * time.Second, status: 429}, {after: 4 * time.Second, status: 429}, {after: 5 * time.Second, status: 429}},
				oneLimit,
			},
			want: []time.Duration{5*time.Second + time.Minute, time.Second + 2*time.Minute},
		},
		{
			name:   "a secondary limit during a shorter Retry-After pause",
			rounds: [][]reply{{{after: time.Second, status: 429, retryAfter: "10"}, {after: 2 * time.Second, status: 429}}},
			want:   []time.Duration{2*time.Second + time.Minute},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var round []reply
				base := &fakeBase{answer: func(_ int, r *http.Request) *http.Response {
					i, _ := strconv.Atoi(r.Header.Get("X-Test-Name"))
					time.Sleep(round[i].after)
					header := http.Header{}
					if round[i].retryAfter != "" {
						header.Set("Retry-After", round[i].retryAfter)
					}
					return answer(round[i].status, header, "")
				}}
				rt := newLimiter(t, 900, 10, nil).Transport(base)

				for n, want := range tt.want {
					round = tt.rounds[n]
					start := time.Now()
					var wg sync.WaitGroup
					for i := range round {
						wg.Go(func() {
							if _, _, err := send(t.Context(), rt, http.MethodGet, strconv.Itoa(i), nil); err != nil {
								t.Errorf("round %d, request %d: %v", n, i, err)
							}
						})
					}
					wg.Wait()
					_, _, err := send(t.Context(), rt, http.MethodGet, "during", nil)
					assertWaitError(t, err, time.Until(start.Add(want)), ReasonSecondary)
					time.Sleep(time.Until(start.Add(want)))
				}
			})
		})
	}
}

func TestLimiter_OtherAnswersPauseNothing(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
		body   string
	}{
		{name: "403 for a missing permission", status: 403, body: permissionBody},
		{name: "403 with no body", status: 403},
		{name: "403 that is not JSON", status: 403, body: "<html>proxy says no</html>"},
		{name: "403 with requests left", status: 403, header: http.Header{"X-Ratelimit-Remaining": {"12"}, "X-Ratelimit-Reset": {"4102444800"}}},
		{name: "a body over the sniffed 64 KiB", status: 403, body: `{"message":"` + strings.Repeat("x", maxSniffBytes) + `","documentation_url":"#abuse-rate-limits"}`},
		{name: "500", status: 500, header: http.Header{"Retry-After": {"30"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := &fakeBase{answer: func(n int, _ *http.Request) *http.Response {
					if n == 0 {
						return answer(tt.status, tt.header, tt.body)
					}
					return answer(http.StatusOK, nil, "")
				}}
				paused := false
				rt := newLimiter(t, 900, 10, &Trace{Pause: func(time.Time, Reason) { paused = true }}).Transport(base)
				status, body, err := send(t.Context(), rt, http.MethodPost, "first", nil)
				if err != nil || status != tt.status || body != tt.body {
					t.Fatalf("the caller got %d, %d bytes, %v; want %d with its %d bytes unchanged", status, len(body), err, tt.status, len(tt.body))
				}
				if _, _, err := send(t.Context(), rt, http.MethodPost, "second", nil); err != nil || paused {
					t.Fatalf("the next request got %v, paused %v; want it sent and no pause", err, paused)
				}
			})
		})
	}
}

func TestLimiter_RefusesBeforeSending(t *testing.T) {
	t.Run("a request while paused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := &fakeBase{answer: func(int, *http.Request) *http.Response {
				return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"300"}}, "")
			}}
			rt := newLimiter(t, 900, 10, nil).Transport(base)
			_, _, _ = send(t.Context(), rt, http.MethodPost, "limited", nil)
			body := &closeRecorder{Reader: strings.NewReader("{}")}
			_, _, err := send(t.Context(), rt, http.MethodPost, "refused", body)
			assertWaitError(t, err, 5*time.Minute, ReasonRetryAfter)
			if base.count() != 1 || !body.closed.Load() {
				t.Fatalf("the base got %d requests, body closed %v; want 1 and closed", base.count(), body.closed.Load())
			}
		})
	})

	t.Run("requests waiting when a pause starts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := &fakeBase{hold: make(chan struct{}), answer: func(int, *http.Request) *http.Response {
				return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"300"}}, "")
			}}
			rt := newLimiter(t, 5, 10, nil).Transport(base)
			go func() { _, _, _ = send(t.Context(), rt, http.MethodPost, "limited", nil) }()
			synctest.Wait()
			errs := make([]error, 3)
			bodies := make([]*closeRecorder, 3)
			var wg sync.WaitGroup
			for i := range 3 {
				bodies[i] = &closeRecorder{Reader: strings.NewReader("{}")}
				wg.Go(func() { _, _, errs[i] = send(t.Context(), rt, http.MethodPost, "waiting", bodies[i]) })
			}
			synctest.Wait()
			close(base.hold)
			wg.Wait()
			for i, err := range errs {
				assertWaitError(t, err, 5*time.Minute, ReasonRetryAfter)
				if !bodies[i].closed.Load() {
					t.Fatalf("waiter %d: body left open", i)
				}
			}
			if base.count() != 1 {
				t.Fatalf("the base got %d requests, want only the limited one: nothing is retried", base.count())
			}
		})
	})

	t.Run("a request waiting for the slot of a request GitHub limits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := &fakeBase{hold: make(chan struct{}), answer: func(int, *http.Request) *http.Response {
				return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"300"}}, "")
			}}
			rt := newLimiter(t, 900, 1, nil).Transport(base)
			go func() { _, _, _ = send(t.Context(), rt, http.MethodGet, "limited", nil) }()
			synctest.Wait()
			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _, err = send(t.Context(), rt, http.MethodGet, "waiting for the slot", nil)
			}()
			synctest.Wait()
			close(base.hold)
			<-done
			assertWaitError(t, err, 5*time.Minute, ReasonRetryAfter)
			if base.count() != 1 {
				t.Fatalf("the base got %v; the 429 must pause the Limiter before its slot frees up", base.names())
			}
		})
	})

	t.Run("a deadline before the budget frees up", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := &fakeBase{}
			rt := newLimiter(t, 5, 10, nil).Transport(base)
			_, _, _ = send(t.Context(), rt, http.MethodPost, "spends the budget", nil)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			body := &closeRecorder{Reader: strings.NewReader("{}")}
			_, _, err := send(ctx, rt, http.MethodPost, "too late", body)
			assertWaitError(t, err, time.Minute, ReasonBudget)
			if base.count() != 1 || !body.closed.Load() {
				t.Fatalf("the base got %d requests, body closed %v; want 1 and closed", base.count(), body.closed.Load())
			}

			ctx, cancel = context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			if _, _, err := send(ctx, rt, http.MethodPost, "in time", nil); err != nil {
				t.Fatalf("a request whose deadline comes after the budget frees up: %v", err)
			}
		})
	})

	t.Run("a context cancelled while waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			base := &fakeBase{}
			rt := newLimiter(t, 5, 10, nil).Transport(base)
			_, _, _ = send(t.Context(), rt, http.MethodPost, "spends the budget", nil)
			ctx, cancel := context.WithCancel(t.Context())
			body := &closeRecorder{Reader: strings.NewReader("{}")}
			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _, err = send(ctx, rt, http.MethodPost, "cancelled", body)
			}()
			synctest.Wait()
			cancel()
			<-done
			if !errors.Is(err, context.Canceled) || !body.closed.Load() {
				t.Fatalf("got %v, body closed %v; want context.Canceled and closed", err, body.closed.Load())
			}
			time.Sleep(time.Minute)
			if _, _, err := send(t.Context(), rt, http.MethodPost, "next", nil); err != nil {
				t.Fatalf("the request after the cancelled one: %v", err)
			}
			if want := []string{"spends the budget", "next"}; !slices.Equal(base.names(), want) {
				t.Fatalf("the base got %v, want %v", base.names(), want)
			}
		})
	})
}

// assertWaitError checks err is a *WaitError ending in after, from the
// bubble's current time, for reason, and holds no credential.
func assertWaitError(t *testing.T, err error, in time.Duration, reason Reason) {
	t.Helper()
	var waitErr *WaitError
	if !errors.As(err, &waitErr) {
		t.Fatalf("error = %v, want a *WaitError", err)
	}
	if until := time.Until(waitErr.Until); until != in || waitErr.Reason != reason {
		t.Fatalf("waits %s for %s, want %s for %s", until, waitErr.Reason, in, reason)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", err, err), "ghs_") {
		t.Fatalf("the error holds the request's credential: %v", err)
	}
}

type hookKey struct{}

func TestLimiter_ReportsToTheHooks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var events []string
		record := func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, fmt.Sprintf(format, args...))
		}
		start := time.Now()
		trace := &Trace{
			WaitStart: func(ctx context.Context, p Priority) context.Context {
				record("wait start %d", p)
				return context.WithValue(ctx, hookKey{}, "wait span")
			},
			WaitDone: func(ctx context.Context, outcome Outcome, waited time.Duration) {
				record("wait done %v %s %s", ctx.Value(hookKey{}), outcome, waited)
			},
			Queue:  func(p Priority, waiting int) { record("queue %d: %d", p, waiting) },
			Budget: func(left int) { record("budget %d", left) },
			Pause:  func(until time.Time, reason Reason) { record("pause %s %s", until.Sub(start), reason) },
		}
		limited := false
		base := &fakeBase{answer: func(int, *http.Request) *http.Response {
			if limited {
				return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"30"}}, "")
			}
			return answer(http.StatusOK, nil, "")
		}}
		rt := newLimiter(t, 6, 10, trace).Transport(base)

		_, _, _ = send(WithPriority(t.Context(), 2), rt, http.MethodGet, "read", nil)
		_, _, _ = send(WithPriority(t.Context(), 1), rt, http.MethodPost, "write", nil)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, _, _ = send(ctx, rt, http.MethodPost, "too late", nil)
		cancel()
		_, _, _ = send(WithPriority(t.Context(), 1), rt, http.MethodPost, "waits a minute", nil)
		limited = true
		_, _, _ = send(t.Context(), rt, http.MethodGet, "limited", nil)
		_, _, _ = send(t.Context(), rt, http.MethodGet, "paused", nil)

		want := []string{
			"wait start 2", "budget 5", "wait done wait span sent 0s",
			"wait start 1", "budget 0", "wait done wait span sent 0s",
			"wait start 0", "wait done wait span deadline 0s",
			"wait start 1", "queue 1: 1", "queue 1: 0", "budget 1", "wait done wait span sent 1m0s",
			"wait start 0", "budget 0", "wait done wait span sent 0s", "pause 1m30s retry_after",
			"wait start 0", "wait done wait span paused 0s",
		}
		if !slices.Equal(events, want) {
			t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(events, "\n"), strings.Join(want, "\n"))
		}
		for i, ctx := range base.ctxs {
			if ctx.Value(hookKey{}) != nil {
				t.Fatalf("request %d reached the base on the hook's context; want its own", i)
			}
		}
		for _, e := range events {
			if strings.Contains(e, "ghs_") {
				t.Fatalf("a hook argument holds the credential: %s", e)
			}
		}
	})
}

func TestLimiter_NilTraceFieldsAreSkipped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := newLimiter(t, 900, 10, &Trace{}).Transport(&fakeBase{})
		if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
			t.Fatalf("request with empty hooks: %v", err)
		}
	})
}

func TestNew_Refused(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{name: "no budget", cfg: Config{PointsPerMinute: 0, MaxInFlight: 10}},
		{name: "a budget under one write", cfg: Config{PointsPerMinute: 4, MaxInFlight: 10}},
		{name: "a budget over 10,000", cfg: Config{PointsPerMinute: 10001, MaxInFlight: 10}},
		{name: "no request in flight", cfg: Config{PointsPerMinute: 900, MaxInFlight: 0}},
		{name: "over 1,000 in flight", cfg: Config{PointsPerMinute: 900, MaxInFlight: 1001}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := New(tt.cfg)
			if !errors.Is(err, ErrInvalidConfig) || l != nil {
				t.Fatalf("got %v, %v; want ErrInvalidConfig and no Limiter", l, err)
			}
		})
	}
}
