package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// gitHubHeader returns the rate-limit headers GitHub sends, with the other
// headers an answer carries beside them.
func gitHubHeader() http.Header {
	return http.Header{
		"X-Ratelimit-Limit":     {"5000"},
		"X-Ratelimit-Remaining": {"4987"},
		"X-Ratelimit-Used":      {"13"},
		"X-Ratelimit-Reset":     {"1797600000"},
		"X-Ratelimit-Resource":  {"core"},
		"X-Github-Request-Id":   {"C3F8:2A9B:3D5E1F:4A6B2C:6578A1B2"},
		"Set-Cookie":            {"session=cookie-value"},
		"Content-Type":          {"application/json"},
	}
}

// answers records each Answer the Response hook receives, and its context.
type answers struct {
	mu   sync.Mutex
	got  []Answer
	ctxs []context.Context
}

func (a *answers) record(ctx context.Context, got Answer) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, got)
	a.ctxs = append(a.ctxs, ctx)
}

func TestTransport_ReportsGitHubsAnswer(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &answers{}
				body := fmt.Sprintf(`{"status":%d}`, status)
				base := &fakeBase{answer: func(int, *http.Request) *http.Response {
					return answer(status, gitHubHeader(), body)
				}}
				rt := newLimiter(t, 900, 10, &Trace{Response: rec.record}).Transport(base)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.github.com/rate_limit", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatalf("RoundTrip: %v", err)
				}
				got, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				want := Answer{
					Status: status, Limit: 5000, Remaining: 4987, Used: 13,
					Reset: time.Unix(1797600000, 0), Resource: "core",
					RequestID: "C3F8:2A9B:3D5E1F:4A6B2C:6578A1B2",
				}
				if len(rec.got) != 1 || rec.got[0] != want {
					t.Fatalf("Response got %+v, want one %+v", rec.got, want)
				}
				if resp.StatusCode != status || string(got) != body || resp.Header.Get("Set-Cookie") != "session=cookie-value" {
					t.Errorf("the caller got %d %q, Set-Cookie %q; want GitHub's answer unchanged", resp.StatusCode, got, resp.Header.Get("Set-Cookie"))
				}
			})
		})
	}
}

func TestTransport_MalformedHeadersReportZero(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
		check  func(Answer) bool
	}{
		{name: "limit not a number", header: "X-Ratelimit-Limit", value: "5k", check: func(a Answer) bool { return a.Limit == 0 }},
		{name: "remaining negative", header: "X-Ratelimit-Remaining", value: "-1", check: func(a Answer) bool { return a.Remaining == 0 }},
		{name: "used overflowing", header: "X-Ratelimit-Used", value: "99999999999999999999", check: func(a Answer) bool { return a.Used == 0 }},
		{name: "reset zero", header: "X-Ratelimit-Reset", value: "0", check: func(a Answer) bool { return a.Reset.IsZero() }},
		{name: "reset a date", header: "X-Ratelimit-Reset", value: "Fri, 18 Dec 2026 10:00:00 GMT", check: func(a Answer) bool { return a.Reset.IsZero() }},
		{name: "resource with a line break", header: "X-Ratelimit-Resource", value: "core\nforged: 1", check: func(a Answer) bool { return a.Resource == "" }},
		{name: "resource too long", header: "X-Ratelimit-Resource", value: strings.Repeat("a", 65), check: func(a Answer) bool { return a.Resource == "" }},
		{name: "request ID with a space", header: "X-Github-Request-Id", value: "C3F8 2A9B", check: func(a Answer) bool { return a.RequestID == "" }},
		{name: "request ID too long", header: "X-Github-Request-Id", value: strings.Repeat("A", 65), check: func(a Answer) bool { return a.RequestID == "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &answers{}
				h := gitHubHeader()
				h.Set(tt.header, tt.value)
				base := &fakeBase{answer: func(int, *http.Request) *http.Response { return answer(http.StatusOK, h, "") }}
				rt := newLimiter(t, 900, 10, &Trace{Response: rec.record}).Transport(base)
				if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
					t.Fatalf("send: %v", err)
				}
				if len(rec.got) != 1 || !tt.check(rec.got[0]) {
					t.Fatalf("Response got %+v; want %s reported as zero", rec.got, tt.header)
				}
				if rec.got[0].Status != http.StatusOK || rec.got[0].Limit == 0 && tt.header != "X-Ratelimit-Limit" {
					t.Errorf("Response got %+v; want the other fields parsed", rec.got[0])
				}
			})
		})
	}

	t.Run("no rate-limit header", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rec := &answers{}
			rt := newLimiter(t, 900, 10, &Trace{Response: rec.record}).Transport(&fakeBase{})
			if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
				t.Fatalf("send: %v", err)
			}
			if want := (Answer{Status: http.StatusOK}); len(rec.got) != 1 || rec.got[0] != want {
				t.Fatalf("Response got %+v, want one %+v", rec.got, want)
			}
		})
	})
}

type requestKey struct{}

// roundTripperFunc is a base transport that fails.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTransport_ResponseRunsOnTheRequestsContextOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &answers{}
		trace := &Trace{
			WaitStart: func(ctx context.Context, _ Priority) context.Context {
				return context.WithValue(ctx, hookKey{}, "wait span")
			},
			Response: rec.record,
		}
		limited := false
		base := &fakeBase{answer: func(int, *http.Request) *http.Response {
			if limited {
				return answer(http.StatusTooManyRequests, http.Header{"Retry-After": {"30"}}, "")
			}
			return answer(http.StatusOK, gitHubHeader(), "")
		}}
		l := newLimiter(t, 6, 10, trace)
		rt := l.Transport(base)
		ctx := context.WithValue(t.Context(), requestKey{}, "request")

		_, _, _ = send(ctx, rt, http.MethodPost, "sent", nil)
		deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, _, errBudget := send(deadline, rt, http.MethodPost, "over the budget", nil)
		cancel()
		_, _, errFailed := send(ctx, l.Transport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection reset")
		})), http.MethodGet, "failed", nil)
		limited = true
		_, _, _ = send(ctx, rt, http.MethodGet, "limited", nil)
		_, _, errPaused := send(ctx, rt, http.MethodGet, "paused", nil)

		if errBudget == nil || errFailed == nil || errPaused == nil {
			t.Fatalf("got errors %v, %v, %v; want the budget, the base and the pause to refuse", errBudget, errFailed, errPaused)
		}
		if len(rec.got) != 2 || rec.got[0].Status != http.StatusOK || rec.got[1].Status != http.StatusTooManyRequests {
			t.Fatalf("Response got %+v; want the 200 and the 429 only", rec.got)
		}
		for i, got := range rec.ctxs {
			if got.Value(requestKey{}) != "request" || got.Value(hookKey{}) != nil {
				t.Errorf("Response %d ran on a context with %v, %v; want the request's own", i, got.Value(requestKey{}), got.Value(hookKey{}))
			}
		}
	})
}

func TestAnswer_PrintsNoRequestOrHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &answers{}
		base := &fakeBase{answer: func(int, *http.Request) *http.Response { return answer(http.StatusOK, gitHubHeader(), "") }}
		rt := newLimiter(t, 900, 10, &Trace{Response: rec.record}).Transport(base)
		if _, _, err := send(t.Context(), rt, http.MethodGet, "", nil); err != nil {
			t.Fatalf("send: %v", err)
		}
		var printed strings.Builder
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&printed, format+"\n", rec.got[0])
		}
		for _, probe := range []string{"ghs_", "Bearer", "Authorization", "cookie-value", "Set-Cookie", "api.github.com"} {
			if strings.Contains(printed.String(), probe) {
				t.Errorf("an Answer printed %q:\n%s", probe, printed.String())
			}
		}
	})
}
