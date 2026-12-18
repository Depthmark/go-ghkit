package ratelimit

import (
	"net/http"
	"regexp"
	"strconv"
	"time"
)

var (
	// resourcePattern allows GitHub's rate-limit resources, such as core,
	// search, graphql and code_scanning_upload.
	resourcePattern = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

	// requestIDPattern allows GitHub's request IDs, such as
	// C3F8:2A9B:3D5E1F:4A6B2C:6578A1B2, without fixing their layout.
	requestIDPattern = regexp.MustCompile(`^[0-9A-Za-z:._-]{1,64}$`)
)

// Answer is what GitHub's headers say of one answer, so a service can watch
// the limit GitHub counts beside the Limiter's own budget. A field whose
// header is missing or malformed is zero, so every string is safe to log.
type Answer struct {
	// Status is the answer's HTTP status code.
	Status int
	// Limit is x-ratelimit-limit: the requests the resource allows in its
	// window.
	Limit int
	// Remaining is x-ratelimit-remaining: the requests left in the window.
	Remaining int
	// Used is x-ratelimit-used: the requests spent in the window.
	Used int
	// Reset is x-ratelimit-reset: when the window starts again.
	Reset time.Time
	// Resource is x-ratelimit-resource, such as "core", "search" or
	// "graphql".
	Resource string
	// RequestID is x-github-request-id, the ID GitHub support asks for.
	RequestID string
}

// answerOf reads the rate-limit headers of resp.
func answerOf(resp *http.Response) Answer {
	h := resp.Header
	a := Answer{
		Status:    resp.StatusCode,
		Limit:     count(h.Get("X-Ratelimit-Limit")),
		Remaining: count(h.Get("X-Ratelimit-Remaining")),
		Used:      count(h.Get("X-Ratelimit-Used")),
	}
	if reset, ok := resetAt(h.Get("X-Ratelimit-Reset")); ok {
		a.Reset = reset
	}
	if v := h.Get("X-Ratelimit-Resource"); resourcePattern.MatchString(v) {
		a.Resource = v
	}
	if v := h.Get("X-Github-Request-Id"); requestIDPattern.MatchString(v) {
		a.RequestID = v
	}
	return a
}

// count parses a header that counts requests, or returns 0.
func count(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
