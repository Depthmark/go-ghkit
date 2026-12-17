package ratelimit_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/depthmark/go-ghkit/ratelimit"
)

// fakeGitHub returns the URL of a stand-in for api.github.com that limits
// the second check run it is sent, as a secondary rate limit does. The
// server lives as long as the test binary.
func fakeGitHub() string {
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /repos/depthmark/go-ghkit/check-runs", func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 2 {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	return httptest.NewServer(mux).URL
}

// The README shows the body of the example, from apiURL to the last
// Println; TestREADME_ExamplesAreExampleTests keeps them identical.
func Example() {
	apiURL := fakeGitHub() // the GitHub API, which limits the second request

	// One Limiter per installation, shared by each of its clients, since
	// GitHub counts its limits per installation: 150 writes a minute.
	limiter, err := ratelimit.New(ratelimit.Config{PointsPerMinute: 750, MaxInFlight: 20})
	if err != nil {
		log.Fatal(err)
	}
	// Wrap the installation's transport, such as go-ghkit's
	// InstallationTransport; nil sends without one.
	client := &http.Client{Transport: limiter.Transport(nil), Timeout: 30 * time.Second}

	// A live write before reruns: a lower priority goes first.
	for _, priority := range []ratelimit.Priority{0, 1, 1} {
		ctx := ratelimit.WithPriority(context.Background(), priority)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/repos/depthmark/go-ghkit/check-runs", nil)
		if err != nil {
			log.Fatal(err)
		}
		resp, err := client.Do(req)
		var waitErr *ratelimit.WaitError
		if errors.As(err, &waitErr) {
			// GitHub paused the installation: requeue the job for waitErr.Until.
			fmt.Println("requeue:", waitErr.Reason)
			continue
		}
		if err != nil {
			log.Fatal(err)
		}
		_ = resp.Body.Close()
		fmt.Println(resp.Status)
	}
	// Output:
	// 201 Created
	// 429 Too Many Requests
	// requeue: retry_after
}
