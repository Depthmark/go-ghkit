# go-ghkit/ratelimit

Pace one GitHub App installation's requests within a budget you name, and stop sending when GitHub says to wait, so a burst of writes never gets the installation limited, or the App banned. The package is part of the root module and imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit
```

## Pace an installation

```go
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
```

This is `Example` in [`example_test.go`](example_test.go), run by `go test`. Set `Trace` to build spans and metrics from each wait, the queue, the budget left and each pause, and set its `Response` to read what GitHub counted for each answer: its `x-ratelimit-*` values, to alert before GitHub limits the installation, and `x-github-request-id`, the ID GitHub support asks for. A service with several replicas gives each a share of the installation's budget.

## What it guarantees

| You get | Or, before anything is sent |
| --- | --- |
| No minute spending more than `PointsPerMinute`, at 1 point for `GET`, `HEAD` and `OPTIONS` and 5 for any other method | A `*WaitError` with `ReasonBudget` when the context's deadline comes before the budget frees up |
| At most `MaxInFlight` requests sent and not answered, let through by priority, then in order of arrival | The context's error when it ends while the request waits |
| A pause on a `429`, or a `403` carrying `Retry-After`, `x-ratelimit-remaining: 0` or a secondary limit's `documentation_url`: as long as GitHub says, or 60 seconds doubling to 16 minutes, never past an hour | A `*WaitError` with the end of the pause and its reason, for each request that arrives or waits during it |
| GitHub's answer byte for byte, a `403` for a missing permission pausing nothing, and no request retried | The request's body closed |
| Hooks whose arguments carry no request, header map or credential, an `Answer` whose fields are zero when GitHub's header is missing or malformed, and a base transport that gets the request on its own context | `ErrInvalidConfig` from `New` for a budget under 5 or over 10,000 points, or a cap under 1 or over 1,000 |

## Check

Run `make ci` from the repository root.
