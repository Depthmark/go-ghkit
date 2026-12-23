package ghkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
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

// traceRecorder records a Trace's events, and every argument a hook gets,
// formatted with %v and %+v.
type traceRecorder struct {
	mu         sync.Mutex
	results    []CacheResult // guarded by mu
	jwtErrs    []error       // guarded by mu
	signStarts int           // guarded by mu
	signErrs   []error       // guarded by mu
	printed    []string      // guarded by mu

	tokens       []string // guarded by mu: each TokenDone, as "scope result"
	tokenErrs    []error  // guarded by mu
	revokeStarts int      // guarded by mu
	revokeErrs   []error  // guarded by mu

	exchanges   []TokenExchange   // guarded by mu
	revocations []TokenRevocation // guarded by mu
}

func (r *traceRecorder) trace() *Trace {
	return &Trace{
		JWTStart: func(ctx context.Context) context.Context {
			r.print(ctx)
			return ctx
		},
		JWTDone: func(ctx context.Context, result CacheResult, err error) {
			r.mu.Lock()
			r.results = append(r.results, result)
			r.jwtErrs = append(r.jwtErrs, err)
			r.mu.Unlock()
			r.print(ctx, result, err)
		},
		SignStart: func(ctx context.Context) context.Context {
			r.mu.Lock()
			r.signStarts++
			r.mu.Unlock()
			r.print(ctx)
			return ctx
		},
		SignDone: func(ctx context.Context, err error) {
			r.mu.Lock()
			r.signErrs = append(r.signErrs, err)
			r.mu.Unlock()
			r.print(ctx, err)
		},
		TokenStart: func(ctx context.Context, scope TokenScope) context.Context {
			r.print(ctx, scope)
			return ctx
		},
		TokenDone: func(ctx context.Context, scope TokenScope, result CacheResult, err error) {
			r.mu.Lock()
			r.tokens = append(r.tokens, fmt.Sprintf("%d %v %v %s", scope.InstallationID, scope.Permissions, scope.Repositories, result))
			r.tokenErrs = append(r.tokenErrs, err)
			r.mu.Unlock()
			r.print(ctx, scope, result, err)
		},
		RevokeStart: func(ctx context.Context) context.Context {
			r.mu.Lock()
			r.revokeStarts++
			r.mu.Unlock()
			r.print(ctx)
			return ctx
		},
		RevokeDone: func(ctx context.Context, err error) {
			r.mu.Lock()
			r.revokeErrs = append(r.revokeErrs, err)
			r.mu.Unlock()
			r.print(ctx, err)
		},
		TokenExchanged: func(ctx context.Context, e TokenExchange) {
			r.mu.Lock()
			r.exchanges = append(r.exchanges, e)
			r.mu.Unlock()
			r.print(ctx, e)
		},
		TokenRevoked: func(ctx context.Context, rev TokenRevocation) {
			r.mu.Lock()
			r.revocations = append(r.revocations, rev)
			r.mu.Unlock()
			r.print(ctx, rev)
		},
	}
}

func (r *traceRecorder) print(args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range args {
		r.printed = append(r.printed, fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a))
	}
}

// count returns how many JWT requests ended with result, and how many
// signatures started and ended.
func (r *traceRecorder) count(result CacheResult) (requests, signStarts, signDones int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, got := range r.results {
		if got == result {
			requests++
		}
	}
	return requests, r.signStarts, len(r.signErrs)
}

func TestTrace_ConcurrentRequestsShareOneSignature(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &traceRecorder{}
		signer := &countingSigner{inner: testSigner(t), release: make(chan struct{})}
		app, _ := newTestApp(t, DefaultBaseURL, signer, WithTrace(rec.trace()))

		const callers = 50
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() { errs[i] = app.Prime(context.Background()) })
		}
		// Every request now waits on the one signature in flight.
		synctest.Wait()
		close(signer.release)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
		}
		misses, signStarts, signDones := rec.count(CacheMiss)
		shared, _, _ := rec.count(CacheShared)
		if misses != 1 || shared != callers-1 || signStarts != 1 || signDones != 1 {
			t.Fatalf("miss = %d, shared = %d, sign events = %d and %d; want 1, %d, 1 and 1", misses, shared, signStarts, signDones, callers-1)
		}

		if err := app.Prime(context.Background()); err != nil {
			t.Fatalf("a later request: %v", err)
		}
		hits, signStarts, _ := rec.count(CacheHit)
		if hits != 1 || signStarts != 1 || signer.calls.Load() != 1 {
			t.Fatalf("hit = %d, sign starts = %d, signatures = %d; want 1, 1 and 1", hits, signStarts, signer.calls.Load())
		}
	})
}

type spanKey struct{}

// contextSigner records what the context it signs on carries.
type contextSigner struct {
	inner   Signer
	release chan struct{}

	mu   sync.Mutex
	span any   // guarded by mu
	err  error // guarded by mu
}

func (s *contextSigner) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	<-s.release
	s.mu.Lock()
	s.span, s.err = ctx.Value(spanKey{}), ctx.Err()
	s.mu.Unlock()
	return s.inner.SignRS256(ctx, digest)
}

// TestTrace_TheSignatureRunsOnTheStartingRequestsContext gives up the
// request that started a signature while a second one waits on it, and
// checks that the signature still runs, under the first request's span.
func TestTrace_TheSignatureRunsOnTheStartingRequestsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var signStartSpan any
		var mu sync.Mutex
		var results []CacheResult
		trace := &Trace{
			JWTStart: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, spanKey{}, ctx.Value(requestKey{}))
			},
			JWTDone: func(_ context.Context, result CacheResult, _ error) {
				mu.Lock()
				results = append(results, result)
				mu.Unlock()
			},
			SignStart: func(ctx context.Context) context.Context {
				signStartSpan = ctx.Value(spanKey{})
				return ctx
			},
		}
		signer := &contextSigner{inner: testSigner(t), release: make(chan struct{})}
		app, _ := newTestApp(t, DefaultBaseURL, signer, WithTrace(trace))

		first, cancel := context.WithCancel(context.WithValue(context.Background(), requestKey{}, "first"))
		var firstErr, secondErr error
		var wg sync.WaitGroup
		wg.Go(func() { firstErr = app.Prime(first) })
		synctest.Wait()
		wg.Go(func() { secondErr = app.Prime(context.WithValue(context.Background(), requestKey{}, "second")) })
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(signer.release)
		wg.Wait()

		if !errors.Is(firstErr, context.Canceled) || secondErr != nil {
			t.Fatalf("errors = %v and %v, want context.Canceled and nil", firstErr, secondErr)
		}
		if signStartSpan != "first" || signer.span != "first" || signer.err != nil {
			t.Fatalf("SignStart saw %v, the signer saw %v and %v; want the first request's span and a live context", signStartSpan, signer.span, signer.err)
		}
		if len(results) != 2 || results[0] != CacheMiss || results[1] != CacheShared {
			t.Fatalf("results = %v, want [miss shared]", results)
		}
	})
}

func TestTrace_SignerErrorReachesTheHooks(t *testing.T) {
	cause := errors.New("vault unreachable")
	rec := &traceRecorder{}
	app, _ := newTestApp(t, DefaultBaseURL, &countingSigner{inner: testSigner(t), err: cause}, WithTrace(rec.trace()))

	err := app.Prime(context.Background())
	if !errors.Is(err, ErrSign) {
		t.Fatalf("Prime error = %v, want ErrSign", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.signErrs) != 1 || !errors.Is(rec.signErrs[0], ErrSign) || !errors.Is(rec.signErrs[0], cause) {
		t.Fatalf("SignDone errors = %v, want one wrapping ErrSign and the cause", rec.signErrs)
	}
	if len(rec.jwtErrs) != 1 || !errors.Is(rec.jwtErrs[0], ErrSign) || rec.results[0] != CacheMiss {
		t.Fatalf("JWTDone got %v and %v, want miss and ErrSign", rec.results, rec.jwtErrs)
	}
}

// TestTrace_HookArgumentsHoldNoSecret runs a call through Transport, a
// token exchange and a failed signature, and searches every argument the
// hooks got for a JWT, a token or key material.
func TestTrace_HookArgumentsHoldNoSecret(t *testing.T) {
	rec := &traceRecorder{}
	fake := newFakeGitHub(t)
	app, _ := newTestApp(t, fake.URL, testSigner(t), WithTrace(rec.trace()))

	client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}
	if _, err := get(t, client, fake.URL+"/orgs/depthmark/installation", nil); err != nil {
		t.Fatalf("GET through Transport: %v", err)
	}
	if _, err := app.InstallationToken(context.Background(), 42, readContents()); err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	failing, _ := newTestApp(t, fake.URL, &countingSigner{inner: testSigner(t), err: errors.New("vault unreachable")}, WithTrace(rec.trace()))
	_ = failing.Prime(context.Background())
	_, _ = failing.InstallationToken(context.Background(), 42, readContents())

	wide := newFakeGitHub(t)
	wide.grant = func(tokenBody) grantJSON {
		return grantJSON{Permissions: map[string]string{"contents": "write"}, RepositorySelection: "all"}
	}
	wideApp, _ := newTestApp(t, wide.URL, testSigner(t), WithTrace(rec.trace()))
	_, _ = wideApp.InstallationToken(context.Background(), 42, readContents())

	rt, err := app.InstallationTransport(&recordingBase{status: http.StatusUnauthorized}, 42, checksWrite())
	if err != nil {
		t.Fatalf("InstallationTransport: %v", err)
	}
	_, _ = send(rt, http.MethodGet, fake.URL+"/repos/depthmark/go-ghkit", nil, nil)
	tok, err := app.InstallationToken(context.Background(), 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	_ = app.Revoke(context.Background(), tok)

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.printed) == 0 || len(rec.tokens) == 0 || rec.revokeStarts == 0 || len(rec.exchanges) == 0 || len(rec.revocations) == 0 {
		t.Fatalf("the hooks recorded %d arguments, %d tokens, %d revocations, %d exchanges and %d TokenRevoked; want some of each",
			len(rec.printed), len(rec.tokens), rec.revokeStarts, len(rec.exchanges), len(rec.revocations))
	}
	for _, text := range rec.printed {
		for _, probe := range []string{"eyJ", "ghs_", "PRIVATE KEY", "-----BEGIN"} {
			if strings.Contains(text, probe) {
				t.Fatalf("a hook argument holds %q: %s", probe, text)
			}
		}
	}
}

func TestWithTrace_NewCopiesTheTrace(t *testing.T) {
	var calls int
	trace := &Trace{JWTDone: func(context.Context, CacheResult, error) { calls++ }}
	app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(trace))
	trace.JWTDone = nil

	if err := app.Prime(context.Background()); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if calls != 1 {
		t.Fatalf("JWTDone calls = %d, want 1: the App must keep the Trace it was built with", calls)
	}
}

func TestWithTrace_NilTraceAndFieldsAreSkipped(t *testing.T) {
	for name, trace := range map[string]*Trace{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(trace))
			if err := app.Prime(context.Background()); err != nil {
				t.Fatalf("Prime: %v", err)
			}
		})
	}
}

// tokenEndpoint stands in for GitHub's token and revocation endpoints in
// memory, for tests under synctest, where an httptest server would never
// let the bubble settle. When release is set, each request waits for it.
type tokenEndpoint struct {
	release chan struct{}

	tokenRequests atomic.Int32
	mu            sync.Mutex
	spans         []any // guarded by mu: the spanKey value of each request's context
}

func (e *tokenEndpoint) RoundTrip(r *http.Request) (*http.Response, error) {
	e.mu.Lock()
	e.spans = append(e.spans, r.Context().Value(spanKey{}))
	e.mu.Unlock()
	if e.release != nil {
		<-e.release
	}
	if r.Method == http.MethodDelete {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	}
	n := e.tokenRequests.Add(1)
	body := fmt.Sprintf(`{"token":"ghs_fake%d","expires_at":%q,"permissions":{"checks":"write","metadata":"read"},"repository_selection":"selected","repositories":[{"name":"go-ghkit"}]}`,
		n, testNow.Add(time.Hour).Format(time.RFC3339))
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestTrace_ConcurrentTokenRequestsShareOneExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &traceRecorder{}
		trace := rec.trace()
		trace.TokenStart = func(ctx context.Context, _ TokenScope) context.Context {
			return context.WithValue(ctx, spanKey{}, "token span")
		}
		endpoint := &tokenEndpoint{release: make(chan struct{})}
		app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(trace), WithHTTPClient(&http.Client{Transport: endpoint}))

		const callers = 50
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() { _, errs[i] = app.InstallationToken(context.Background(), 42, checksWrite()) })
		}
		// Every caller now waits on the one exchange in flight.
		synctest.Wait()
		close(endpoint.release)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("caller %d: %v", i, err)
			}
		}

		if _, err := app.InstallationToken(context.Background(), 42, checksWrite()); err != nil {
			t.Fatalf("a later call: %v", err)
		}
		counts := map[string]int{}
		for _, got := range rec.tokens {
			counts[got]++
		}
		const scope = "42 map[checks:write] [go-ghkit]"
		want := map[string]int{scope + " miss": 1, scope + " shared": callers - 1, scope + " hit": 1}
		if !maps.Equal(counts, want) || endpoint.tokenRequests.Load() != 1 {
			t.Fatalf("TokenDone %v and %d token requests; want %v and 1", counts, endpoint.tokenRequests.Load(), want)
		}
		if len(endpoint.spans) != 1 || endpoint.spans[0] != "token span" {
			t.Fatalf("GitHub's token request ran on spans %v, want the one TokenStart set", endpoint.spans)
		}
		if len(rec.exchanges) != 1 || rec.exchanges[0].Err != nil {
			t.Fatalf("TokenExchanged got %v, want one exchange with no error", rec.exchanges)
		}
	})
}

func TestTrace_TokenDoneCarriesTheScopeAndTheError(t *testing.T) {
	signerErr := errors.New("vault unreachable")
	tests := []struct {
		name        string
		setup       func(*fakeGitHub)
		signer      Signer
		wantErr     func(error) bool
		wantRevokes int
	}{
		{name: "granted", wantErr: func(err error) bool { return err == nil }},
		{
			name:    "GitHub refuses",
			setup:   func(gh *fakeGitHub) { gh.tokenStatus = http.StatusUnprocessableEntity },
			wantErr: func(err error) bool { var apiErr *APIError; return errors.As(err, &apiErr) && apiErr.StatusCode == 422 },
		},
		{
			name:    "the key cannot sign",
			signer:  &countingSigner{err: signerErr},
			wantErr: func(err error) bool { return errors.Is(err, ErrSign) && errors.Is(err, signerErr) },
		},
		{
			name: "a wider grant, revoked",
			setup: func(gh *fakeGitHub) {
				gh.grant = func(tokenBody) grantJSON {
					return grantJSON{Permissions: map[string]string{"checks": "admin"}, RepositorySelection: "selected", Repositories: []repoJSON{{Name: "go-ghkit"}}}
				}
			},
			wantErr:     func(err error) bool { return errors.Is(err, ErrWiderGrant) },
			wantRevokes: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			if tt.setup != nil {
				tt.setup(gh)
			}
			signer := tt.signer
			if signer == nil {
				signer = testSigner(t)
			}
			rec := &traceRecorder{}
			app, _ := newTestApp(t, gh.URL, signer, WithTrace(rec.trace()))
			_, err := app.InstallationToken(context.Background(), 42, checksWrite())

			rec.mu.Lock()
			defer rec.mu.Unlock()
			if want := []string{"42 map[checks:write] [go-ghkit] miss"}; !slices.Equal(rec.tokens, want) {
				t.Fatalf("TokenDone got %v, want %v", rec.tokens, want)
			}
			if !tt.wantErr(err) || rec.tokenErrs[0] != err {
				t.Fatalf("TokenDone got error %v, the caller %v", rec.tokenErrs[0], err)
			}
			if rec.revokeStarts != tt.wantRevokes || len(rec.revokeErrs) != tt.wantRevokes {
				t.Fatalf("revocation events %d and %d, want %d of each", rec.revokeStarts, len(rec.revokeErrs), tt.wantRevokes)
			}
			if tt.wantRevokes > 0 && (rec.revokeErrs[0] != nil || gh.revocations.Load() != 1) {
				t.Fatalf("RevokeDone got %v after %d revocations, want nil after 1", rec.revokeErrs[0], gh.revocations.Load())
			}
		})
	}

	t.Run("a TokenRequest refused before GitHub reports nothing", func(t *testing.T) {
		rec := &traceRecorder{}
		app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(rec.trace()))
		if _, err := app.InstallationToken(context.Background(), 42, TokenRequest{}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v, want ErrInvalidRequest", err)
		}
		if len(rec.printed) != 0 {
			t.Fatalf("hooks got %v, want nothing", rec.printed)
		}
	})
}

func TestTrace_RevokeReportsGitHubsAnswer(t *testing.T) {
	for _, tt := range []struct {
		status  int
		wantErr bool
	}{{status: 0}, {status: http.StatusUnauthorized}, {status: http.StatusInternalServerError, wantErr: true}} {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.revokeStatus = tt.status
			rec := &traceRecorder{}
			app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(rec.trace()))
			tok, err := app.InstallationToken(context.Background(), 42, readContents())
			if err != nil {
				t.Fatalf("InstallationToken: %v", err)
			}
			err = app.Revoke(context.Background(), tok)
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if rec.revokeStarts != 1 || len(rec.revokeErrs) != 1 || rec.revokeErrs[0] != err || (err != nil) != tt.wantErr {
				t.Fatalf("revocation events %d, %v; Revoke returned %v; want one pair with Revoke's error", rec.revokeStarts, rec.revokeErrs, err)
			}
		})
	}
}

func TestTrace_TransportReportsTokensOnTheRequestsContext(t *testing.T) {
	gh := newFakeGitHub(t)
	var mu sync.Mutex
	var seen []string
	trace := &Trace{
		TokenStart: func(ctx context.Context, _ TokenScope) context.Context {
			mu.Lock()
			seen = append(seen, fmt.Sprint("start ", ctx.Value(requestKey{})))
			mu.Unlock()
			return ctx
		},
		TokenDone: func(ctx context.Context, _ TokenScope, result CacheResult, _ error) {
			mu.Lock()
			seen = append(seen, fmt.Sprint("done ", ctx.Value(requestKey{}), " ", result))
			mu.Unlock()
		},
	}
	app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(trace))
	rt := newInstallationTransport(t, app, &recordingBase{}, checksWrite())
	for _, name := range []string{"first", "second"} {
		req, err := http.NewRequestWithContext(context.WithValue(context.Background(), requestKey{}, name), http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		if _, err := rt.RoundTrip(req); err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
	}
	if want := []string{"start first", "done first miss", "start second", "done second hit"}; !slices.Equal(seen, want) {
		t.Fatalf("events %v, want %v", seen, want)
	}
}

func TestTrace_TokenExchangedReportsTheGrant(t *testing.T) {
	signerErr := errors.New("vault unreachable")
	byID := TokenRequest{Permissions: map[string]string{"checks": "write"}, RepositoryIDs: []int64{9, 7, 9}}
	tests := []struct {
		name   string
		req    TokenRequest
		setup  func(*fakeGitHub)
		signer Signer
		want   TokenExchange // Err is checked by wantErr
		// wantErr says whether the error is the one expected.
		wantErr func(error) bool
	}{
		{
			name: "created, by name",
			req:  checksWrite(),
			want: TokenExchange{
				Scope:               TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, Repositories: []string{"go-ghkit"}},
				HashedToken:         hashToken("ghs_fake1"),
				Permissions:         map[string]string{"checks": "write", "metadata": "read"},
				RepositorySelection: "selected",
				Repositories:        []string{"go-ghkit"},
				RepositoryIDs:       []int64{0},
				ExpiresAt:           testNow.Add(time.Hour),
			},
			wantErr: func(err error) bool { return err == nil },
		},
		{
			name: "created, by ID",
			req:  byID,
			want: TokenExchange{
				Scope:               TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, RepositoryIDs: []int64{7, 9}},
				HashedToken:         hashToken("ghs_fake1"),
				Permissions:         map[string]string{"checks": "write", "metadata": "read"},
				RepositorySelection: "selected",
				Repositories:        []string{"repo7", "repo9"},
				RepositoryIDs:       []int64{7, 9},
				ExpiresAt:           testNow.Add(time.Hour),
			},
			wantErr: func(err error) bool { return err == nil },
		},
		{
			name:    "GitHub refuses",
			req:     byID,
			setup:   func(gh *fakeGitHub) { gh.tokenStatus = http.StatusUnprocessableEntity },
			want:    TokenExchange{Scope: TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, RepositoryIDs: []int64{7, 9}}},
			wantErr: func(err error) bool { var apiErr *APIError; return errors.As(err, &apiErr) && apiErr.StatusCode == 422 },
		},
		{
			name:    "the key cannot sign",
			req:     checksWrite(),
			signer:  &countingSigner{err: signerErr},
			want:    TokenExchange{Scope: TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, Repositories: []string{"go-ghkit"}}},
			wantErr: func(err error) bool { return errors.Is(err, ErrSign) && errors.Is(err, signerErr) },
		},
		{
			name: "an answer without a token",
			req:  checksWrite(),
			setup: func(gh *fakeGitHub) {
				gh.grant = func(tokenBody) grantJSON {
					return grantJSON{Token: "-", Permissions: map[string]string{"checks": "write"}}
				}
			},
			want:    TokenExchange{Scope: TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, Repositories: []string{"go-ghkit"}}},
			wantErr: func(err error) bool { return errors.Is(err, ErrUnexpectedResponse) },
		},
		{
			name: "a wider grant, refused",
			req:  byID,
			setup: func(gh *fakeGitHub) {
				gh.grant = func(tokenBody) grantJSON {
					return grantJSON{Permissions: map[string]string{"checks": "write"}, RepositorySelection: "selected", Repositories: []repoJSON{{ID: 7, Name: "repo7"}, {ID: 8, Name: "repo8"}}}
				}
			},
			want: TokenExchange{
				Scope:               TokenScope{InstallationID: 42, Permissions: map[string]string{"checks": "write"}, RepositoryIDs: []int64{7, 9}},
				HashedToken:         hashToken("ghs_fake1"),
				Permissions:         map[string]string{"checks": "write"},
				RepositorySelection: "selected",
				Repositories:        []string{"repo7", "repo8"},
				RepositoryIDs:       []int64{7, 8},
				ExpiresAt:           testNow.Add(time.Hour),
			},
			wantErr: func(err error) bool { return errors.Is(err, ErrWiderGrant) },
		},
		{
			name: "an expiry that is not RFC 3339, refused",
			req:  readContents(),
			setup: func(gh *fakeGitHub) {
				gh.grant = func(tokenBody) grantJSON {
					return grantJSON{ExpiresAt: "tomorrow", Permissions: map[string]string{"contents": "read"}, RepositorySelection: "all"}
				}
			},
			want: TokenExchange{
				Scope:               TokenScope{InstallationID: 42, Permissions: map[string]string{"contents": "read"}},
				HashedToken:         hashToken("ghs_fake1"),
				Permissions:         map[string]string{"contents": "read"},
				RepositorySelection: "all",
			},
			wantErr: func(err error) bool { return errors.Is(err, ErrUnexpectedResponse) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			if tt.setup != nil {
				tt.setup(gh)
			}
			signer := tt.signer
			if signer == nil {
				signer = testSigner(t)
			}
			rec := &traceRecorder{}
			app, _ := newTestApp(t, gh.URL, signer, WithTrace(rec.trace()))
			_, err := app.InstallationToken(context.Background(), 42, tt.req)
			// A second call is served from the cache, or exchanges again
			// after a failure: either way, it reports its own exchange only.
			_, _ = app.InstallationToken(context.Background(), 42, tt.req)

			rec.mu.Lock()
			defer rec.mu.Unlock()
			wantExchanges := int(gh.tokenRequests.Load())
			if tt.signer != nil {
				wantExchanges = 2 // nothing reaches GitHub, but each call tried
			}
			if len(rec.exchanges) != wantExchanges {
				t.Fatalf("TokenExchanged ran %d times, want %d", len(rec.exchanges), wantExchanges)
			}
			got := rec.exchanges[0]
			if !tt.wantErr(got.Err) || got.Err != err {
				t.Fatalf("TokenExchanged got error %v, the caller %v", got.Err, err)
			}
			if !sameExchange(got, tt.want) {
				t.Fatalf("TokenExchanged got\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

// sameExchange compares two TokenExchanges, but for Err.
func sameExchange(got, want TokenExchange) bool {
	return got.Scope.InstallationID == want.Scope.InstallationID &&
		maps.Equal(got.Scope.Permissions, want.Scope.Permissions) &&
		slices.Equal(got.Scope.Repositories, want.Scope.Repositories) &&
		slices.Equal(got.Scope.RepositoryIDs, want.Scope.RepositoryIDs) &&
		got.HashedToken == want.HashedToken &&
		maps.Equal(got.Permissions, want.Permissions) &&
		got.RepositorySelection == want.RepositorySelection &&
		slices.Equal(got.Repositories, want.Repositories) &&
		slices.Equal(got.RepositoryIDs, want.RepositoryIDs) &&
		got.ExpiresAt.Equal(want.ExpiresAt)
}

func TestTrace_TokenRevokedNamesTheToken(t *testing.T) {
	t.Run("a call to Revoke", func(t *testing.T) {
		for _, tt := range []struct {
			status  int
			wantErr bool
		}{{status: 0}, {status: http.StatusUnauthorized}, {status: http.StatusInternalServerError, wantErr: true}} {
			t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
				gh := newFakeGitHub(t)
				gh.revokeStatus = tt.status
				rec := &traceRecorder{}
				app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(rec.trace()))
				tok, err := app.InstallationToken(context.Background(), 42, readContents())
				if err != nil {
					t.Fatalf("InstallationToken: %v", err)
				}
				err = app.Revoke(context.Background(), tok)

				rec.mu.Lock()
				defer rec.mu.Unlock()
				want := TokenRevocation{InstallationID: 42, HashedToken: hashToken("ghs_fake1"), Err: err}
				if len(rec.revocations) != 1 || rec.revocations[0] != want || (err != nil) != tt.wantErr {
					t.Fatalf("TokenRevoked got %+v, want [%+v]", rec.revocations, want)
				}
			})
		}
	})

	t.Run("a token the App did not return", func(t *testing.T) {
		gh := newFakeGitHub(t)
		rec := &traceRecorder{}
		app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(rec.trace()))
		if err := app.Revoke(context.Background(), Token{Value: "ghs_elsewhere"}); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		want := TokenRevocation{HashedToken: hashToken("ghs_elsewhere")}
		if len(rec.revocations) != 1 || rec.revocations[0] != want {
			t.Fatalf("TokenRevoked got %+v, want [%+v]", rec.revocations, want)
		}
	})

	t.Run("a token the App refused", func(t *testing.T) {
		gh := newFakeGitHub(t)
		gh.grant = func(tokenBody) grantJSON {
			return grantJSON{Permissions: map[string]string{"contents": "write"}, RepositorySelection: "all"}
		}
		rec := &traceRecorder{}
		var order []string // the hooks run on the exchange's goroutine, one at a time
		trace := rec.trace()
		exchanged, revoked := trace.TokenExchanged, trace.TokenRevoked
		trace.TokenExchanged = func(ctx context.Context, e TokenExchange) { order = append(order, "exchanged"); exchanged(ctx, e) }
		trace.TokenRevoked = func(ctx context.Context, r TokenRevocation) { order = append(order, "revoked"); revoked(ctx, r) }
		app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(trace))
		if _, err := app.InstallationToken(context.Background(), 42, readContents()); !errors.Is(err, ErrWiderGrant) {
			t.Fatalf("error = %v, want ErrWiderGrant", err)
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		want := TokenRevocation{InstallationID: 42, HashedToken: hashToken("ghs_fake1"), Refused: true}
		if len(rec.revocations) != 1 || rec.revocations[0] != want {
			t.Fatalf("TokenRevoked got %+v, want [%+v]", rec.revocations, want)
		}
		// The refusal is reported before the revocation, so an audit reads
		// in the order it happened.
		if len(rec.exchanges) != 1 || !errors.Is(rec.exchanges[0].Err, ErrWiderGrant) || !slices.Equal(order, []string{"exchanged", "revoked"}) {
			t.Fatalf("TokenExchanged got %+v, in the order %v; want one ErrWiderGrant, then the revocation", rec.exchanges, order)
		}
	})
}

func TestHashToken_IsGitHubsHashedToken(t *testing.T) {
	// echo -n ghs_example | openssl dgst -sha256 -binary | base64, the
	// command GitHub documents for searching its audit log.
	const want = "UMaRjVoedd29MJgtcZ6b6jIFPLlG7OzD84ZhFi+79Cc="
	if got := hashToken("ghs_example"); got != want {
		t.Fatalf("hashToken(ghs_example) = %q, want %q", got, want)
	}
}
