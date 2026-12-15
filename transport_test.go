package ghkit

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// closeRecorder is a request body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (b *closeRecorder) Close() error {
	b.closed.Store(true)
	return nil
}

// countingServer counts the requests it receives, and answers 200.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &received
}

func get(t *testing.T, client *http.Client, url string, header http.Header) (*http.Request, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200", url, resp.StatusCode)
		}
	}
	return req, err
}

func TestTransport_AttachesTheAppJWTForTheBaseURL(t *testing.T) {
	fake := newFakeGitHub(t)
	app, _ := newTestApp(t, fake.URL, testSigner(t))
	client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}

	// The fake checks the bearer credential is an App JWT from the test key.
	req, err := get(t, client, fake.URL+"/orgs/depthmark/installation", nil)
	if err != nil {
		t.Fatalf("GET through Transport: %v", err)
	}
	if fake.lookups.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", fake.lookups.Load())
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("the caller's request now carries Authorization %q; want it unchanged", got)
	}
}

// TestTransport_RefusesWhatTheJWTMustNotReach sends requests the App JWT
// must not reach, and checks each fails with ErrInvalidRequest, reaches no
// server, and has its body closed.
func TestTransport_RefusesWhatTheJWTMustNotReach(t *testing.T) {
	other, otherReceived := countingServer(t)
	base, baseReceived := countingServer(t)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/app", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	tests := []struct {
		name    string
		baseURL string
		url     string
		header  http.Header
	}{
		{name: "another host", baseURL: base.URL, url: other.URL + "/app"},
		{name: "another scheme", baseURL: base.URL, url: strings.Replace(base.URL, "http://", "https://", 1) + "/app"},
		{name: "a redirect to another host", baseURL: redirector.URL, url: redirector.URL + "/app"},
		{name: "an Authorization header", baseURL: base.URL, url: base.URL + "/app", header: http.Header{"Authorization": {"Bearer ghs_caller"}}},
		{name: "an Authorization header written lower case", baseURL: base.URL, url: base.URL + "/app", header: http.Header{"authorization": {"token ghs_caller"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			otherBefore, baseBefore := otherReceived.Load(), baseReceived.Load()
			app, _ := newTestApp(t, tt.baseURL, testSigner(t))
			client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}

			_, err := get(t, client, tt.url, tt.header)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			assertNoSecret(t, err, nil)
			if otherReceived.Load() != otherBefore || baseReceived.Load() != baseBefore {
				t.Fatal("a refused request reached a server")
			}
		})
	}

	t.Run("the body of a refused request is closed", func(t *testing.T) {
		app, _ := newTestApp(t, base.URL, testSigner(t))
		body := &closeRecorder{Reader: strings.NewReader("{}")}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, other.URL+"/app", body)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		if _, err := app.Transport(nil).RoundTrip(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v, want ErrInvalidRequest", err)
		}
		if !body.closed.Load() {
			t.Fatal("RoundTrip left the body of a refused request open")
		}
	})
}

func TestTransport_SignerErrorSendsNothing(t *testing.T) {
	cause := errors.New("vault unreachable")
	app, _ := newTestApp(t, "https://api.github.com", &countingSigner{inner: testSigner(t), err: cause})
	var sent atomic.Int32
	base := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		sent.Add(1)
		return nil, errors.New("unreachable")
	})
	body := &closeRecorder{Reader: strings.NewReader("{}")}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.github.com/app/installations/42/access_tokens", body)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}

	_, err = app.Transport(base).RoundTrip(req)
	if !errors.Is(err, ErrSign) || !errors.Is(err, cause) {
		t.Fatalf("error = %v, want ErrSign wrapping the signer's error", err)
	}
	assertNoSecret(t, err, testKeyPEM(t))
	if sent.Load() != 0 {
		t.Fatal("the request was sent without an App JWT")
	}
	if !body.closed.Load() {
		t.Fatal("RoundTrip left the body open")
	}
	if err := app.Prime(context.Background()); !errors.Is(err, ErrSign) {
		t.Fatalf("Prime error = %v, want ErrSign", err)
	}
}

type requestKey struct{}

type hookKey struct{}

// TestTransport_BaseGetsTheRequestsOwnContext checks that the context a
// Trace hook returns stays with the JWT's events: base sees the request's
// own, so an instrumenting base parents its span on the caller's span.
func TestTransport_BaseGetsTheRequestsOwnContext(t *testing.T) {
	trace := &Trace{
		JWTStart: func(ctx context.Context) context.Context { return context.WithValue(ctx, hookKey{}, "jwt span") },
	}
	app, _ := newTestApp(t, "https://api.github.com", testSigner(t), WithTrace(trace))
	var sawRequest, sawHook any
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		sawRequest, sawHook = r.Context().Value(requestKey{}), r.Context().Value(hookKey{})
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	ctx := context.WithValue(context.Background(), requestKey{}, "caller span")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/app", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	if _, err := app.Transport(base).RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if sawRequest != "caller span" || sawHook != nil {
		t.Fatalf("base saw request value %v and hook value %v; want the request's own context", sawRequest, sawHook)
	}
}

// TestTransport_SendsTheGitHubSTSGolden checks that, with a 10-minute
// lifetime and the fixed clock, the JWT a request carries is the one
// github-sts signed at ebfc6f0 (see TestAppJWT_EqualsTheGitHubSTSGolden).
func TestTransport_SendsTheGitHubSTSGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "app-jwt-signing-input.golden"))
	if err != nil {
		t.Fatalf("reading the golden signing input: %v", err)
	}
	signer := testSigner(t)
	app, _ := newTestApp(t, "https://api.github.com", signer, WithJWTLifetime(10*time.Minute))
	var sent string
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		sent, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/app", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	if _, err := app.Transport(base).RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	input := sent[:max(strings.LastIndexByte(sent, '.'), 0)]
	if want := strings.TrimSpace(string(golden)); input != want {
		t.Fatalf("the JWT's header and claims differ from github-sts's\n got: %s\nwant: %s", input, want)
	}
	if _, err := verifyJWT(&signer.key.PublicKey, sent); err != nil {
		t.Fatalf("verifyJWT: %v", err)
	}
}

func checksWrite() TokenRequest {
	return TokenRequest{Permissions: map[string]string{"checks": "write"}, Repositories: []string{"go-ghkit"}}
}

// recordingBase answers each request with status, from the first call on
// or only for the first when firstOnly is set, and records the
// Authorization header of each.
type recordingBase struct {
	status    int
	firstOnly bool
	body      string
	onCall    func() // runs before the answer, when set

	calls atomic.Int32
	mu    sync.Mutex
	auth  []string // guarded by mu
}

func (b *recordingBase) RoundTrip(r *http.Request) (*http.Response, error) {
	n := b.calls.Add(1)
	b.mu.Lock()
	b.auth = append(b.auth, r.Header.Get("Authorization"))
	b.mu.Unlock()
	if b.onCall != nil {
		b.onCall()
	}
	status := http.StatusOK
	if b.status != 0 && (!b.firstOnly || n == 1) {
		status = b.status
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(b.body)), Header: http.Header{}, Request: r}, nil
}

func (b *recordingBase) authorizations() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.auth...)
}

// send sends one request through rt, safe to call from any goroutine.
func send(rt http.RoundTripper, method, url string, header http.Header, body io.ReadCloser) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		return nil, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	return rt.RoundTrip(req)
}

func newInstallationTransport(t *testing.T, app *App, base http.RoundTripper, req TokenRequest) http.RoundTripper {
	t.Helper()
	rt, err := app.InstallationTransport(base, 42, req)
	if err != nil {
		t.Fatalf("InstallationTransport: %v", err)
	}
	return rt
}

// seedToken caches value as installation 42's token for req, so a test
// needs no token exchange.
func seedToken(t *testing.T, app *App, req TokenRequest, value string) {
	t.Helper()
	s, err := newScope(42, req)
	if err != nil {
		t.Fatalf("newScope: %v", err)
	}
	app.storeToken(Token{Value: value, ExpiresAt: testNow.Add(time.Hour), Permissions: req.Permissions, key: s.key})
}

func TestInstallationTransport_AttachesTheTokenForTheBaseURL(t *testing.T) {
	gh := newFakeGitHub(t)
	app, clock := newTestApp(t, gh.URL, testSigner(t))
	base := &recordingBase{}
	client := &http.Client{Transport: newInstallationTransport(t, app, base, checksWrite()), Timeout: time.Minute}

	const requests = 50
	errs := make([]error, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil)
			if err != nil {
				errs[i] = err
				return
			}
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if req.Header.Get("Authorization") != "" {
					err = errors.New("the caller's request now carries Authorization")
				}
			}
			errs[i] = err
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if got := gh.tokenRequests.Load(); got != 1 {
		t.Fatalf("token requests = %d for %d concurrent requests, want 1", got, requests)
	}
	for i, got := range base.authorizations() {
		if got != "Bearer ghs_fake1" {
			t.Fatalf("request %d carried Authorization %q, want Bearer ghs_fake1", i, got)
		}
	}
	body := gh.tokenBodies()[0]
	if want := map[string]string{"checks": "write"}; !maps.Equal(body.Permissions, want) {
		t.Errorf("asked for permissions %v, want %v", body.Permissions, want)
	}
	if want := []string{"go-ghkit"}; !slices.Equal(body.Repositories, want) {
		t.Errorf("asked for repositories %v, want %v", body.Repositories, want)
	}

	// The token expires an hour after testNow; 10 minutes before, the
	// next request gets a new one.
	clock.set(testNow.Add(50 * time.Minute))
	if _, err := get(t, client, gh.URL+"/repos/depthmark/go-ghkit", nil); err != nil {
		t.Fatalf("request past the refresh: %v", err)
	}
	if got := gh.tokenRequests.Load(); got != 2 {
		t.Fatalf("token requests = %d after the refresh time, want 2", got)
	}
	if auth := base.authorizations(); auth[len(auth)-1] != "Bearer ghs_fake2" {
		t.Fatalf("the request past the refresh carried %q, want Bearer ghs_fake2", auth[len(auth)-1])
	}
}

// TestInstallationTransport_RefusesWhatTheTokenMustNotReach sends requests
// the token must not reach, and checks each fails with ErrInvalidRequest,
// reaches no server, asks for no token, and has its body closed.
func TestInstallationTransport_RefusesWhatTheTokenMustNotReach(t *testing.T) {
	other, otherReceived := countingServer(t)
	base, baseReceived := countingServer(t)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/repos/depthmark/go-ghkit", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	tests := []struct {
		name    string
		baseURL string
		url     string
		header  http.Header
		seed    bool // the first hop reaches the base URL, so it needs a token
	}{
		{name: "another host", baseURL: base.URL, url: other.URL + "/repos/depthmark/go-ghkit"},
		{name: "another scheme", baseURL: base.URL, url: strings.Replace(base.URL, "http://", "https://", 1) + "/repos/depthmark/go-ghkit"},
		{name: "a redirect to another host", baseURL: redirector.URL, url: redirector.URL + "/repos/depthmark/go-ghkit", seed: true},
		{name: "an Authorization header", baseURL: base.URL, url: base.URL + "/repos/depthmark/go-ghkit", header: http.Header{"Authorization": {"Bearer ghs_caller"}}},
		{name: "an Authorization header written lower case", baseURL: base.URL, url: base.URL + "/repos/depthmark/go-ghkit", header: http.Header{"authorization": {"token ghs_caller"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			otherBefore, baseBefore := otherReceived.Load(), baseReceived.Load()
			app, _ := newTestApp(t, tt.baseURL, testSigner(t))
			if tt.seed {
				seedToken(t, app, checksWrite(), "ghs_seeded")
			}
			client := &http.Client{Transport: newInstallationTransport(t, app, nil, checksWrite()), Timeout: time.Minute}

			_, err := get(t, client, tt.url, tt.header)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			assertNoSecret(t, err, nil)
			// A token request would reach base, the App's base URL.
			if otherReceived.Load() != otherBefore || baseReceived.Load() != baseBefore {
				t.Fatal("a refused request, or a token request for it, reached a server")
			}
		})
	}

	t.Run("the body of a refused request is closed", func(t *testing.T) {
		app, _ := newTestApp(t, base.URL, testSigner(t))
		body := &closeRecorder{Reader: strings.NewReader("{}")}
		_, err := send(newInstallationTransport(t, app, nil, checksWrite()), http.MethodPost, other.URL+"/repos/depthmark/go-ghkit/check-runs", nil, body)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v, want ErrInvalidRequest", err)
		}
		if !body.closed.Load() {
			t.Fatal("RoundTrip left the body of a refused request open")
		}
	})
}

func TestInstallationTransport_InvalidRequestIsRefusedWhenBuilt(t *testing.T) {
	tests := []struct {
		name           string
		installationID int64
		req            TokenRequest
	}{
		{name: "installation 0", installationID: 0, req: checksWrite()},
		{name: "a negative installation", installationID: -1, req: checksWrite()},
		{name: "no permission", installationID: 42, req: TokenRequest{}},
		{name: "a permission name outside the pattern", installationID: 42, req: TokenRequest{Permissions: map[string]string{"Checks": "write"}}},
		{name: "an unknown level", installationID: 42, req: TokenRequest{Permissions: map[string]string{"checks": "maintain"}}},
		{name: "an empty repository list", installationID: 42, req: TokenRequest{Permissions: map[string]string{"checks": "write"}, Repositories: []string{}}},
		{name: "a repository with its owner", installationID: 42, req: TokenRequest{Permissions: map[string]string{"checks": "write"}, Repositories: []string{"depthmark/go-ghkit"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, _ := newTestApp(t, "https://api.github.com", testSigner(t))
			rt, err := app.InstallationTransport(nil, tt.installationID, tt.req)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			if rt != nil {
				t.Fatal("got a transport along with the error")
			}
		})
	}
}

func TestInstallationTransport_TokenErrorSendsNothing(t *testing.T) {
	signerErr := errors.New("vault unreachable")
	tests := []struct {
		name    string
		setup   func(*fakeGitHub)
		signer  func(*testing.T) Signer
		wantErr func(*testing.T, error)
	}{
		{
			name:  "GitHub refuses the token",
			setup: func(gh *fakeGitHub) { gh.tokenStatus = http.StatusUnprocessableEntity },
			wantErr: func(t *testing.T, err error) {
				if got := errorAs[*APIError](t, err).StatusCode; got != http.StatusUnprocessableEntity {
					t.Fatalf("status = %d, want 422", got)
				}
			},
		},
		{
			name:   "the key cannot sign",
			signer: func(t *testing.T) Signer { return &countingSigner{inner: testSigner(t), err: signerErr} },
			wantErr: func(t *testing.T, err error) {
				if !errors.Is(err, ErrSign) || !errors.Is(err, signerErr) {
					t.Fatalf("error = %v, want ErrSign wrapping the signer's error", err)
				}
			},
		},
		{
			name: "GitHub grants more than asked",
			setup: func(gh *fakeGitHub) {
				gh.grant = func(tokenBody) grantJSON {
					return grantJSON{
						Permissions:         map[string]string{"checks": "write", "contents": "write"},
						RepositorySelection: "selected",
						Repositories:        []repoJSON{{Name: "go-ghkit"}},
					}
				}
			},
			wantErr: func(t *testing.T, err error) {
				if !errors.Is(err, ErrWiderGrant) {
					t.Fatalf("error = %v, want ErrWiderGrant", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			if tt.setup != nil {
				tt.setup(gh)
			}
			var signer Signer = testSigner(t)
			if tt.signer != nil {
				signer = tt.signer(t)
			}
			app, _ := newTestApp(t, gh.URL, signer)
			base := &recordingBase{}
			body := &closeRecorder{Reader: strings.NewReader("{}")}

			_, err := send(newInstallationTransport(t, app, base, checksWrite()), http.MethodPost, gh.URL+"/repos/depthmark/go-ghkit/check-runs", nil, body)
			tt.wantErr(t, err)
			assertNoSecret(t, err, testKeyPEM(t))
			if base.calls.Load() != 0 {
				t.Fatal("the request was sent without a token")
			}
			if !body.closed.Load() {
				t.Fatal("RoundTrip left the body open")
			}
		})
	}
}

func TestInstallationTransport_UnauthorizedDropsTheToken(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	const answer = `{"message":"Bad credentials"}`
	base := &recordingBase{status: http.StatusUnauthorized, firstOnly: true, body: answer}
	rt := newInstallationTransport(t, app, base, checksWrite())

	resp, err := send(rt, http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil, nil)
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || string(got) != answer {
		t.Fatalf("the caller got %d %q, want GitHub's 401 %q unchanged", resp.StatusCode, got, answer)
	}
	if base.calls.Load() != 1 {
		t.Fatalf("base was called %d times for one request, want 1: a 401 is not retried", base.calls.Load())
	}

	if _, err := send(rt, http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil, nil); err != nil {
		t.Fatalf("second request: %v", err)
	}
	if got := gh.tokenRequests.Load(); got != 2 {
		t.Fatalf("token requests = %d, want 2: the 401 must drop the cached token", got)
	}
	if want := []string{"Bearer ghs_fake1", "Bearer ghs_fake2"}; !slices.Equal(base.authorizations(), want) {
		t.Fatalf("requests carried %v, want %v", base.authorizations(), want)
	}
}

func TestInstallationTransport_OnlyUnauthorizedDropsTheToken(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			gh := newFakeGitHub(t)
			app, _ := newTestApp(t, gh.URL, testSigner(t))
			rt := newInstallationTransport(t, app, &recordingBase{status: status, firstOnly: true}, checksWrite())
			for range 2 {
				if _, err := send(rt, http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil, nil); err != nil {
					t.Fatalf("request: %v", err)
				}
			}
			if got := gh.tokenRequests.Load(); got != 1 {
				t.Fatalf("token requests = %d after a %d, want 1", got, status)
			}
		})
	}

	t.Run("a 401 keeps a newer token", func(t *testing.T) {
		gh := newFakeGitHub(t)
		app, _ := newTestApp(t, gh.URL, testSigner(t))
		// While the first request is out, another caller caches a newer
		// token for the same scope; the 401 for the older one keeps it.
		base := &recordingBase{status: http.StatusUnauthorized, firstOnly: true}
		var once sync.Once
		base.onCall = func() { once.Do(func() { seedToken(t, app, checksWrite(), "ghs_newer") }) }
		rt := newInstallationTransport(t, app, base, checksWrite())
		for range 2 {
			if _, err := send(rt, http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil, nil); err != nil {
				t.Fatalf("request: %v", err)
			}
		}
		if want := []string{"Bearer ghs_fake1", "Bearer ghs_newer"}; !slices.Equal(base.authorizations(), want) {
			t.Fatalf("requests carried %v, want %v", base.authorizations(), want)
		}
	})
}

func TestInstallationTransport_CallerChangesDoNotReachIt(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	req := checksWrite()
	rt := newInstallationTransport(t, app, &recordingBase{}, req)
	req.Permissions["contents"] = "write"
	req.Repositories[0] = "other"

	if _, err := send(rt, http.MethodGet, gh.URL+"/repos/depthmark/go-ghkit", nil, nil); err != nil {
		t.Fatalf("request: %v", err)
	}
	body := gh.tokenBodies()[0]
	if want := map[string]string{"checks": "write"}; !maps.Equal(body.Permissions, want) {
		t.Errorf("asked for permissions %v, want %v as built", body.Permissions, want)
	}
	if want := []string{"go-ghkit"}; !slices.Equal(body.Repositories, want) {
		t.Errorf("asked for repositories %v, want %v as built", body.Repositories, want)
	}
}
