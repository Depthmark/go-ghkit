package ghkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func readContents() TokenRequest {
	return TokenRequest{Permissions: map[string]string{"contents": "read"}}
}

func TestInstallationToken_NarrowedToTheRequest(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))

	tok, err := app.InstallationToken(context.Background(), 42, TokenRequest{
		Permissions:  map[string]string{"contents": "read", "issues": "write"},
		Repositories: []string{"zeta", "go-ghkit", "Go-GHKit"},
	})
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}

	bodies := gh.tokenBodies()
	if len(bodies) != 1 {
		t.Fatalf("GitHub received %d token requests, want 1", len(bodies))
	}
	wantPerms := map[string]string{"contents": "read", "issues": "write"}
	if !maps.Equal(bodies[0].Permissions, wantPerms) {
		t.Errorf("requested permissions = %v, want %v", bodies[0].Permissions, wantPerms)
	}
	if want := []string{"go-ghkit", "zeta"}; !slices.Equal(bodies[0].Repositories, want) {
		t.Errorf("requested repositories = %v, want %v, sorted with duplicates removed", bodies[0].Repositories, want)
	}

	if tok.Value != "ghs_fake1" {
		t.Errorf("value = %q, want ghs_fake1", tok.Value)
	}
	if want := testNow.Add(time.Hour); !tok.ExpiresAt.Equal(want) {
		t.Errorf("expires at %s, want %s", tok.ExpiresAt, want)
	}
	wantGrant := map[string]string{"contents": "read", "issues": "write", "metadata": "read"}
	if !maps.Equal(tok.Permissions, wantGrant) {
		t.Errorf("granted permissions = %v, want %v", tok.Permissions, wantGrant)
	}
	if want := []string{"go-ghkit", "zeta"}; !slices.Equal(tok.Repositories, want) {
		t.Errorf("granted repositories = %v, want %v", tok.Repositories, want)
	}
}

func TestInstallationToken_ConcurrentCallersShareOneSignatureAndOneRequest(t *testing.T) {
	gh := newFakeGitHub(t)
	signer := &countingSigner{inner: testSigner(t), release: make(chan struct{})}
	app, _ := newTestApp(t, gh.URL, signer)

	const callers = 50
	tokens := make([]Token, callers)
	errs := make([]error, callers)
	var started, done sync.WaitGroup
	started.Add(callers)
	for i := range callers {
		done.Go(func() {
			started.Done()
			tokens[i], errs[i] = app.InstallationToken(context.Background(), 42, readContents())
		})
	}
	// Hold the one signature until every caller has started, so they
	// arrive while it is in flight. A caller that arrives after it still
	// finds the cached token, so the counts below hold either way.
	started.Wait()
	close(signer.release)
	done.Wait()

	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if tokens[i].Value != tokens[0].Value {
			t.Fatalf("caller %d got %q, want %q", i, tokens[i].Value, tokens[0].Value)
		}
	}
	if n := signer.calls.Load(); n != 1 {
		t.Errorf("signatures = %d, want 1 for %d callers", n, callers)
	}
	if n := gh.tokenRequests.Load(); n != 1 {
		t.Errorf("token requests = %d, want 1 for %d callers", n, callers)
	}
}

func TestInstallationToken_ReusedUntilTenMinutesBeforeExpiry(t *testing.T) {
	gh := newFakeGitHub(t) // each token expires at testNow plus an hour
	app, clock := newTestApp(t, gh.URL, testSigner(t))
	ctx := context.Background()

	first, err := app.InstallationToken(ctx, 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}

	clock.set(testNow.Add(50*time.Minute - time.Second))
	again, err := app.InstallationToken(ctx, 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if again.Value != first.Value || gh.tokenRequests.Load() != 1 {
		t.Fatalf("token requests = %d, want 1 and the same token until 10 minutes before expiry", gh.tokenRequests.Load())
	}

	clock.set(testNow.Add(50 * time.Minute))
	fresh, err := app.InstallationToken(ctx, 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if fresh.Value == first.Value || gh.tokenRequests.Load() != 2 {
		t.Fatalf("token requests = %d, want 2 and a new token 10 minutes before expiry", gh.tokenRequests.Load())
	}
}

func TestInstallationToken_NearExpiryIsNotCached(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.expiresAt = testNow.Add(5 * time.Minute)
	app, _ := newTestApp(t, gh.URL, testSigner(t))

	for i := range 2 {
		if _, err := app.InstallationToken(context.Background(), 42, readContents()); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := gh.tokenRequests.Load(); n != 2 {
		t.Fatalf("token requests = %d, want 2: a token 5 minutes from expiry must not be shared", n)
	}
}

func TestInstallationToken_EachScopeGetsItsOwnToken(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	ask := func(perms map[string]string, repos []string) Token {
		t.Helper()
		tok, err := app.InstallationToken(context.Background(), 42, TokenRequest{Permissions: perms, Repositories: repos})
		if err != nil {
			t.Fatalf("InstallationToken(%v, %v): %v", perms, repos, err)
		}
		return tok
	}

	read := ask(map[string]string{"contents": "read"}, nil)
	ask(map[string]string{"contents": "write"}, nil)
	ask(map[string]string{"contents": "read", "issues": "read"}, nil)
	one := ask(map[string]string{"contents": "read"}, []string{"go-ghkit"})
	two := ask(map[string]string{"contents": "read"}, []string{"go-ghkit", "other"})
	if n := gh.tokenRequests.Load(); n != 5 {
		t.Fatalf("token requests = %d, want 5 for 5 scopes", n)
	}

	// The same scopes, spelled in another order and case, are cached.
	if got := ask(map[string]string{"contents": "read"}, nil); got.Value != read.Value {
		t.Errorf("same permissions got %q, want %q", got.Value, read.Value)
	}
	if got := ask(map[string]string{"contents": "read"}, []string{"Go-GHKit"}); got.Value != one.Value {
		t.Errorf("same repository in another case got %q, want %q", got.Value, one.Value)
	}
	if got := ask(map[string]string{"contents": "read"}, []string{"Other", "go-ghkit", "other"}); got.Value != two.Value {
		t.Errorf("same repositories reordered got %q, want %q", got.Value, two.Value)
	}
	if n := gh.tokenRequests.Load(); n != 5 {
		t.Fatalf("token requests = %d, want still 5", n)
	}
}

func TestInstallationToken_GitHubRefusals(t *testing.T) {
	keyPEM := testKeyPEM(t)
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.tokenStatus = status
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			tok, err := app.InstallationToken(context.Background(), 42, readContents())
			apiErr := errorAs[*APIError](t, err)
			if apiErr.StatusCode != status {
				t.Errorf("status = %d, want %d", apiErr.StatusCode, status)
			}
			if !strings.Contains(apiErr.Message, "[redacted]") {
				t.Errorf("message = %q, want the echoed App JWT redacted", apiErr.Message)
			}
			if tok.Value != "" {
				t.Errorf("got token %q with the error", tok.Value)
			}
			assertNoSecret(t, err, keyPEM)
		})
	}
}

func TestInstallationToken_SignerErrorSendsNothing(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, &countingSigner{err: errors.New("vault unreachable")})

	tok, err := app.InstallationToken(context.Background(), 42, readContents())
	if !errors.Is(err, ErrSign) {
		t.Fatalf("error = %v, want ErrSign", err)
	}
	if tok.Value != "" {
		t.Fatalf("got token %q with the error", tok.Value)
	}
	if n := gh.tokenRequests.Load(); n != 0 {
		t.Fatalf("token requests = %d, want 0", n)
	}
	assertNoSecret(t, err, testKeyPEM(t))
}

func TestInstallationToken_WiderGrantIsRevokedAndRefused(t *testing.T) {
	selected := func(perms map[string]string, repos ...string) func(tokenBody) grantJSON {
		return func(tokenBody) grantJSON {
			g := grantJSON{Permissions: perms, RepositorySelection: "selected"}
			for _, name := range repos {
				g.Repositories = append(g.Repositories, repoJSON{Name: name})
			}
			return g
		}
	}
	tests := []struct {
		name  string
		grant func(tokenBody) grantJSON
	}{
		{name: "a permission not requested", grant: selected(map[string]string{"contents": "read", "issues": "read"}, "go-ghkit")},
		{name: "a level above the request", grant: selected(map[string]string{"contents": "write"}, "go-ghkit")},
		{name: "a level the App does not know", grant: selected(map[string]string{"contents": "maintain"}, "go-ghkit")},
		{name: "metadata above read", grant: selected(map[string]string{"contents": "read", "metadata": "write"}, "go-ghkit")},
		{name: "a repository not requested", grant: selected(map[string]string{"contents": "read"}, "go-ghkit", "other")},
		{name: "every repository", grant: func(tokenBody) grantJSON {
			return grantJSON{Permissions: map[string]string{"contents": "read"}, RepositorySelection: "all"}
		}},
	}
	keyPEM := testKeyPEM(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.grant = tt.grant
			app, _ := newTestApp(t, gh.URL, testSigner(t))
			req := TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"go-ghkit"}}

			tok, err := app.InstallationToken(context.Background(), 42, req)
			if !errors.Is(err, ErrWiderGrant) {
				t.Fatalf("error = %v, want ErrWiderGrant", err)
			}
			if tok.Value != "" {
				t.Fatalf("got token %q with the error", tok.Value)
			}
			assertNoSecret(t, err, keyPEM)
			if revoked := gh.revokedTokens(); !slices.Equal(revoked, []string{"ghs_fake1"}) {
				t.Errorf("revoked %v, want [ghs_fake1]", revoked)
			}

			// A refusal is not cached: the next call asks GitHub again.
			_, _ = app.InstallationToken(context.Background(), 42, req)
			if n := gh.tokenRequests.Load(); n != 2 {
				t.Errorf("token requests = %d, want 2", n)
			}
		})
	}
}

func TestInstallationToken_MetadataReadIsAccepted(t *testing.T) {
	gh := newFakeGitHub(t) // grants the request plus metadata: read
	app, _ := newTestApp(t, gh.URL, testSigner(t))

	tok, err := app.InstallationToken(context.Background(), 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if tok.Permissions["metadata"] != "read" {
		t.Fatalf("granted permissions = %v, want metadata: read reported", tok.Permissions)
	}
}

func TestInstallationToken_UnusableAnswerIsRefused(t *testing.T) {
	repoRequest := TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"go-ghkit"}}
	tests := []struct {
		name        string
		req         TokenRequest
		grant       func(tokenBody) grantJSON
		wantRevoked int
	}{
		{name: "no token", req: readContents(), grant: func(tokenBody) grantJSON {
			return grantJSON{Token: "-", Permissions: map[string]string{"contents": "read"}}
		}},
		{name: "expiry not RFC 3339", req: readContents(), wantRevoked: 1, grant: func(tokenBody) grantJSON {
			return grantJSON{ExpiresAt: "tomorrow", Permissions: map[string]string{"contents": "read"}}
		}},
		{name: "no expiry", req: readContents(), wantRevoked: 1, grant: func(tokenBody) grantJSON {
			return grantJSON{ExpiresAt: "-", Permissions: map[string]string{"contents": "read"}}
		}},
		{name: "no permissions", req: readContents(), wantRevoked: 1, grant: func(tokenBody) grantJSON {
			return grantJSON{}
		}},
		{name: "no repositories for a repository request", req: repoRequest, wantRevoked: 1, grant: func(tokenBody) grantJSON {
			return grantJSON{Permissions: map[string]string{"contents": "read"}, RepositorySelection: "selected"}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.grant = tt.grant
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			tok, err := app.InstallationToken(context.Background(), 42, tt.req)
			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("error = %v, want ErrUnexpectedResponse", err)
			}
			if tok.Value != "" {
				t.Fatalf("got token %q with the error", tok.Value)
			}
			assertNoSecret(t, err, testKeyPEM(t))
			if n := len(gh.revokedTokens()); n != tt.wantRevoked {
				t.Errorf("revocations = %d, want %d", n, tt.wantRevoked)
			}
		})
	}
}

func TestInstallationToken_UndecodableGrantIsRevokedAndRefused(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "a permission level that is an object", raw: `{"token":"ghs_fake1","expires_at":"2026-11-30T13:00:00Z","permissions":{"contents":{"level":"read"}}}`},
		{name: "an expiry that is a number", raw: `{"expires_at":1796043600,"token":"ghs_fake1","permissions":{"contents":"read"}}`},
		{name: "a repository list that is an object", raw: `{"repositories":{},"token":"ghs_fake1","expires_at":"2026-11-30T13:00:00Z","permissions":{"contents":"read"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.rawGrant = tt.raw
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			tok, err := app.InstallationToken(context.Background(), 42, readContents())
			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("error = %v, want ErrUnexpectedResponse", err)
			}
			if tok.Value != "" {
				t.Fatalf("got token %q with the error", tok.Value)
			}
			assertNoSecret(t, err, testKeyPEM(t))
			if revoked := gh.revokedTokens(); !slices.Equal(revoked, []string{"ghs_fake1"}) {
				t.Errorf("revoked %v, want [ghs_fake1]", revoked)
			}

			// Nothing was cached: the next caller asks GitHub again.
			_, _ = app.InstallationToken(context.Background(), 42, readContents())
			if n := gh.tokenRequests.Load(); n != 2 {
				t.Errorf("token requests = %d, want 2", n)
			}
		})
	}
}

func TestInstallationToken_MalformedAnswerIsRefused(t *testing.T) {
	app, _ := newTestApp(t, newJSONServer(t, http.StatusCreated, `{"token":`), testSigner(t))

	_, err := app.InstallationToken(context.Background(), 42, readContents())
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("error = %v, want ErrUnexpectedResponse", err)
	}
}

func TestInstallationToken_InvalidRequestsAreRefusedBeforeGitHub(t *testing.T) {
	many := func(n int, f func(int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	manyPerms := make(map[string]string)
	for i := range maxPermissions + 1 {
		manyPerms["p"+strings.Repeat("a", i%60)+string(rune('a'+i/60))] = "read"
	}

	tests := []struct {
		name string
		id   int64
		req  TokenRequest
	}{
		{name: "installation 0", id: 0, req: readContents()},
		{name: "negative installation", id: -1, req: readContents()},
		{name: "nil permissions", id: 42, req: TokenRequest{}},
		{name: "empty permissions", id: 42, req: TokenRequest{Permissions: map[string]string{}}},
		{name: "permission in capitals", id: 42, req: TokenRequest{Permissions: map[string]string{"Contents": "read"}}},
		{name: "permission with punctuation", id: 42, req: TokenRequest{Permissions: map[string]string{"contents!": "read"}}},
		{name: "level none", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "none"}}},
		{name: "level in capitals", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "READ"}}},
		{name: "empty level", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": ""}}},
		{name: "too many permissions", id: 42, req: TokenRequest{Permissions: manyPerms}},
		{name: "empty repository list", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{}}},
		{name: "repository with its owner", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"depthmark/go-ghkit"}}},
		{name: "repository \"..\"", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{".."}}},
		{name: "empty repository name", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{""}}},
		{name: "501 repositories", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"},
			Repositories: many(maxRepositories+1, func(i int) string { return "repo" + strconv.Itoa(i) })}},
		{name: "names and IDs together", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"},
			Repositories: []string{"go-ghkit"}, RepositoryIDs: []int64{7}}},
		{name: "an empty name list beside IDs", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"},
			Repositories: []string{}, RepositoryIDs: []int64{7}}},
		{name: "empty repository ID list", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{}}},
		{name: "repository ID 0", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{7, 0}}},
		{name: "negative repository ID", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{-7}}},
		{name: "501 repository IDs", id: 42, req: TokenRequest{Permissions: map[string]string{"contents": "read"},
			RepositoryIDs: manyIDs(maxRepositories + 1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			signer := &countingSigner{inner: testSigner(t)}
			app, _ := newTestApp(t, gh.URL, signer)

			tok, err := app.InstallationToken(context.Background(), tt.id, tt.req)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			if tok.Value != "" {
				t.Fatalf("got token %q with the error", tok.Value)
			}
			if n := gh.tokenRequests.Load() + signer.calls.Load(); n != 0 {
				t.Fatalf("signatures and token requests = %d, want 0", n)
			}
		})
	}
}

func TestApp_FollowsNoRedirect(t *testing.T) {
	clients := []struct {
		name   string
		client *http.Client // nil for the App's default client
	}{
		{name: "default client"},
		{name: "caller's client, no CheckRedirect", client: &http.Client{}},
		{name: "caller's client, CheckRedirect allows all", client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
		}},
	}
	calls := []struct {
		name string
		call func(context.Context, *App) error
	}{
		{name: "token exchange", call: func(ctx context.Context, app *App) error {
			_, err := app.InstallationToken(ctx, 42, readContents())
			return err
		}},
		{name: "installation lookup", call: func(ctx context.Context, app *App) error {
			_, err := app.RepoInstallation(ctx, "depthmark", "go-ghkit")
			return err
		}},
		{name: "revocation", call: func(ctx context.Context, app *App) error {
			return app.Revoke(ctx, Token{Value: "ghs_fake1"})
		}},
	}
	for _, c := range clients {
		for _, tt := range calls {
			t.Run(c.name+"/"+tt.name, func(t *testing.T) {
				var elsewhere atomic.Int32
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
				t.Cleanup(other.Close)
				redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
				}))
				t.Cleanup(redirect.Close)

				var opts []Option
				if c.client != nil {
					opts = append(opts, WithHTTPClient(c.client))
				}
				app, _ := newTestApp(t, redirect.URL, testSigner(t), opts...)

				err := tt.call(context.Background(), app)
				if apiErr := errorAs[*APIError](t, err); apiErr.StatusCode != http.StatusTemporaryRedirect {
					t.Errorf("status = %d, want 307", apiErr.StatusCode)
				}
				if n := elsewhere.Load(); n != 0 {
					t.Errorf("the redirect target received %d requests, want 0", n)
				}
			})
		}
	}
}

func TestInstallationToken_CallerChangesDoNotReachTheCache(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	req := TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"go-ghkit"}}

	first, err := app.InstallationToken(context.Background(), 42, req)
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	first.Permissions["contents"] = "admin"
	first.Repositories[0] = "other"
	req.Permissions["contents"] = "write"

	again, err := app.InstallationToken(context.Background(), 42, TokenRequest{
		Permissions: map[string]string{"contents": "read"}, Repositories: []string{"go-ghkit"},
	})
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if again.Permissions["contents"] != "read" || again.Repositories[0] != "go-ghkit" {
		t.Fatalf("cached token changed to %v %v by its caller", again.Permissions, again.Repositories)
	}
}

func TestRevoke_EndsTheTokenAndDropsItFromTheCache(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	ctx := context.Background()

	tok, err := app.InstallationToken(ctx, 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if err := app.Revoke(ctx, tok); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if revoked := gh.revokedTokens(); !slices.Equal(revoked, []string{tok.Value}) {
		t.Fatalf("revoked %v, want [%s]", revoked, tok.Value)
	}

	next, err := app.InstallationToken(ctx, 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if next.Value == tok.Value {
		t.Fatal("the revoked token came back from the cache")
	}
}

func TestRevoke_GitHubAnswers(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		wantStatus int // 0 for no error
	}{
		{name: "already unusable", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden, wantStatus: http.StatusForbidden},
		{name: "server error", status: http.StatusBadGateway, wantStatus: http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.revokeStatus = tt.status
			app, _ := newTestApp(t, gh.URL, testSigner(t))
			ctx := context.Background()
			tok, err := app.InstallationToken(ctx, 42, readContents())
			if err != nil {
				t.Fatalf("InstallationToken: %v", err)
			}

			err = app.Revoke(ctx, tok)
			if tt.wantStatus == 0 {
				if err != nil {
					t.Fatalf("Revoke: %v, want nil", err)
				}
			} else {
				if apiErr := errorAs[*APIError](t, err); apiErr.StatusCode != tt.wantStatus {
					t.Fatalf("status = %d, want %d", apiErr.StatusCode, tt.wantStatus)
				}
				assertNoSecret(t, err, testKeyPEM(t))
			}

			// Dropped from the cache whatever GitHub answered.
			if next, _ := app.InstallationToken(ctx, 42, readContents()); next.Value == tok.Value {
				t.Fatal("the revoked token came back from the cache")
			}
		})
	}
}

func TestRevoke_EmptyTokenIsRefused(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))

	if err := app.Revoke(context.Background(), Token{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("error = %v, want ErrInvalidRequest", err)
	}
	if n := gh.revocations.Load(); n != 0 {
		t.Fatalf("revocations = %d, want 0", n)
	}
}

func TestTokenCache_IsBounded(t *testing.T) {
	app, clock := newTestApp(t, DefaultBaseURL, testSigner(t))
	store := func(key string, expiresAt time.Time) {
		app.storeToken(Token{Value: "ghs_" + key, ExpiresAt: expiresAt, key: key})
	}

	// Fill the cache; the first 10 tokens are due for refresh first.
	for i := range maxCachedTokens {
		expiresAt := testNow.Add(time.Hour + time.Duration(i)*time.Second)
		if i < 10 {
			expiresAt = testNow.Add(11 * time.Minute)
		}
		store(strconv.Itoa(i), expiresAt)
	}

	// One more drops the one due soonest.
	store("extra", testNow.Add(2*time.Hour))
	if n := len(app.tokens); n != maxCachedTokens {
		t.Fatalf("cached tokens = %d, want %d", n, maxCachedTokens)
	}

	// Once the 9 left of those are due, adding one drops all of them.
	clock.set(testNow.Add(2 * time.Minute))
	store("later", testNow.Add(2*time.Hour))
	if n := len(app.tokens); n != maxCachedTokens-8 {
		t.Fatalf("cached tokens = %d, want %d once 9 were due", n, maxCachedTokens-8)
	}
	for i := range 10 {
		if _, ok := app.tokens[strconv.Itoa(i)]; ok {
			t.Fatalf("token %d, due for refresh, is still cached", i)
		}
	}
}

func TestToken_PrintingHidesTheValue(t *testing.T) {
	tok := Token{
		Value:       "ghs_secret",
		ExpiresAt:   testNow,
		Permissions: map[string]string{"contents": "read"},
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("token issued", "token", tok)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("token issued", "token", tok)

	outputs := map[string]string{
		"%v":            fmt.Sprintf("%v", tok),
		"%+v":           fmt.Sprintf("%+v", tok),
		"%#v":           fmt.Sprintf("%#v", tok),
		"String":        tok.String(),
		"field %+v":     fmt.Sprintf("%+v", struct{ Token Token }{tok}),
		"slog handlers": logged.String(),
	}
	for name, out := range outputs {
		if strings.Contains(out, "ghs_secret") {
			t.Errorf("%s prints the value: %s", name, out)
		}
		if !strings.Contains(out, "contents") {
			t.Errorf("%s hides the permissions too: %s", name, out)
		}
	}
}

func TestToken_JSONHidesTheValue(t *testing.T) {
	tok := Token{
		Value:       "ghs_secret",
		ExpiresAt:   testNow,
		Permissions: map[string]string{"contents": "read"},
	}
	tests := []struct {
		name string
		v    any
	}{
		{name: "Token", v: tok},
		{name: "*Token", v: &tok},
		{name: "struct that holds a Token", v: struct{ Token Token }{tok}},
		{name: "struct that holds a *Token", v: struct{ Token *Token }{&tok}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := json.Marshal(tt.v)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			var logged bytes.Buffer
			slog.New(slog.NewJSONHandler(&logged, nil)).Info("token issued", "v", tt.v)

			for name, out := range map[string]string{"json.Marshal": string(encoded), "slog": logged.String()} {
				if strings.Contains(out, tok.Value) {
					t.Errorf("%s prints the value: %s", name, out)
				}
				for _, want := range []string{testNow.Format(time.RFC3339), `"contents":"read"`} {
					if !strings.Contains(out, want) {
						t.Errorf("%s = %s, want it to hold %s", name, out, want)
					}
				}
			}
		})
	}
}

// manyIDs returns the repository IDs 1 to n.
func manyIDs(n int) []int64 {
	ids := make([]int64, n)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	return ids
}

func TestInstallationToken_ByRepositoryIDs(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	ask := func(req TokenRequest) Token {
		t.Helper()
		tok, err := app.InstallationToken(context.Background(), 42, req)
		if err != nil {
			t.Fatalf("InstallationToken(%+v): %v", req, err)
		}
		return tok
	}

	tok := ask(TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{9, 7, 9}})
	bodies := gh.tokenBodies()
	if len(bodies) != 1 {
		t.Fatalf("GitHub received %d token requests, want 1", len(bodies))
	}
	if want := []int64{7, 9}; !slices.Equal(bodies[0].RepositoryIDs, want) || bodies[0].Repositories != nil {
		t.Errorf("requested repository_ids %v and repositories %v, want %v, sorted with duplicates removed, and no names",
			bodies[0].RepositoryIDs, bodies[0].Repositories, want)
	}
	if want := []string{"repo7", "repo9"}; !slices.Equal(tok.Repositories, want) {
		t.Errorf("granted repositories = %v, want %v", tok.Repositories, want)
	}

	// The same IDs in another order are cached; the same repositories by
	// name are another request.
	if got := ask(TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{7, 9}}); got.Value != tok.Value {
		t.Errorf("same IDs reordered got %q, want %q", got.Value, tok.Value)
	}
	ask(TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"repo7", "repo9"}})
	if n := gh.tokenRequests.Load(); n != 2 {
		t.Fatalf("token requests = %d, want 2", n)
	}
	if body := gh.tokenBodies()[1]; body.RepositoryIDs != nil {
		t.Errorf("a request by name sent repository_ids %v", body.RepositoryIDs)
	}
}

func TestInstallationToken_GrantIsCheckedByID(t *testing.T) {
	tests := []struct {
		name    string
		answer  grantJSON
		wantErr error
	}{
		{name: "an ID not requested", wantErr: ErrWiderGrant, answer: grantJSON{
			RepositorySelection: "selected", Repositories: []repoJSON{{ID: 7, Name: "repo7"}, {ID: 8, Name: "repo9"}},
		}},
		{name: "a repository listed without its ID", wantErr: ErrWiderGrant, answer: grantJSON{
			RepositorySelection: "selected", Repositories: []repoJSON{{ID: 7, Name: "repo7"}, {Name: "repo9"}},
		}},
		{name: "every repository", wantErr: ErrWiderGrant, answer: grantJSON{RepositorySelection: "all"}},
		{name: "no repositories listed", wantErr: ErrUnexpectedResponse, answer: grantJSON{RepositorySelection: "selected"}},
	}
	keyPEM := testKeyPEM(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.grant = func(tokenBody) grantJSON {
				answer := tt.answer
				answer.Permissions = map[string]string{"contents": "read"}
				return answer
			}
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			tok, err := app.InstallationToken(context.Background(), 42, TokenRequest{
				Permissions:   map[string]string{"contents": "read"},
				RepositoryIDs: []int64{7, 9},
			})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tok.Value != "" {
				t.Fatalf("got token %q with the error", tok.Value)
			}
			assertNoSecret(t, err, keyPEM)
			if revoked := gh.revokedTokens(); !slices.Equal(revoked, []string{"ghs_fake1"}) {
				t.Errorf("revoked %v, want [ghs_fake1]", revoked)
			}
		})
	}

	t.Run("the IDs requested, under new names", func(t *testing.T) {
		gh := newFakeGitHub(t)
		gh.grant = func(tokenBody) grantJSON {
			return grantJSON{
				Permissions:         map[string]string{"contents": "read"},
				RepositorySelection: "selected",
				Repositories:        []repoJSON{{ID: 7, Name: "renamed"}, {ID: 9, Name: "transferred"}},
			}
		}
		app, _ := newTestApp(t, gh.URL, testSigner(t))
		tok, err := app.InstallationToken(context.Background(), 42, TokenRequest{
			Permissions:   map[string]string{"contents": "read"},
			RepositoryIDs: []int64{7, 9},
		})
		if err != nil {
			t.Fatalf("InstallationToken: %v", err)
		}
		if want := []string{"renamed", "transferred"}; !slices.Equal(tok.Repositories, want) {
			t.Errorf("granted repositories = %v, want %v", tok.Repositories, want)
		}
	})
}
