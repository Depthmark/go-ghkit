package ghkit_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/depthmark/go-ghkit"
)

// fakeGitHub returns a fresh App key, made here so no private key is kept
// in the repository, and the URL of a stand-in for api.github.com that
// answers the calls the examples make. The server lives as long as the
// test binary.
func fakeGitHub() (pemBytes []byte, apiURL string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	answer := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/depthmark/installation", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, map[string]any{"id": 42, "account": map[string]string{"login": "depthmark"}})
	})
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusCreated, map[string]any{
			"token": "ghs_example",
			// Fixed, so ExampleAuditTrace logs the same line on each run.
			"expires_at":           "2099-01-01T00:00:00Z",
			"permissions":          map[string]string{"contents": "read", "metadata": "read"},
			"repository_selection": "selected",
			"repositories":         []map[string]any{{"id": 123456789, "name": "go-ghkit"}},
		})
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /repos/depthmark/go-ghkit", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_example" {
			answer(w, http.StatusUnauthorized, map[string]string{"message": "Bad credentials"})
			return
		}
		answer(w, http.StatusOK, map[string]any{"full_name": "depthmark/go-ghkit"})
	})
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ey") {
			answer(w, http.StatusUnauthorized, map[string]string{"message": "A JSON web token could not be decoded"})
			return
		}
		answer(w, http.StatusOK, map[string]any{"id": 12345, "slug": "example"})
	})
	return pemBytes, httptest.NewServer(mux).URL
}

// The README shows the bodies of the examples, from pemBytes to the last
// Println; TestREADME_ExamplesAreExampleTests keeps them identical.
func Example() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	// Build the App once and share it: it caches the App JWT and each token.
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL))
	if err != nil {
		log.Fatal(err)
	}

	inst, err := app.OrgInstallation(ctx, "depthmark")
	if err != nil {
		log.Fatal(err)
	}
	tok, err := app.InstallationToken(ctx, inst.ID, ghkit.TokenRequest{
		Permissions:  map[string]string{"contents": "read"},
		Repositories: []string{"go-ghkit"},
	})
	if err != nil {
		log.Fatal(err)
	}
	// Send tok.Value as "Authorization: Bearer <value>" until tok.ExpiresAt.
	fmt.Println(tok.Permissions, tok.Repositories)
	// Output: map[contents:read metadata:read] [go-ghkit]
}

func ExampleApp_InstallationTransport() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL))
	if err != nil {
		log.Fatal(err)
	}

	// One transport per installation and request, shared by every call:
	// each request carries the cached token, replaced before it expires.
	// Hand the client to go-github: github.NewClient(client).
	transport, err := app.InstallationTransport(nil, 42, ghkit.TokenRequest{
		Permissions:  map[string]string{"contents": "read"},
		Repositories: []string{"go-ghkit"},
	})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/repos/depthmark/go-ghkit", nil)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	fmt.Println(resp.Status)
	// Output: 200 OK
}

func ExampleApp_Transport() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL))
	if err != nil {
		log.Fatal(err)
	}
	// Fail at startup, not at the first call, when the key cannot sign.
	if err := app.Prime(ctx); err != nil {
		log.Fatal(err)
	}

	// This client calls GitHub as the App. The JWT goes to apiURL's host
	// only, and never leaves the App: hand the client only to code that needs
	// the App's full authority.
	client := &http.Client{Transport: app.Transport(nil), Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/app", nil)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	fmt.Println(resp.Status)
	// Output: 200 OK
}

func ExampleWithTrace() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	// Open a span in each start hook and end it in the done hook; this one
	// prints instead. No hook argument carries the JWT or a token.
	trace := &ghkit.Trace{
		JWTDone: func(_ context.Context, result ghkit.CacheResult, err error) {
			fmt.Println("App JWT:", result, err)
		},
		SignDone: func(_ context.Context, err error) {
			fmt.Println("signed:", err)
		},
		TokenDone: func(_ context.Context, scope ghkit.TokenScope, result ghkit.CacheResult, err error) {
			fmt.Println("token:", scope.InstallationID, scope.Permissions, result, err)
		},
	}
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL), ghkit.WithTrace(trace))
	if err != nil {
		log.Fatal(err)
	}
	_ = app.Prime(ctx)
	_ = app.Prime(ctx)
	_, _ = app.InstallationToken(ctx, 42, ghkit.TokenRequest{
		Permissions:  map[string]string{"contents": "read"},
		Repositories: []string{"go-ghkit"},
	})
	// Output:
	// signed: <nil>
	// App JWT: miss <nil>
	// App JWT: hit <nil>
	// App JWT: hit <nil>
	// token: 42 map[contents:read] miss <nil>
}

// dropTime removes the time from each log line, so an example's output is
// the same on each run.
func dropTime(groups []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey && len(groups) == 0 {
		return slog.Attr{}
	}
	return a
}

func ExampleAuditTrace() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	// One line per token created, refused, revoked or failed, naming the
	// token by the hashed_token GitHub's audit log records, never by its
	// value. Set the Trace's other fields for your spans.
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{ReplaceAttr: dropTime}))
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL), ghkit.WithTrace(ghkit.AuditTrace(logger)))
	if err != nil {
		log.Fatal(err)
	}

	// Ask by ID: a repository keeps its ID when renamed or transferred.
	tok, err := app.InstallationToken(ctx, 42, ghkit.TokenRequest{
		Permissions:   map[string]string{"contents": "read"},
		RepositoryIDs: []int64{123456789},
	})
	if err != nil {
		log.Fatal(err)
	}
	// End the token once the job is done, rather than an hour later.
	if err := app.Revoke(ctx, tok); err != nil {
		log.Fatal(err)
	}
	// Output:
	// {"level":"INFO","msg":"installation token created","installation_id":42,"hashed_token":"UMaRjVoedd29MJgtcZ6b6jIFPLlG7OzD84ZhFi+79Cc=","permissions":{"contents":"read"},"repository_ids":[123456789],"granted_permissions":{"contents":"read","metadata":"read"},"repository_selection":"selected","granted_repositories":["go-ghkit"],"granted_repository_ids":[123456789],"expires_at":"2099-01-01T00:00:00Z"}
	// {"level":"INFO","msg":"installation token revoked","installation_id":42,"hashed_token":"UMaRjVoedd29MJgtcZ6b6jIFPLlG7OzD84ZhFi+79Cc=","reason":"requested"}
}

// ExampleApp_Git has no output to check: it needs github.com, so go test
// compiles it without running it.
func ExampleApp_Git() {
	pemBytes, err := os.ReadFile("/run/secrets/github-app.pem") // the App's private key
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	signer, err := ghkit.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithTrace(&ghkit.Trace{
		// One span per command, and one per region git timed: a lazy fetch
		// is a blobless mirror reading file contents from GitHub.
		GitRegionDone: func(_ context.Context, cmd ghkit.GitCommand, r ghkit.GitRegion) {
			if r.LazyFetch {
				fmt.Println(cmd.Args[0], "fetched", r.Objects, "objects in", r.Duration)
			}
		},
	}))
	if err != nil {
		log.Fatal(err)
	}

	// The token reaches git through its environment only, for the App's git
	// host: github.com for api.github.com.
	err = app.Git(ctx, 42, ghkit.TokenRequest{Permissions: map[string]string{"contents": "read"}}, ghkit.GitRequest{
		Dir:  "/var/lib/mirrors",
		Args: []string{"clone", "--bare", "--filter=blob:none", "https://github.com/depthmark/go-ghkit.git"},
	})
	var gitErr *ghkit.GitError
	if errors.As(err, &gitErr) {
		// Class sorts the failure: auth, not_found, network, timeout or git.
		fmt.Println("git failed:", gitErr.Class)
	}
}
