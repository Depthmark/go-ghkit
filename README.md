# go-ghkit

Authenticate a Go service as a GitHub App: sign the App JWT with a PEM or any `Signer`, and get a cached installation token narrowed to the permissions and repositories you ask for, as a value or on each request of a go-github client. The module imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit
```

Formerly `github.com/depthmark/githubauth`, whose `v0.1.0` stays at that path. Versions before v1 may change the API in a minor release.

## Get a token

```go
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
```

This is `Example` in [`example_test.go`](example_test.go), run by `go test`. Leave `WithBaseURL` out for github.com; on GitHub Enterprise Server, pass `https://HOST/api/v3`. To keep the key in Azure Key Vault, use [`go-ghkit/azure`](azure/README.md); in HashiCorp Vault Transit, use [`go-ghkit/vault`](vault/README.md); for another vault, implement `Signer`.

To ask by ID, set `RepositoryIDs` in place of `Repositories`: a repository keeps its ID when it is renamed or transferred, and the App then checks the grant by ID.

## Call GitHub with an installation token

```go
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
```

This is `ExampleApp_InstallationTransport`. Each request carries the token `InstallationToken` caches for that installation and request, so no service rebuilds its client when the token expires. A `401` drops the token, so the next request gets a new one; nothing is retried. Like the App JWT, the token goes to the base URL's scheme and host only: fetch a URL GitHub hands back on another host, such as a job log, with a client of its own.

## Run git with an installation token

```go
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
```

This is `ExampleApp_Git`, compiled by `go test` but not run, since it needs github.com. On GitHub Enterprise Server, the git host is the one of `https://HOST/api/v3`. git reads no system or global configuration, never prompts, runs no hook, follows no redirect (so a renamed repository needs its new URL), accepts the App's protocol only and starts no background maintenance; when its context ends, git and every process it started are killed. A `401` drops the cached token, and nothing is retried. Keep your mirrors' layout, locks and eviction in your service.

## Call GitHub as the App

```go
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
```

This is `ExampleApp_Transport`. No function returns the App JWT: `Transport` attaches it to requests for the base URL's scheme and host, and refuses any other request, a redirect elsewhere included, before it is sent. Place it outside an instrumenting transport, such as OpenTelemetry's.

## Trace the App JWT and tokens

```go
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
```

This is `ExampleWithTrace`. A request that started the signature reports `miss`, one that waited on it `shared`, and one served from the cache `hit`; the signature runs on the context `JWTStart` returned to the request that started it, so its span nests under that request's. `TokenStart` and `TokenDone` report each installation token the same way, with the installation, the permissions and the repositories asked, and the token's exchange runs on the context `TokenStart` returned; `RevokeStart` and `RevokeDone` report each revocation.

## Log each token for an audit

```go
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
```

This is `ExampleAuditTrace`; `dropTime` only keeps its output stable, so leave it out. `AuditTrace` logs one line per token exchange and per revocation, never one per request, since a token served from the cache logs nothing:

| Message | Level | When |
| --- | --- | --- |
| `installation token created` | Info | GitHub granted no more than was asked |
| `installation token refused` | Warn | GitHub granted more, or an answer the App cannot check, and the App revoked the token |
| `installation token request failed` | Warn | No token: GitHub refused, or the key could not sign |
| `installation token revoked` | Info | GitHub ended the token, for a call to `Revoke` (`reason: requested`) or a refused token (`reason: refused`) |
| `installation token revocation failed` | Warn | GitHub did not end it |

Each line holds `installation_id`, the `permissions` and the `repositories` or `repository_ids` asked and, once GitHub returned a token, its `hashed_token`, `granted_permissions`, `repository_selection`, `granted_repositories`, `granted_repository_ids` and `expires_at`, with any error under `error`. `hashed_token` is the token's SHA-256 in base64, the value GitHub's audit log records for the events the token performs, so a leaked token traces back to the line that minted it. Each line is logged on the caller's context, so a handler that reads the span from the context adds the job's trace ID. The same events reach your own code through `TokenExchanged` and `TokenRevoked`. Set your span hooks on the `Trace` that `AuditTrace` returns: `New` refuses a second `WithTrace`, which would silently replace the first.

## What it guarantees

| You get | Or an error, and no token |
| --- | --- |
| An App JWT with `iat` 60 seconds back and `exp` 9 minutes ahead, signed once for every caller until a minute before `exp` | `ErrSign` when the signer fails; nothing reaches GitHub |
| A token for each installation, permissions and repositories, reused until 10 minutes before `ExpiresAt`, one request for concurrent callers | `*APIError` when GitHub answers 401, 403, 404 or 422 |
| `Token.Permissions` and `Token.Repositories` as GitHub granted them | `ErrWiderGrant` for a grant beyond the request, apart from `metadata: read`, with repositories checked by ID when asked by ID; the token is revoked |
| Errors, printed or logged tokens, `Trace` arguments and `AuditTrace` lines without a JWT, a token value or the key | `ErrInvalidKey`, `ErrInvalidConfig` or `ErrInvalidRequest` before anything is sent |
| Calls as the App through `Transport`, or with a token through `InstallationTransport`, each credential sent to the base URL's scheme and host only; through `Git`, the token in git's environment for the git host only, never in its arguments or a file | `ErrInvalidRequest` for another host or scheme, a redirect there, or a request with its own `Authorization`; nothing is sent, and no token is asked for |

## Verify a webhook delivery

Use [`go-ghkit/webhook`](webhook/README.md) instead of go-github's `ValidatePayload`. It accepts `X-Hub-Signature-256` only, against the current and the next secret, over a body capped at a size you name, and it refuses to start without a secret. Its `Handler` serves the endpoint and leaves every response body to your functions.

## Fit a check run's output

Use [`go-ghkit/checkrun`](checkrun/README.md) before go-github's `Checks.CreateCheckRun` and `UpdateCheckRun`, which check no size. It cuts a summary, a text or an annotation field to GitHub's limit on a character boundary, ends it with a note you name, and splits annotations into the batches of 50 GitHub takes per request.

## Pace an installation's requests

Use [`go-ghkit/ratelimit`](ratelimit/README.md) under go-github's client, which refuses a call only after it saw a limit and never paces, caps or orders requests. One `Limiter` per installation spends a points budget a minute at GitHub's documented cost, caps the requests in flight, lets them through by priority, and fails them at once while GitHub's answer pauses the installation, so the service requeues the work.

## Check

Run `make ci`. It runs golangci-lint, `go test -race ./...`, `govulncheck ./...`, the tidy check of `go.mod` and the build, and prints no error.

## License

[MIT](LICENSE)
