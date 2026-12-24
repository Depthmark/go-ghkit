// Package ghkit authenticates a service as a GitHub App. It signs the
// App JWT through a Signer, so the private key may stay in a vault, and
// exchanges it for installation tokens narrowed to the permissions and
// repositories the caller asks for. A token GitHub grants with more than
// that is revoked and never returned.
//
// A service that calls GitHub as the App itself does so through
// Transport, which attaches the App JWT to requests for the App's API host
// only; no function returns the JWT. InstallationTransport does the same
// with an installation token, for a go-github client that never holds one.
// Git runs a git command with such a token in its environment, for the
// App's git host only. Trace reports each JWT request and signature, each
// installation token request and revocation, and each git command with
// the regions and lazy fetches git timed, for the service's own spans.
// AuditTrace logs each token the App creates, refuses or revokes, named by
// the hash GitHub's audit log records for it, never by its value.
//
// The package imports the standard library only.
package ghkit

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBaseURL is the REST API of github.com. GitHub Enterprise Server
	// serves it at https://HOST/api/v3.
	DefaultBaseURL = "https://api.github.com"

	// defaultHTTPTimeout bounds one call to GitHub when the caller brings no
	// client of its own: http.DefaultClient never times out.
	defaultHTTPTimeout = 15 * time.Second
)

// clientIDPattern allows the characters of the client IDs GitHub issues
// ("Iv1.0123456789abcdef", "Iv23liAbCdEf0123"), capped in length, without
// assuming a prefix GitHub may change.
var clientIDPattern = regexp.MustCompile(`^[0-9A-Za-z.]{1,64}$`)

// Issuer names the App in the iss claim of its JWT. GitHub accepts the App
// ID or the client ID; build one with AppID or ClientID.
type Issuer struct {
	iss   string
	valid bool
}

// AppID names the App by its numeric ID.
func AppID(id int64) Issuer {
	return Issuer{iss: strconv.FormatInt(id, 10), valid: id > 0}
}

// ClientID names the App by its client ID, which GitHub recommends over
// the App ID.
func ClientID(id string) Issuer {
	return Issuer{iss: id, valid: clientIDPattern.MatchString(id)}
}

// App authenticates as one GitHub App. Build it once and share it: it
// caches the App JWT and each installation token, and collapses concurrent
// requests for either into one. It is safe for concurrent use.
type App struct {
	iss         string
	signer      Signer
	baseURL     string
	httpClient  *http.Client
	jwtLifetime time.Duration
	trace       Trace
	now         func() time.Time

	jwtMu     sync.Mutex
	jwt       cachedJWT // guarded by jwtMu
	jwtFlight flight[flightJWT]

	tokenMu     sync.Mutex
	tokens      map[string]cachedToken // guarded by tokenMu
	tokenFlight flight[flightToken]

	// gitTraceSeen receives the raw trace2 events of each git command; only
	// tests set it, to prove no event holds the token.
	gitTraceSeen func(events []byte)
}

// String names the App and its API, for logs and errors. It holds neither
// the cached App JWT nor a cached token.
func (a *App) String() string {
	return fmt.Sprintf("GitHub App %s at %s", a.iss, a.baseURL)
}

// GoString is String, so %#v does not print a cached credential either.
func (a *App) GoString() string { return a.String() }

// Option changes a setting of New.
type Option func(*settings)

type settings struct {
	baseURL     string
	httpClient  *http.Client
	jwtLifetime time.Duration
	trace       *Trace
	traces      int // how many times WithTrace was given
}

// WithBaseURL sets the REST API base URL, for GitHub Enterprise Server. It
// must be https; plain http is accepted for a loopback host only, so a
// credential never crosses a network in clear text.
func WithBaseURL(baseURL string) Option {
	return func(s *settings) { s.baseURL = baseURL }
}

// WithHTTPClient sets the client every call to GitHub goes through. Give it
// a Timeout: the App bounds each token exchange, but not each lookup. The
// App uses a copy that follows no redirect, whatever c's CheckRedirect says,
// so no credential leaves the base URL's host: a 3xx is an *APIError.
func WithHTTPClient(c *http.Client) Option {
	return func(s *settings) { s.httpClient = c }
}

// WithJWTLifetime sets how long each App JWT is valid, 9 minutes by
// default. GitHub refuses more than 10. The App replaces a cached JWT one
// minute before it expires, so a lifetime under a minute signs on each call.
func WithJWTLifetime(d time.Duration) Option {
	return func(s *settings) { s.jwtLifetime = d }
}

// New returns the App that issuer names, signing its JWT with signer. It
// refuses an invalid issuer, a nil signer and any invalid option with
// ErrInvalidConfig.
func New(issuer Issuer, signer Signer, opts ...Option) (*App, error) {
	s := settings{baseURL: DefaultBaseURL, jwtLifetime: defaultJWTLifetime}
	for _, opt := range opts {
		opt(&s)
	}

	if !issuer.valid {
		return nil, fmt.Errorf("%w: the issuer must be a positive App ID or a client ID matching %s (got %q)",
			ErrInvalidConfig, clientIDPattern, issuer.iss)
	}
	if signer == nil {
		return nil, fmt.Errorf("%w: the signer is nil", ErrInvalidConfig)
	}
	if s.jwtLifetime <= 0 || s.jwtLifetime > maxJWTLifetime {
		return nil, fmt.Errorf("%w: the JWT lifetime must be above 0 and at most %s (got %s)",
			ErrInvalidConfig, maxJWTLifetime, s.jwtLifetime)
	}
	if s.traces > 1 {
		return nil, fmt.Errorf("%w: WithTrace is given %d times, and one Trace would silently replace the other; set every hook on one Trace",
			ErrInvalidConfig, s.traces)
	}
	baseURL, err := checkBaseURL(s.baseURL)
	if err != nil {
		return nil, err
	}
	httpClient := http.Client{Timeout: defaultHTTPTimeout}
	if s.httpClient != nil {
		// A copy: the caller's client keeps its own redirect policy.
		httpClient = *s.httpClient
	}
	// A redirect would carry the App JWT or a token to a host the caller
	// never configured: answer with the 3xx instead.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	app := &App{
		iss:         issuer.iss,
		signer:      signer,
		baseURL:     baseURL,
		httpClient:  &httpClient,
		jwtLifetime: s.jwtLifetime,
		now:         time.Now,
		tokens:      make(map[string]cachedToken),
	}
	if s.trace != nil {
		// A copy: a caller that changes its Trace later cannot race the App.
		app.trace = *s.trace
	}
	return app, nil
}

// checkBaseURL returns raw without its trailing slash, or ErrInvalidConfig.
func checkBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: parsing the base URL: %w", ErrInvalidConfig, err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: the base URL must be scheme://host[/path] with no user, query or fragment (got %q)",
			ErrInvalidConfig, raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return "", fmt.Errorf("%w: the base URL must be https, or http on a loopback host (got %q)", ErrInvalidConfig, raw)
	}
	return strings.TrimRight(raw, "/"), nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var (
	// ErrInvalidConfig marks a value New refuses.
	ErrInvalidConfig = errors.New("invalid configuration")

	// ErrInvalidKey marks a private key NewPEMSigner refuses.
	ErrInvalidKey = errors.New("invalid GitHub App private key")

	// ErrInvalidRequest marks an argument refused before anything is sent
	// to GitHub.
	ErrInvalidRequest = errors.New("invalid request")

	// ErrSign marks a failure to sign the App JWT. Nothing was sent to
	// GitHub.
	ErrSign = errors.New("signing the App JWT")

	// ErrWiderGrant marks a token GitHub granted with a permission, a level
	// or a repository that was not requested, apart from metadata: read.
	// The token was revoked, and is not returned.
	ErrWiderGrant = errors.New("the token grants more than was requested")

	// ErrUnexpectedResponse marks an answer with the expected status that
	// cannot be used, such as one missing the token's expiry.
	ErrUnexpectedResponse = errors.New("unexpected response from the GitHub API")
)

// APIError is an answer from GitHub with a status other than the one the
// call expects, such as 401, 403, 404 or 422.
type APIError struct {
	// Op says what the App was doing.
	Op string
	// StatusCode is the HTTP status GitHub returned.
	StatusCode int
	// Message is the "message" field of GitHub's JSON answer, truncated,
	// with the credential the request carried removed. It is empty when
	// the answer was not JSON, such as a proxy's error page.
	Message string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("%s: GitHub returned %d", e.Op, e.StatusCode)
	if e.Message != "" {
		msg += ": " + strconv.Quote(e.Message)
	}
	return msg
}
