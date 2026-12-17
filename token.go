package ghkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// tokenRefreshMargin is how long before expires_at a cached token is
	// replaced, so a caller always gets at least this long to use a token.
	tokenRefreshMargin = 10 * time.Minute

	// exchangeTimeout bounds one token exchange, whoever waits for it: the
	// App JWT, then the request to GitHub.
	exchangeTimeout = 30 * time.Second

	// revokeTimeout bounds the revocation of a token GitHub granted too
	// widely, which must run even when the exchange used up its time.
	revokeTimeout = 10 * time.Second

	// maxCachedTokens bounds the cache. A service asks for a few scopes per
	// installation; past this, the tokens nearest their refresh go first.
	maxCachedTokens = 1024

	// maxPermissions bounds a request: GitHub defines fewer permissions.
	maxPermissions = 100

	// maxRepositories is the most repositories GitHub accepts in one
	// token request.
	maxRepositories = 500
)

// permissionPattern allows a GitHub permission name, such as "contents" or
// "organization_administration".
var permissionPattern = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

// levelRank orders the permission levels. A level missing here ranks 0, so
// a grant at a level GitHub adds later is refused rather than guessed at.
var levelRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// TokenRequest is what an installation token may do. GitHub narrows the
// token to it, and the App refuses a token that can do more.
type TokenRequest struct {
	// Permissions maps a permission name, such as "contents", to "read",
	// "write" or "admin". At least one is required: a token that inherits
	// all the installation holds is not narrowed.
	Permissions map[string]string

	// Repositories names the repositories the token may reach, without
	// their owner. Nil reaches every repository the installation can; an
	// empty list that is not nil is refused, rather than read as "all".
	Repositories []string
}

// Token is an installation token and what GitHub granted it. Printing or
// logging a Token shows everything but Value.
type Token struct {
	// Value is the token, sent as "Authorization: Bearer <Value>".
	Value string
	// ExpiresAt is when GitHub said the token expires.
	ExpiresAt time.Time
	// Permissions is what GitHub granted: the request, which GitHub may
	// complete with metadata: read.
	Permissions map[string]string
	// Repositories names the repositories GitHub listed for the token. It
	// is nil when GitHub listed none, as for a token on every repository
	// of an installation on all of them.
	Repositories []string

	key string // the cache entry the token came from
}

// String implements fmt.Stringer, without Value.
func (t Token) String() string {
	return fmt.Sprintf("Token{ExpiresAt: %s, Permissions: %v, Repositories: %v}",
		t.ExpiresAt.Format(time.RFC3339), t.Permissions, t.Repositories)
}

// GoString implements fmt.GoStringer, without Value.
func (t Token) GoString() string { return t.String() }

// LogValue implements slog.LogValuer, without Value.
func (t Token) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Time("expires_at", t.ExpiresAt),
		slog.Any("permissions", t.Permissions),
		slog.Any("repositories", t.Repositories),
	)
}

func (t Token) clone() Token {
	t.Permissions = maps.Clone(t.Permissions)
	t.Repositories = slices.Clone(t.Repositories)
	return t
}

type cachedToken struct {
	token     Token
	refreshAt time.Time
}

// InstallationToken returns a token of installation installationID narrowed
// to req, with its expiry and what GitHub granted. It reuses a cached token
// for the same installation, permissions and repositories until 10 minutes
// before it expires, and one request to GitHub serves every concurrent
// caller asking for the same.
//
// It returns no token when GitHub refuses (an *APIError, such as 422 for a
// permission the installation lacks), when the App JWT cannot be signed
// (ErrSign), and when GitHub grants more than req (ErrWiderGrant).
func (a *App) InstallationToken(ctx context.Context, installationID int64, req TokenRequest) (Token, error) {
	s, err := newScope(installationID, req)
	if err != nil {
		return Token{}, err
	}
	return a.token(ctx, installationID, s)
}

// token is InstallationToken for a request newScope accepted.
func (a *App) token(ctx context.Context, installationID int64, s scope) (tok Token, err error) {
	var info TokenScope
	if a.trace.TokenStart != nil || a.trace.TokenDone != nil {
		info = s.info(installationID)
	}
	if a.trace.TokenStart != nil {
		ctx = a.trace.TokenStart(ctx, info)
	}
	result := CacheHit
	if a.trace.TokenDone != nil {
		defer func() { a.trace.TokenDone(ctx, info, result, err) }()
	}

	if tok, ok := a.cachedToken(s.key); ok {
		return tok, nil
	}
	got, started, err := a.tokenFlight.run(ctx, s.key, s.op, exchangeTimeout, func(ctx context.Context) (flightToken, error) {
		if tok, ok := a.cachedToken(s.key); ok {
			return flightToken{token: tok}, nil
		}
		tok, err := a.createToken(ctx, installationID, s)
		return flightToken{token: tok, created: true}, err
	})
	switch {
	case err == nil && !got.created:
		// The call found the token another call had just cached.
	case started:
		result = CacheMiss
	default:
		result = CacheShared
	}
	if err != nil {
		return Token{}, err
	}
	return got.token.clone(), nil
}

// flightToken is a token exchange's result, and whether the exchange
// created the token rather than find it cached.
type flightToken struct {
	token   Token
	created bool
}

// Revoke ends tok at GitHub before it expires. It drops tok from the cache
// first, so no later caller receives it even if GitHub cannot be reached. A
// token GitHub no longer accepts (401) is already unusable: not an error.
func (a *App) Revoke(ctx context.Context, tok Token) error {
	if tok.Value == "" {
		return fmt.Errorf("%w: the token to revoke is empty", ErrInvalidRequest)
	}
	a.forget(tok)
	return a.revoke(ctx, tok.Value)
}

// forget drops tok from the cache, unless the cache already holds another
// token for its installation and request.
func (a *App) forget(tok Token) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	if c, ok := a.tokens[tok.key]; ok && c.token.Value == tok.Value {
		delete(a.tokens, tok.key)
	}
}

func (a *App) revoke(ctx context.Context, value string) (err error) {
	if a.trace.RevokeStart != nil {
		ctx = a.trace.RevokeStart(ctx)
	}
	if a.trace.RevokeDone != nil {
		defer func() { a.trace.RevokeDone(ctx, err) }()
	}
	err = a.call(ctx, "revoking an installation token", http.MethodDelete, "/installation/token", value, nil, http.StatusNoContent, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return err
}

// info is what s asks for, for a Trace hook: copies, and no token.
func (s scope) info(installationID int64) TokenScope {
	return TokenScope{InstallationID: installationID, Permissions: maps.Clone(s.permissions), Repositories: slices.Clone(s.repositories)}
}

// scope is a TokenRequest that passed validation.
type scope struct {
	key          string // the cache key: installation, permissions, repositories
	op           string // what an error says the App was doing
	permissions  map[string]string
	repositories []string        // as GitHub receives them; nil for every repository
	allowed      map[string]bool // lowercase repository names, when repositories is not nil
}

func newScope(installationID int64, req TokenRequest) (scope, error) {
	if installationID <= 0 {
		return scope{}, fmt.Errorf("%w: the installation ID must be positive (got %d)", ErrInvalidRequest, installationID)
	}
	if len(req.Permissions) == 0 {
		return scope{}, fmt.Errorf("%w: ask for at least one permission; a token with none inherits all the installation holds", ErrInvalidRequest)
	}
	if len(req.Permissions) > maxPermissions {
		return scope{}, fmt.Errorf("%w: %d permissions, more than %d", ErrInvalidRequest, len(req.Permissions), maxPermissions)
	}

	s := scope{
		op:          fmt.Sprintf("creating an installation token for installation %d", installationID),
		permissions: make(map[string]string, len(req.Permissions)),
	}
	var key strings.Builder
	key.WriteString(strconv.FormatInt(installationID, 10))
	key.WriteString(" permissions=")
	for i, name := range slices.Sorted(maps.Keys(req.Permissions)) {
		level := req.Permissions[name]
		if !permissionPattern.MatchString(name) {
			return scope{}, fmt.Errorf("%w: permission %s must match %s", ErrInvalidRequest, quote(name), permissionPattern)
		}
		if levelRank[level] == 0 {
			return scope{}, fmt.Errorf("%w: permission %q must be \"read\", \"write\" or \"admin\" (got %s)", ErrInvalidRequest, name, quote(level))
		}
		s.permissions[name] = level
		if i > 0 {
			key.WriteByte(',')
		}
		key.WriteString(name + ":" + level)
	}

	key.WriteString(" repositories=")
	if req.Repositories == nil {
		key.WriteByte('*')
		s.key = key.String()
		return s, nil
	}
	if len(req.Repositories) == 0 {
		return scope{}, fmt.Errorf("%w: the repository list is empty; leave it nil to reach every repository", ErrInvalidRequest)
	}
	if len(req.Repositories) > maxRepositories {
		return scope{}, fmt.Errorf("%w: %d repositories, more than the %d GitHub accepts", ErrInvalidRequest, len(req.Repositories), maxRepositories)
	}
	// GitHub matches repository names regardless of case, so "Repo" and
	// "repo" are one repository and one cache entry.
	s.allowed = make(map[string]bool, len(req.Repositories))
	for _, name := range req.Repositories {
		if err := checkRepoName(name); err != nil {
			return scope{}, err
		}
		lower := strings.ToLower(name)
		if !s.allowed[lower] {
			s.allowed[lower] = true
			s.repositories = append(s.repositories, name)
		}
	}
	slices.SortFunc(s.repositories, func(x, y string) int { return strings.Compare(strings.ToLower(x), strings.ToLower(y)) })
	for i, name := range s.repositories {
		if i > 0 {
			key.WriteByte(',')
		}
		key.WriteString(strings.ToLower(name))
	}
	s.key = key.String()
	return s, nil
}

// tokenAnswer is GitHub's 201 to a token request.
type tokenAnswer struct {
	Token               string            `json:"token"`
	ExpiresAt           string            `json:"expires_at"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repository_selection"`
	Repositories        []struct {
		Name string `json:"name"`
	} `json:"repositories"`
}

func (a *App) createToken(ctx context.Context, installationID int64, s scope) (Token, error) {
	appJWT, err := a.appJWT(ctx)
	if err != nil {
		return Token{}, fmt.Errorf("%s: %w", s.op, err)
	}
	body, err := json.Marshal(struct {
		Permissions  map[string]string `json:"permissions"`
		Repositories []string          `json:"repositories,omitempty"`
	}{s.permissions, s.repositories})
	if err != nil {
		return Token{}, fmt.Errorf("%s: encoding the request: %w", s.op, err)
	}

	var answer tokenAnswer
	path := "/app/installations/" + strconv.FormatInt(installationID, 10) + "/access_tokens"
	if err := a.call(ctx, s.op, http.MethodPost, path, appJWT, body, http.StatusCreated, &answer); err != nil {
		return Token{}, err
	}
	if answer.Token == "" {
		return Token{}, fmt.Errorf("%w: %s: the answer has no token", ErrUnexpectedResponse, s.op)
	}

	tok, err := s.grant(answer)
	if err != nil {
		// The token is never handed out, yet GitHub would honour it for an
		// hour: end it now. If that fails the caller still gets the refusal
		// and nothing holds the token, so the error changes nothing.
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
		defer cancel()
		_ = a.revoke(revokeCtx, answer.Token)
		return Token{}, fmt.Errorf("%s: %w", s.op, err)
	}
	a.storeToken(tok)
	return tok, nil
}

// grant turns GitHub's answer into a Token, refusing a grant wider than s.
func (s scope) grant(answer tokenAnswer) (Token, error) {
	expiresAt, err := time.Parse(time.RFC3339, answer.ExpiresAt)
	if err != nil {
		return Token{}, fmt.Errorf("%w: expires_at %s is not RFC 3339", ErrUnexpectedResponse, quote(answer.ExpiresAt))
	}
	if len(answer.Permissions) == 0 {
		return Token{}, fmt.Errorf("%w: the answer lists no permissions, so the grant cannot be checked", ErrUnexpectedResponse)
	}
	for _, name := range slices.Sorted(maps.Keys(answer.Permissions)) {
		level := answer.Permissions[name]
		// GitHub attaches metadata: read to every token that reaches a
		// repository, asked for or not.
		if name == "metadata" && level == "read" {
			continue
		}
		asked, ok := s.permissions[name]
		if !ok {
			return Token{}, fmt.Errorf("%w: %s at %s was not requested", ErrWiderGrant, quote(name), quote(level))
		}
		if levelRank[level] == 0 || levelRank[level] > levelRank[asked] {
			return Token{}, fmt.Errorf("%w: %s at %s, requested at %q", ErrWiderGrant, quote(name), quote(level), asked)
		}
	}

	var repositories []string
	for _, r := range answer.Repositories {
		repositories = append(repositories, r.Name)
	}
	if s.repositories != nil {
		if answer.RepositorySelection != "selected" {
			return Token{}, fmt.Errorf("%w: repository selection %s, for %d requested repositories",
				ErrWiderGrant, quote(answer.RepositorySelection), len(s.repositories))
		}
		if len(repositories) == 0 {
			return Token{}, fmt.Errorf("%w: the answer lists no repositories, so the grant cannot be checked", ErrUnexpectedResponse)
		}
		for _, name := range repositories {
			if !s.allowed[strings.ToLower(name)] {
				return Token{}, fmt.Errorf("%w: repository %s was not requested", ErrWiderGrant, quote(name))
			}
		}
	}

	return Token{
		Value:        answer.Token,
		ExpiresAt:    expiresAt,
		Permissions:  answer.Permissions,
		Repositories: repositories,
		key:          s.key,
	}, nil
}

func (a *App) cachedToken(key string) (Token, bool) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	c, ok := a.tokens[key]
	if !ok || !a.now().Before(c.refreshAt) {
		return Token{}, false
	}
	return c.token.clone(), true
}

// storeToken caches tok, unless it is too near its expiry to share.
func (a *App) storeToken(tok Token) {
	now := a.now()
	refreshAt := tok.ExpiresAt.Add(-tokenRefreshMargin)
	if !now.Before(refreshAt) {
		return
	}
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	if _, ok := a.tokens[tok.key]; !ok && len(a.tokens) >= maxCachedTokens {
		a.evictLocked(now)
	}
	a.tokens[tok.key] = cachedToken{token: tok.clone(), refreshAt: refreshAt}
}

// evictLocked drops every token due for refresh and, if the cache is still
// full, the one due soonest. The caller holds tokenMu.
func (a *App) evictLocked(now time.Time) {
	var soonestKey string
	var soonest time.Time
	for key, c := range a.tokens {
		if !now.Before(c.refreshAt) {
			delete(a.tokens, key)
			continue
		}
		if soonestKey == "" || c.refreshAt.Before(soonest) {
			soonestKey, soonest = key, c.refreshAt
		}
	}
	if len(a.tokens) >= maxCachedTokens {
		delete(a.tokens, soonestKey)
	}
}
