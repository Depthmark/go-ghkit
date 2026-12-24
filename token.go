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
	// their owner. Nil reaches every repository the installation can,
	// unless RepositoryIDs is set; an empty list that is not nil is
	// refused, rather than read as "all".
	Repositories []string

	// RepositoryIDs gives the IDs of the repositories the token may reach,
	// in place of their names: a name changes when a repository is renamed
	// or transferred, its ID never does. An empty list that is not nil is
	// refused, and so is a request that sets both fields.
	RepositoryIDs []int64
}

// Token is an installation token and what GitHub granted it. Printing or
// logging a Token shows everything but Value, and so does its JSON, which
// therefore does not decode back to a usable Token.
//
// A struct that holds a Token in an unexported field needs a String and a
// GoString of its own: fmt calls no method on such a field, so printing the
// struct prints Value.
type Token struct {
	// Value is the token, sent as "Authorization: Bearer <Value>". JSON
	// leaves it out.
	Value string `json:"-"`
	// ExpiresAt is when GitHub said the token expires.
	ExpiresAt time.Time
	// Permissions is what GitHub granted: the request, which GitHub may
	// complete with metadata: read.
	Permissions map[string]string
	// Repositories names the repositories GitHub listed for the token. It
	// is nil when GitHub listed none, as for a token on every repository
	// of an installation on all of them.
	Repositories []string

	key            string // the cache entry the token came from
	installationID int64  // for the revocation's Trace hook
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
		info = s.info()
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
	return a.revoke(ctx, tok.Value, tok.installationID, false)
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

// revoke ends the token value of installation installationID, 0 when
// unknown; refused says the App refused the token rather than a caller
// passing it to Revoke.
func (a *App) revoke(ctx context.Context, value string, installationID int64, refused bool) (err error) {
	if a.trace.RevokeStart != nil {
		ctx = a.trace.RevokeStart(ctx)
	}
	if a.trace.TokenRevoked != nil || a.trace.RevokeDone != nil {
		defer func() {
			if a.trace.TokenRevoked != nil {
				a.trace.TokenRevoked(ctx, TokenRevocation{
					InstallationID: installationID,
					HashedToken:    hashToken(value),
					Refused:        refused,
					Err:            err,
				})
			}
			if a.trace.RevokeDone != nil {
				a.trace.RevokeDone(ctx, err)
			}
		}()
	}
	err = a.call(ctx, "revoking an installation token", http.MethodDelete, "/installation/token", value, nil, http.StatusNoContent, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return err
}

// info is what s asks for, for a Trace hook: copies, and no token.
func (s scope) info() TokenScope {
	return TokenScope{
		InstallationID: s.installationID,
		Permissions:    maps.Clone(s.permissions),
		Repositories:   slices.Clone(s.repositories),
		RepositoryIDs:  slices.Clone(s.repositoryIDs),
	}
}

// scope is a TokenRequest that passed validation.
type scope struct {
	key            string // the cache key: installation, permissions, repositories
	op             string // what an error says the App was doing
	installationID int64
	permissions    map[string]string
	repositories   []string        // as GitHub receives them; nil unless asked by name
	allowed        map[string]bool // lowercase repository names, when repositories is not nil
	repositoryIDs  []int64         // as GitHub receives them; nil unless asked by ID
	allowedIDs     map[int64]bool  // when repositoryIDs is not nil
}

// byRepository says whether s names its repositories, by name or by ID,
// rather than reach every repository of the installation.
func (s scope) byRepository() bool {
	return s.repositories != nil || s.repositoryIDs != nil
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
		op:             fmt.Sprintf("creating an installation token for installation %d", installationID),
		installationID: installationID,
		permissions:    make(map[string]string, len(req.Permissions)),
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

	var err error
	switch {
	case req.Repositories != nil && req.RepositoryIDs != nil:
		// Which list would bound the token is GitHub's guess, not the
		// caller's: refuse rather than send both.
		return scope{}, fmt.Errorf("%w: name the repositories or give their IDs, not both", ErrInvalidRequest)
	case req.RepositoryIDs != nil:
		err = s.addRepositoryIDs(&key, req.RepositoryIDs)
	default:
		err = s.addRepositories(&key, req.Repositories)
	}
	if err != nil {
		return scope{}, err
	}
	s.key = key.String()
	return s, nil
}

// addRepositories narrows s to the repositories names lists, nil for
// every repository, and writes them to the cache key.
func (s *scope) addRepositories(key *strings.Builder, names []string) error {
	key.WriteString(" repositories=")
	if names == nil {
		key.WriteByte('*')
		return nil
	}
	if len(names) == 0 {
		return fmt.Errorf("%w: the repository list is empty; leave it nil to reach every repository", ErrInvalidRequest)
	}
	if len(names) > maxRepositories {
		return fmt.Errorf("%w: %d repositories, more than the %d GitHub accepts", ErrInvalidRequest, len(names), maxRepositories)
	}
	// GitHub matches repository names regardless of case, so "Repo" and
	// "repo" are one repository and one cache entry.
	s.allowed = make(map[string]bool, len(names))
	for _, name := range names {
		if err := checkRepoName(name); err != nil {
			return err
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
	return nil
}

// addRepositoryIDs narrows s to the repositories ids lists, and writes
// them to the cache key, apart from the key of the same repositories by
// name.
func (s *scope) addRepositoryIDs(key *strings.Builder, ids []int64) error {
	key.WriteString(" repository_ids=")
	if len(ids) == 0 {
		return fmt.Errorf("%w: the repository ID list is empty; leave it nil to reach every repository", ErrInvalidRequest)
	}
	if len(ids) > maxRepositories {
		return fmt.Errorf("%w: %d repository IDs, more than the %d GitHub accepts", ErrInvalidRequest, len(ids), maxRepositories)
	}
	s.allowedIDs = make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return fmt.Errorf("%w: a repository ID must be positive (got %d)", ErrInvalidRequest, id)
		}
		if !s.allowedIDs[id] {
			s.allowedIDs[id] = true
			s.repositoryIDs = append(s.repositoryIDs, id)
		}
	}
	slices.Sort(s.repositoryIDs)
	for i, id := range s.repositoryIDs {
		if i > 0 {
			key.WriteByte(',')
		}
		key.WriteString(strconv.FormatInt(id, 10))
	}
	return nil
}

// tokenAnswer is GitHub's 201 to a token request.
type tokenAnswer struct {
	Token               string            `json:"token"`
	ExpiresAt           string            `json:"expires_at"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repository_selection"`
	Repositories        []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"repositories"`
}

func (a *App) createToken(ctx context.Context, installationID int64, s scope) (Token, error) {
	answer, err := a.requestToken(ctx, installationID, s)
	var tok Token
	if err == nil {
		if tok, err = s.grant(answer); err != nil {
			err = fmt.Errorf("%s: %w", s.op, err)
		}
	}
	a.exchanged(ctx, s, answer, err)
	if err == nil {
		a.storeToken(tok)
		return tok, nil
	}
	if answer.Token != "" {
		// The token is never handed out, yet GitHub would honour it for an
		// hour: end it now. If that fails the caller still gets the refusal
		// and nothing holds the token, so the error changes nothing.
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
		defer cancel()
		_ = a.revoke(revokeCtx, answer.Token, installationID, true)
	}
	return Token{}, err
}

// requestToken asks GitHub for a token narrowed to s. Its answer may hold a
// token beside an error, when another field did not decode: GitHub granted
// that token, so the caller revokes it.
func (a *App) requestToken(ctx context.Context, installationID int64, s scope) (tokenAnswer, error) {
	appJWT, err := a.appJWT(ctx)
	if err != nil {
		return tokenAnswer{}, fmt.Errorf("%s: %w", s.op, err)
	}
	body, err := json.Marshal(struct {
		Permissions   map[string]string `json:"permissions"`
		Repositories  []string          `json:"repositories,omitempty"`
		RepositoryIDs []int64           `json:"repository_ids,omitempty"`
	}{s.permissions, s.repositories, s.repositoryIDs})
	if err != nil {
		return tokenAnswer{}, fmt.Errorf("%s: encoding the request: %w", s.op, err)
	}

	var answer tokenAnswer
	path := "/app/installations/" + strconv.FormatInt(installationID, 10) + "/access_tokens"
	if err := a.call(ctx, s.op, http.MethodPost, path, appJWT, body, http.StatusCreated, &answer); err != nil {
		return answer, err
	}
	if answer.Token == "" {
		return tokenAnswer{}, fmt.Errorf("%w: %s: the answer has no token", ErrUnexpectedResponse, s.op)
	}
	return answer, nil
}

// exchanged reports how a token exchange ended to TokenExchanged, with
// what GitHub granted when its answer holds a token.
func (a *App) exchanged(ctx context.Context, s scope, answer tokenAnswer, err error) {
	if a.trace.TokenExchanged == nil {
		return
	}
	e := TokenExchange{Scope: s.info(), Err: err}
	if answer.Token != "" {
		e.HashedToken = hashToken(answer.Token)
		e.Permissions = maps.Clone(answer.Permissions)
		e.RepositorySelection = truncate(answer.RepositorySelection)
		for _, r := range answer.Repositories {
			e.Repositories = append(e.Repositories, r.Name)
			e.RepositoryIDs = append(e.RepositoryIDs, r.ID)
		}
		// Zero when GitHub sent no valid expiry, which err then says.
		e.ExpiresAt, _ = time.Parse(time.RFC3339, answer.ExpiresAt)
	}
	a.trace.TokenExchanged(ctx, e)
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
	if s.byRepository() {
		if answer.RepositorySelection != "selected" {
			return Token{}, fmt.Errorf("%w: repository selection %s, for %d requested repositories",
				ErrWiderGrant, quote(answer.RepositorySelection), len(s.repositories)+len(s.repositoryIDs))
		}
		if len(answer.Repositories) == 0 {
			return Token{}, fmt.Errorf("%w: the answer lists no repositories, so the grant cannot be checked", ErrUnexpectedResponse)
		}
		for _, r := range answer.Repositories {
			// A request by ID is checked by ID: GitHub may list a
			// repository under a name it took since the caller looked it
			// up. An answer missing the ID lists 0, which no request holds.
			if s.repositoryIDs != nil && !s.allowedIDs[r.ID] {
				return Token{}, fmt.Errorf("%w: repository %s (ID %d) was not requested", ErrWiderGrant, quote(r.Name), r.ID)
			}
			if s.repositories != nil && !s.allowed[strings.ToLower(r.Name)] {
				return Token{}, fmt.Errorf("%w: repository %s was not requested", ErrWiderGrant, quote(r.Name))
			}
		}
	}

	return Token{
		Value:          answer.Token,
		ExpiresAt:      expiresAt,
		Permissions:    answer.Permissions,
		Repositories:   repositories,
		key:            s.key,
		installationID: s.installationID,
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
