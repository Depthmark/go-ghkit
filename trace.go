package ghkit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

// CacheResult says how a request for the App JWT or an installation token
// was served.
type CacheResult string

const (
	// CacheHit is a request served from the cache, with no signature or
	// token exchange.
	CacheHit CacheResult = "hit"
	// CacheMiss is a request that started a signature or a token exchange.
	CacheMiss CacheResult = "miss"
	// CacheShared is a request that waited for a signature or a token
	// exchange another request had started.
	CacheShared CacheResult = "shared"
)

// TokenScope is what an installation token was asked for. It carries no
// token.
type TokenScope struct {
	// InstallationID is the installation the token is for.
	InstallationID int64
	// Permissions is a copy of the permissions asked for.
	Permissions map[string]string
	// Repositories names the repositories asked for, sorted and without
	// duplicates. Nil, with RepositoryIDs nil too, asks for every
	// repository the installation reaches.
	Repositories []string
	// RepositoryIDs gives the IDs of the repositories asked for, sorted and
	// without duplicates; nil unless the request asked by ID.
	RepositoryIDs []int64
}

// TokenExchange is how one installation token exchange ended: what was
// asked, what GitHub granted, and the error. It carries no token:
// HashedToken names it instead.
type TokenExchange struct {
	// Scope is what was asked.
	Scope TokenScope
	// HashedToken is the SHA-256 of the token GitHub returned, in standard
	// base64: the value GitHub's audit log records as hashed_token for the
	// events the token performs. It is empty when GitHub returned no
	// token.
	HashedToken string
	// Permissions is a copy of what GitHub granted; nil when GitHub
	// returned no token.
	Permissions map[string]string
	// RepositorySelection is GitHub's "all" or "selected".
	RepositorySelection string
	// Repositories names the repositories GitHub listed for the token, and
	// RepositoryIDs gives their IDs in the same order; both are nil when
	// GitHub listed none.
	Repositories  []string
	RepositoryIDs []int64
	// ExpiresAt is when GitHub said the token expires; zero when GitHub
	// returned no token or no valid expiry.
	ExpiresAt time.Time
	// Err is nil when the App created the token, and otherwise the error
	// the caller gets. With a HashedToken, the App refused the token GitHub
	// returned, such as with ErrWiderGrant, and revoked it.
	Err error
}

// TokenRevocation is how one revocation of an installation token ended.
// It carries no token: HashedToken names it instead.
type TokenRevocation struct {
	// InstallationID is the token's installation; 0 for a Token the App
	// did not return, such as one a caller built.
	InstallationID int64
	// HashedToken is the token's SHA-256 in standard base64, as in
	// TokenExchange.
	HashedToken string
	// Refused is true when the App revoked a token it refused, and false
	// for a call to Revoke.
	Refused bool
	// Err is nil when GitHub ended the token or no longer accepted it,
	// and otherwise the error.
	Err error
}

// hashToken returns the SHA-256 of a token in standard base64, as GitHub's
// audit log records it under hashed_token, so a service's record of the
// token joins the requests GitHub logged for it.
func hashToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Trace receives an App's events, so a service builds its own spans and
// metrics while this package imports no tracing library. Each field may be
// nil. No argument carries the App JWT, a token or key material, and an
// error passed to a hook is the one the caller gets. A hook runs on the
// request's goroutine, the signature's or the token exchange's, so it must
// not block.
//
// A start hook returns the context its step then runs on. A signature runs
// on the context JWTStart returned to the request that started it, so a span
// opened in JWTStart is the parent of the one SignStart opens, even when that
// request gives up before the signature ends. A request that joins a
// signature in flight, or finds the JWT cached, gets no sign events. A token
// exchange runs the same way on the context TokenStart returned, so its App
// JWT, its request to GitHub and the revocation of a token granted too
// widely nest under the token's span. A request that InstallationToken
// refuses before anything is sent reports nothing. TokenExchanged and
// TokenRevoked report what each exchange and revocation did to a token,
// named by its SHA-256, for an audit trail; AuditTrace logs them. A git
// command's token
// request runs on the context GitStart returned, and its regions report
// there once git exited, each with its own start and duration.
type Trace struct {
	// JWTStart runs when a request needs the App JWT: a call through
	// Transport, a lookup, a token exchange, or Prime.
	JWTStart func(ctx context.Context) context.Context
	// JWTDone runs when that request has the JWT or gave up, with the
	// context JWTStart returned, how the JWT was served and the error.
	JWTDone func(ctx context.Context, result CacheResult, err error)
	// SignStart runs before the Signer signs a new App JWT. The Signer
	// receives the context it returns.
	SignStart func(ctx context.Context) context.Context
	// SignDone runs after the Signer, with the context SignStart returned and
	// the error, which wraps ErrSign.
	SignDone func(ctx context.Context, err error)
	// TokenStart runs when a caller needs an installation token: a call to
	// InstallationToken, or a request through an InstallationTransport.
	TokenStart func(ctx context.Context, scope TokenScope) context.Context
	// TokenDone runs when that caller has the token or gave up, with the
	// context TokenStart returned, what was asked, how the token was served
	// and the error.
	TokenDone func(ctx context.Context, scope TokenScope, result CacheResult, err error)
	// RevokeStart runs before the App asks GitHub to end a token: a call to
	// Revoke, or a token GitHub granted more widely than asked.
	RevokeStart func(ctx context.Context) context.Context
	// RevokeDone runs after GitHub answered, with the context RevokeStart
	// returned and the error; a token GitHub no longer accepts is no error.
	RevokeDone func(ctx context.Context, err error)
	// TokenExchanged runs once when a token exchange ended, however many
	// callers waited on it, with the context TokenStart returned to the
	// caller that started it, and before the TokenDone of each caller
	// still waiting: the token created, the token refused, or the error. A
	// token served from the cache reports none.
	TokenExchanged func(ctx context.Context, e TokenExchange)
	// TokenRevoked runs after GitHub answered a revocation, with the
	// context RevokeStart returned and before RevokeDone.
	TokenRevoked func(ctx context.Context, r TokenRevocation)
	// GitStart runs before Git runs a command, with what it runs. The
	// command's token request and the command run on the context it
	// returns.
	GitStart func(ctx context.Context, cmd GitCommand) context.Context
	// GitRegionDone reports each region git's trace2 events timed, and each
	// lazy fetch, with the context GitStart returned, once the command
	// ended and before GitDone.
	GitRegionDone func(ctx context.Context, cmd GitCommand, r GitRegion)
	// GitDone runs when the command ended, with the context GitStart
	// returned and the error: nil, a *GitError, or the token request's.
	GitDone func(ctx context.Context, cmd GitCommand, err error)
}

// WithTrace reports the App's events to t. New copies t, so changing it
// afterwards changes nothing. Give it once: New refuses a second WithTrace
// with ErrInvalidConfig, since one Trace would silently replace the other
// and drop its events, such as AuditTrace's lines.
func WithTrace(t *Trace) Option {
	return func(s *settings) {
		s.trace = t
		s.traces++
	}
}
