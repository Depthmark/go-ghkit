package ghkit

import "context"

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
	// duplicates; nil asks for every repository the installation reaches.
	Repositories []string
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
// refuses before anything is sent reports nothing. A git command's token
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
// afterwards changes nothing.
func WithTrace(t *Trace) Option {
	return func(s *settings) { s.trace = t }
}
