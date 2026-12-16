package ghkit

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Prime makes sure the App holds a valid App JWT, signing one unless it is
// cached, so a service learns at startup that its key cannot sign rather
// than at its first call to GitHub. It returns only the error, which wraps
// ErrSign when the Signer failed: the JWT stays in the App. Nothing is sent
// to GitHub.
func (a *App) Prime(ctx context.Context) error {
	_, err := a.appJWT(ctx)
	return err
}

// Transport returns an http.RoundTripper that sends each request through
// base with the App JWT as its bearer credential, so a service calls GitHub
// as its App without ever holding the JWT. Wrap it in a client with a
// Timeout. A nil base is http.DefaultTransport.
//
// It attaches the JWT only to a request for the scheme and host of the
// App's base URL. A request for any other, a redirect there included, and a
// request that already carries an Authorization header fail with
// ErrInvalidRequest, and one whose JWT cannot be signed fails with ErrSign,
// all before anything is sent. The caller's request is never changed, and
// base receives the request's own context, not one a Trace hook returned.
//
// The JWT carries the App's full authority: a request through Transport can
// do whatever the App can, such as create a token with every permission the
// installation holds, so hand the client only to code that needs it. Place
// Transport outside an instrumenting transport, such as OpenTelemetry's, so
// the JWT's events and the HTTP request share the caller's span as parent.
func (a *App) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &appTransport{app: a, base: base, pin: a.pin("App JWT")}
}

type appTransport struct {
	app  *App
	base http.RoundTripper
	pin  hostPin
}

func (t *appTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.pin.check(req); err != nil {
		closeBody(req)
		return nil, err
	}
	token, err := t.app.appJWT(req.Context())
	if err != nil {
		closeBody(req)
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(out)
}

// InstallationTransport returns an http.RoundTripper that sends each
// request through base with an installation token of installationID,
// narrowed to req, as its bearer credential, so a service hands go-github a
// client that never holds the token. Build one per installation and
// request, share it, and wrap it in a client with a Timeout. A nil base is
// http.DefaultTransport.
//
// Each request carries the token InstallationToken returns for the same
// installation and request: cached, and replaced 10 minutes before it
// expires, so a client that lives for days never sends an expired token. A
// 401 from GitHub drops that token from the cache, so the next request gets
// a new one; the 401 itself reaches the caller, and nothing is retried.
//
// It attaches the token only to a request for the scheme and host of the
// App's base URL, as Transport does the App JWT. A request for any other, a
// redirect there included, and a request that already carries an
// Authorization header fail with ErrInvalidRequest before a token is asked
// for; on github.com, that refuses uploads.github.com too. A token the App
// cannot get fails the request with InstallationToken's error, such as an
// *APIError, ErrSign or ErrWiderGrant, before base is called. The caller's
// request is never changed.
//
// It refuses an installation ID or a request that InstallationToken would
// refuse, with ErrInvalidRequest, before any request is sent.
func (a *App) InstallationTransport(base http.RoundTripper, installationID int64, req TokenRequest) (http.RoundTripper, error) {
	s, err := newScope(installationID, req)
	if err != nil {
		return nil, err
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &installationTransport{
		app:            a,
		base:           base,
		pin:            a.pin("installation token"),
		installationID: installationID,
		scope:          s,
	}, nil
}

type installationTransport struct {
	app            *App
	base           http.RoundTripper
	pin            hostPin
	installationID int64
	scope          scope // newScope copied the request, so the caller's changes do not reach it
}

func (t *installationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.pin.check(req); err != nil {
		closeBody(req)
		return nil, err
	}
	tok, err := t.app.token(req.Context(), t.installationID, t.scope)
	if err != nil {
		closeBody(req)
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+tok.Value)
	resp, err := t.base.RoundTrip(out)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		// GitHub no longer accepts the token, revoked or uninstalled before
		// it expired: drop it, or every request would carry it until its
		// refresh, up to 50 minutes away.
		t.app.forget(tok)
	}
	return resp, err
}

// hostPin is the scheme and host of the App's base URL, the only place a
// credential the App attaches may go.
type hostPin struct {
	credential string // what the pin guards, for the error
	scheme     string
	host       string // with its port when the base URL names one
}

func (a *App) pin(credential string) hostPin {
	// New checked the base URL, so it parses.
	u, _ := url.Parse(a.baseURL)
	return hostPin{credential: credential, scheme: u.Scheme, host: u.Host}
}

// check refuses a request the credential must not reach. The host is
// compared as written, port included, so https://api.github.com:443 is
// refused for https://api.github.com: the check fails closed rather than
// normalise.
func (p hostPin) check(req *http.Request) error {
	if req.URL == nil {
		return fmt.Errorf("%w: the request has no URL", ErrInvalidRequest)
	}
	if req.URL.Scheme != p.scheme || !strings.EqualFold(req.URL.Host, p.host) {
		return fmt.Errorf("%w: the %s goes to %s://%s only, not to %s",
			ErrInvalidRequest, p.credential, p.scheme, p.host, quote(req.URL.Scheme+"://"+req.URL.Host))
	}
	// Header keys are canonical unless a caller wrote the map directly, and
	// Go sends a key as written, so compare each one.
	for name := range req.Header {
		if strings.EqualFold(name, "Authorization") {
			return fmt.Errorf("%w: the request already carries an Authorization header", ErrInvalidRequest)
		}
	}
	return nil
}

// closeBody closes the body of a request RoundTrip does not send, as the
// http.RoundTripper contract requires.
func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
