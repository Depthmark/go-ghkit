package ghkit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testNow is the fixed clock of the tests, and of the golden App JWT claims.
var testNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// generatedKeyPEM makes the test key once per test binary, so no private
// key is kept in the repository: a 2048-bit RSA key in one PKCS #1 block,
// as GitHub writes an App key.
var generatedKeyPEM = sync.OnceValues(func() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), nil
})

// testKeyPEM returns a copy of the test key, which the caller may change.
func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	data, err := generatedKeyPEM()
	if err != nil {
		t.Fatalf("generating the test key: %v", err)
	}
	return bytes.Clone(data)
}

func testSigner(t *testing.T) *PEMSigner {
	t.Helper()
	s, err := NewPEMSigner(testKeyPEM(t))
	if err != nil {
		t.Fatalf("NewPEMSigner(test key): %v", err)
	}
	return s
}

// countingSigner counts signatures. When release is set, each signature
// waits for it to close; when err is set, each fails with it.
type countingSigner struct {
	inner   Signer
	err     error
	release chan struct{}
	calls   atomic.Int32
}

func (s *countingSigner) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	s.calls.Add(1)
	if s.release != nil {
		<-s.release
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.inner.SignRS256(ctx, digest)
}

// testClock is a clock a test moves by hand.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// newTestApp returns the App 12345 against baseURL, on a clock set to
// testNow.
func newTestApp(t *testing.T, baseURL string, signer Signer, opts ...Option) (*App, *testClock) {
	t.Helper()
	app, err := New(AppID(12345), signer, append([]Option{WithBaseURL(baseURL)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clock := &testClock{t: testNow}
	app.now = clock.now
	return app, clock
}

// verifyJWT checks an App JWT's header and RS256 signature against pub and
// returns its claims.
func verifyJWT(pub *rsa.PublicKey, token string) (jwtClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtClaims{}, fmt.Errorf("%d segments, want 3", len(parts))
	}
	if parts[0] != jwtHeader {
		return jwtClaims{}, fmt.Errorf("header %q, want %q", parts[0], jwtHeader)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtClaims{}, fmt.Errorf("decoding the signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return jwtClaims{}, fmt.Errorf("verifying the signature: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtClaims{}, fmt.Errorf("decoding the claims: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var claims jwtClaims
	if err := dec.Decode(&claims); err != nil {
		return jwtClaims{}, fmt.Errorf("parsing the claims: %w", err)
	}
	return claims, nil
}

// tokenBody is what the App posts for a token.
type tokenBody struct {
	Permissions   map[string]string `json:"permissions"`
	Repositories  []string          `json:"repositories"`
	RepositoryIDs []int64           `json:"repository_ids"`
}

type repoJSON struct {
	ID   int64  `json:"id,omitempty"`
	Name string `json:"name"`
}

// grantJSON is the fake's 201 to a token request.
type grantJSON struct {
	Token               string            `json:"token,omitempty"`
	ExpiresAt           string            `json:"expires_at,omitempty"`
	Permissions         map[string]string `json:"permissions,omitempty"`
	RepositorySelection string            `json:"repository_selection,omitempty"`
	Repositories        []repoJSON        `json:"repositories,omitempty"`
}

// fakeGitHub answers the four endpoints the App calls. Every answer that
// is not a success echoes the request's Authorization header in its
// message, as a careless proxy would, so a test can prove the App keeps
// the credential out of its errors. Set its fields before the first call.
type fakeGitHub struct {
	t   *testing.T
	URL string
	pub *rsa.PublicKey

	lookupStatus int // 0 answers 200
	tokenStatus  int // 0 answers 201
	revokeStatus int // 0 answers 204

	expiresAt time.Time // of each token; zero is testNow plus an hour
	// grant answers a token request; nil grants the request plus
	// metadata: read, and names repository ID n "repo<n>". An empty Token
	// or ExpiresAt gets the default, and "-" in either sends none.
	grant func(tokenBody) grantJSON
	// rawGrant, when set, is the body of each 201 to a token request, for
	// an answer grantJSON cannot hold.
	rawGrant string

	lookups       atomic.Int32
	tokenRequests atomic.Int32
	revocations   atomic.Int32

	mu      sync.Mutex
	paths   []string    // guarded by mu
	bodies  []tokenBody // guarded by mu
	revoked []string    // guarded by mu
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{t: t, pub: &testSigner(t).key.PublicKey}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/{login}/installation", f.lookup)
	mux.HandleFunc("GET /users/{login}/installation", f.lookup)
	mux.HandleFunc("GET /repos/{login}/{repo}/installation", f.lookup)
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", f.token)
	mux.HandleFunc("DELETE /installation/token", f.revoke)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// refuse answers status with a message that echoes the credential.
func (f *fakeGitHub) refuse(w http.ResponseWriter, r *http.Request, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	msg := fmt.Sprintf("refused with %d for Authorization: %s", status, r.Header.Get("Authorization"))
	_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
}

// checkAppJWT refuses, and returns false for, a request without a valid
// App JWT from the test key.
func (f *fakeGitHub) checkAppJWT(w http.ResponseWriter, r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		f.t.Errorf("%s %s: no bearer credential", r.Method, r.URL.Path)
		f.refuse(w, r, http.StatusUnauthorized)
		return false
	}
	if _, err := verifyJWT(f.pub, token); err != nil {
		f.t.Errorf("%s %s: invalid App JWT: %v", r.Method, r.URL.Path, err)
		f.refuse(w, r, http.StatusUnauthorized)
		return false
	}
	return true
}

func (f *fakeGitHub) lookup(w http.ResponseWriter, r *http.Request) {
	f.lookups.Add(1)
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	if !f.checkAppJWT(w, r) {
		return
	}
	if f.lookupStatus != 0 {
		f.refuse(w, r, f.lookupStatus)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   42,
		"account":              map[string]string{"login": r.PathValue("login")},
		"permissions":          map[string]string{"contents": "write", "metadata": "read"},
		"repository_selection": "all",
	})
}

func (f *fakeGitHub) token(w http.ResponseWriter, r *http.Request) {
	n := f.tokenRequests.Add(1)
	if !f.checkAppJWT(w, r) {
		return
	}
	if got := r.PathValue("id"); got != "42" {
		f.t.Errorf("token request for installation %s, want 42", got)
	}
	var body tokenBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.t.Errorf("decoding the token request: %v", err)
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, body)
	f.mu.Unlock()
	if f.tokenStatus != 0 {
		f.refuse(w, r, f.tokenStatus)
		return
	}
	if f.rawGrant != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(f.rawGrant))
		return
	}

	var answer grantJSON
	if f.grant != nil {
		answer = f.grant(body)
	} else {
		answer = grantJSON{Permissions: maps.Clone(body.Permissions), RepositorySelection: "all"}
		answer.Permissions["metadata"] = "read"
		if body.Repositories != nil {
			answer.RepositorySelection = "selected"
			for _, name := range body.Repositories {
				answer.Repositories = append(answer.Repositories, repoJSON{Name: name})
			}
		}
		if body.RepositoryIDs != nil {
			answer.RepositorySelection = "selected"
			for _, id := range body.RepositoryIDs {
				answer.Repositories = append(answer.Repositories, repoJSON{ID: id, Name: "repo" + strconv.FormatInt(id, 10)})
			}
		}
	}
	if answer.Token == "" {
		answer.Token = "ghs_fake" + strconv.Itoa(int(n))
	}
	if answer.ExpiresAt == "" {
		expiresAt := f.expiresAt
		if expiresAt.IsZero() {
			expiresAt = testNow.Add(time.Hour)
		}
		answer.ExpiresAt = expiresAt.Format(time.RFC3339)
	}
	if answer.Token == "-" {
		answer.Token = ""
	}
	if answer.ExpiresAt == "-" {
		answer.ExpiresAt = ""
	}
	writeJSON(w, http.StatusCreated, answer)
}

func (f *fakeGitHub) revoke(w http.ResponseWriter, r *http.Request) {
	f.revocations.Add(1)
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.revoked = append(f.revoked, token)
	f.mu.Unlock()
	if f.revokeStatus != 0 {
		f.refuse(w, r, f.revokeStatus)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeGitHub) revokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.revoked...)
}

func (f *fakeGitHub) requestedPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

func (f *fakeGitHub) tokenBodies() []tokenBody {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tokenBody(nil), f.bodies...)
}

// newJSONServer answers every request with status and body, and returns
// its URL.
func newJSONServer(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// assertNoSecret fails when err's text holds a JWT, an installation token
// or PEM key material.
func assertNoSecret(t *testing.T, err error, pemData []byte) {
	t.Helper()
	if err == nil {
		t.Fatal("got no error, want one")
	}
	text := err.Error()
	// The block type ("RSA PRIVATE KEY") may be named; the armour and the
	// body may not.
	probes := []string{"eyJ", "ghs_", "-----BEGIN"}
	if lines := strings.Split(string(pemData), "\n"); len(lines) > 1 && len(lines[1]) > 16 {
		probes = append(probes, lines[1][:16]) // key material from the PEM body
	}
	for _, probe := range probes {
		if strings.Contains(text, probe) {
			t.Fatalf("error holds %q: %s", probe, text)
		}
	}
}

// errorAs returns err as a *T, failing the test when it is not one.
func errorAs[T error](t *testing.T, err error) T {
	t.Helper()
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("error %v (%T) is not a %T", err, err, target)
	}
	return target
}
