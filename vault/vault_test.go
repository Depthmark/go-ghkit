package vault

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/depthmark/go-ghkit"
)

const (
	testRole      = "github-sts"
	testAuthMount = "kubernetes"
	testMount     = "transit"
	testKeyName   = "github-app"
	testJWT       = "eyJhbGciOiJSUzI1NiJ9.service-account-token.signature"
)

// fakeVault answers the Kubernetes login and the Transit sign the way Vault
// does, signs with a key of its own, and records what it was sent.
type fakeVault struct {
	key *rsa.PrivateKey

	mu          sync.Mutex
	lease       int64            // guarded by mu: the lease_duration of each login
	loginStatus int              // guarded by mu: answer logins with this status when not 0
	signStatus  int              // guarded by mu: answer signs with this status when not 0
	loginBody   string           // guarded by mu: replaces the login answer when not empty
	signBody    string           // guarded by mu: replaces the sign answer when not empty
	jwts        []string         // guarded by mu: the jwt of each login
	signs       []map[string]any // guarded by mu: the body of each sign
	issued      map[string]bool  // guarded by mu: tokens issued and not refused
	headers     []http.Header    // guarded by mu: the headers of each request
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headers = append(f.headers, r.Header.Clone())
	if r.Method != http.MethodPost {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported operation")
		return
	}
	switch r.URL.Path {
	case "/v1/auth/" + testAuthMount + "/login":
		var body struct {
			Role string `json:"role"`
			JWT  string `json:"jwt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Role != testRole {
			writeVaultError(w, http.StatusBadRequest, "invalid role name")
			return
		}
		f.jwts = append(f.jwts, body.JWT)
		if f.loginStatus != 0 {
			writeVaultError(w, f.loginStatus, "permission denied")
			return
		}
		if f.loginBody != "" {
			_, _ = w.Write([]byte(f.loginBody))
			return
		}
		token := fmt.Sprintf("hvs.test-token-%d", len(f.jwts))
		f.issued[token] = true
		writeJSON(w, map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": f.lease, "renewable": true}})
	case "/v1/" + testMount + "/sign/" + testKeyName:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeVaultError(w, http.StatusBadRequest, "invalid request")
			return
		}
		f.signs = append(f.signs, body)
		if f.signStatus != 0 {
			writeVaultError(w, f.signStatus, "1 error occurred:\n\t* permission denied\n\n")
			return
		}
		if !f.issued[r.Header.Get("X-Vault-Token")] {
			writeVaultError(w, http.StatusForbidden, "permission denied")
			return
		}
		if f.signBody != "" {
			_, _ = w.Write([]byte(f.signBody))
			return
		}
		input, _ := body["input"].(string)
		digest, err := base64.StdEncoding.DecodeString(input)
		if err != nil || body["prehashed"] != true || body["hash_algorithm"] != "sha2-256" || body["signature_algorithm"] != "pkcs1v15" {
			writeVaultError(w, http.StatusBadRequest, "unsupported signing parameters")
			return
		}
		sig, err := rsa.SignPKCS1v15(nil, f.key, crypto.SHA256, digest)
		if err != nil {
			writeVaultError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]any{"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig), "key_version": 1}})
	default:
		writeVaultError(w, http.StatusNotFound, "no handler for route")
	}
}

func (f *fakeVault) set(change func(f *fakeVault)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeVault) counts() (logins, signs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.jwts), len(f.signs)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeVaultError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating an RSA key: %v", err)
	}
	return key
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

// newFakeVault starts a fake Vault over TLS, and returns it with a Config
// that trusts its certificate and names its role and key.
func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server, Config) {
	t.Helper()
	f := &fakeVault{key: newRSAKey(t), lease: 3600, issued: make(map[string]bool)}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return f, srv, configFor(t, srv)
}

func configFor(t *testing.T, srv *httptest.Server) Config {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return Config{
		Address:    srv.URL,
		CACertFile: writeFile(t, "ca.pem", string(ca)),
		AuthMount:  testAuthMount,
		Role:       testRole,
		Mount:      testMount,
		Key:        testKeyName,
		TokenFile:  writeFile(t, "token", testJWT+"\n"),
	}
}

func newTestKey(t *testing.T, cfg Config) *Key {
	t.Helper()
	k, err := NewKey(cfg)
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	return k
}

func testDigest() []byte {
	sum := sha256.Sum256([]byte("header.claims"))
	return sum[:]
}

// testClock is a clock the test moves by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestNewKey_Accepted(t *testing.T) {
	tests := []struct {
		name        string
		change      func(*Config)
		wantAddress string
	}{
		{name: "host and port", change: func(c *Config) { c.Address = "https://vault.example.com:8200" }, wantAddress: "https://vault.example.com:8200"},
		{name: "trailing slash", change: func(c *Config) { c.Address = "https://vault.example.com/" }, wantAddress: "https://vault.example.com"},
		{name: "system roots", change: func(c *Config) { c.Address = "https://vault.example.com"; c.CACertFile = "" }, wantAddress: "https://vault.example.com"},
		{name: "nested mounts", change: func(c *Config) {
			c.Address = "https://vault.example.com"
			c.AuthMount = "clusters/homelab"
			c.Mount = "github/transit"
		}, wantAddress: "https://vault.example.com"},
		{name: "names with dots and dashes", change: func(c *Config) {
			c.Address = "https://vault.example.com"
			c.Role = "github-sts.prod_1"
			c.Key = "app-3213019.v2"
		}, wantAddress: "https://vault.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, cfg := newFakeVault(t)
			tt.change(&cfg)
			k, err := NewKey(cfg)
			if err != nil {
				t.Fatalf("NewKey: %v", err)
			}
			if k.address != tt.wantAddress {
				t.Fatalf("address = %q, want %q", k.address, tt.wantAddress)
			}
		})
	}
}

func TestNewKey_Rejected(t *testing.T) {
	notPEM := writeFile(t, "not-a-ca.pem", "not a certificate")
	tests := []struct {
		name   string
		change func(*Config)
	}{
		{name: "no address", change: func(c *Config) { c.Address = "" }},
		{name: "plain http", change: func(c *Config) { c.Address = "http://vault.vault.svc.cluster.local:8200" }},
		{name: "no scheme", change: func(c *Config) { c.Address = "vault.example.com:8200" }},
		{name: "no host", change: func(c *Config) { c.Address = "https://" }},
		{name: "credentials", change: func(c *Config) { c.Address = "https://user:pass@vault.example.com" }},
		{name: "path", change: func(c *Config) { c.Address = "https://vault.example.com/v1" }},
		{name: "query", change: func(c *Config) { c.Address = "https://vault.example.com?namespace=admin" }},
		{name: "fragment", change: func(c *Config) { c.Address = "https://vault.example.com#x" }},
		{name: "no auth mount", change: func(c *Config) { c.AuthMount = "" }},
		{name: "auth mount with a leading slash", change: func(c *Config) { c.AuthMount = "/kubernetes" }},
		{name: "auth mount with trailing slash", change: func(c *Config) { c.AuthMount = "kubernetes/" }},
		{name: "auth mount with doubled slash", change: func(c *Config) { c.AuthMount = "clusters//homelab" }},
		{name: "auth mount climbing out", change: func(c *Config) { c.AuthMount = "../sys" }},
		{name: "auth mount too long", change: func(c *Config) { c.AuthMount = strings.Repeat("a", maxMountLen+1) }},
		{name: "no role", change: func(c *Config) { c.Role = "" }},
		{name: "role dot dot", change: func(c *Config) { c.Role = ".." }},
		{name: "role with a slash", change: func(c *Config) { c.Role = "github-sts/admin" }},
		{name: "role with a space", change: func(c *Config) { c.Role = "github sts" }},
		{name: "role too long", change: func(c *Config) { c.Role = strings.Repeat("r", 129) }},
		{name: "no Transit mount", change: func(c *Config) { c.Mount = "" }},
		{name: "Transit mount with a query", change: func(c *Config) { c.Mount = "transit?x=1" }},
		{name: "no key", change: func(c *Config) { c.Key = "" }},
		{name: "key with a slash", change: func(c *Config) { c.Key = "github-app/../other" }},
		{name: "key with a percent escape", change: func(c *Config) { c.Key = "github%2Fapp" }},
		{name: "no token file", change: func(c *Config) { c.TokenFile = "" }},
		{name: "blank token file", change: func(c *Config) { c.TokenFile = "  " }},
		{name: "missing CA file", change: func(c *Config) { c.CACertFile = filepath.Join(t.TempDir(), "missing.pem") }},
		{name: "CA file with no certificate", change: func(c *Config) { c.CACertFile = notPEM }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, cfg := newFakeVault(t)
			tt.change(&cfg)
			k, err := NewKey(cfg)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewKey error = %v, want ErrInvalidConfig", err)
			}
			if k != nil {
				t.Fatalf("NewKey returned a Key with an error")
			}
		})
	}
}

func TestNewKey_ContactsNothingAndReadsNoToken(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	// The token file does not exist yet: NewKey must not read it.
	cfg.TokenFile = filepath.Join(t.TempDir(), "not-yet-projected")
	newTestKey(t, cfg)
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.headers); n != 0 {
		t.Fatalf("requests to Vault = %d, want 0", n)
	}
}

func TestNewKey_BoundsEachCallInsideTheSignTimeout(t *testing.T) {
	_, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	if k.client.Timeout != requestTimeout {
		t.Fatalf("client timeout = %v, want %v", k.client.Timeout, requestTimeout)
	}
	// A signature can need a login and a sign; go-ghkit gives it 10 seconds.
	if 2*requestTimeout >= 10*time.Second {
		t.Fatalf("a login and a sign can take %v, want under go-ghkit's 10-second sign timeout", 2*requestTimeout)
	}
}

func TestKey_SignRS256_LogsInThenSignsWithTransit(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)

	sig, err := k.SignRS256(context.Background(), testDigest())
	if err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, testDigest(), sig); err != nil {
		t.Fatalf("the signature does not verify with the Transit key's public half: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jwts) != 1 || f.jwts[0] != testJWT {
		t.Fatalf("login JWTs = %q, want one, the token file trimmed", f.jwts)
	}
	if len(f.signs) != 1 {
		t.Fatalf("sign requests = %d, want 1", len(f.signs))
	}
	want := map[string]any{
		"input":               base64.StdEncoding.EncodeToString(testDigest()),
		"prehashed":           true,
		"hash_algorithm":      "sha2-256",
		"signature_algorithm": "pkcs1v15",
	}
	for field, value := range want {
		if got := f.signs[0][field]; got != value {
			t.Errorf("sign %s = %v, want %v", field, got, value)
		}
	}
	if len(f.signs[0]) != len(want) {
		t.Errorf("sign request = %v, want only %v", f.signs[0], want)
	}
	login, sign := f.headers[0], f.headers[1]
	if login.Get("X-Vault-Token") != "" {
		t.Errorf("the login sent X-Vault-Token %q, want none", login.Get("X-Vault-Token"))
	}
	if sign.Get("X-Vault-Token") != "hvs.test-token-1" {
		t.Errorf("sign X-Vault-Token = %q, want the token of the login", sign.Get("X-Vault-Token"))
	}
	for i, h := range f.headers {
		if h.Get("X-Vault-Request") != "true" || h.Get("Content-Type") != "application/json" {
			t.Errorf("request %d headers = %v, want X-Vault-Request true and a JSON body", i, h)
		}
	}
}

func TestKey_SignRS256_KeepsTheTokenForThreeQuartersOfItsLease(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	clock := &testClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	k.now = clock.Now

	steps := []struct {
		advance    time.Duration
		wantLogins int
	}{
		{advance: 0, wantLogins: 1},
		{advance: 0, wantLogins: 1},
		{advance: 2699 * time.Second, wantLogins: 1},
		{advance: time.Second, wantLogins: 2}, // 2700 s is three quarters of 3600
		{advance: time.Second, wantLogins: 2},
	}
	for i, step := range steps {
		clock.Advance(step.advance)
		if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
			t.Fatalf("step %d: SignRS256: %v", i, err)
		}
		if logins, _ := f.counts(); logins != step.wantLogins {
			t.Fatalf("step %d: logins = %d, want %d", i, logins, step.wantLogins)
		}
	}
}

func TestKey_SignRS256_KeepsATokenWithNoLease(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	f.set(func(f *fakeVault) { f.lease = 0 })
	k := newTestKey(t, cfg)
	clock := &testClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	k.now = clock.Now

	for range 3 {
		if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
			t.Fatalf("SignRS256: %v", err)
		}
		clock.Advance(365 * 24 * time.Hour)
	}
	if logins, signs := f.counts(); logins != 1 || signs != 3 {
		t.Fatalf("logins, signs = %d, %d, want 1, 3", logins, signs)
	}
}

func TestKey_SignRS256_ReadsTheTokenFileAtEachLogin(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	clock := &testClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	k.now = clock.Now

	if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
		t.Fatalf("first SignRS256: %v", err)
	}
	// The kubelet rotates the projected token in place.
	if err := os.WriteFile(cfg.TokenFile, []byte("rotated-token"), 0o600); err != nil {
		t.Fatalf("rotating the token: %v", err)
	}
	clock.Advance(time.Hour)
	if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
		t.Fatalf("second SignRS256: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jwts) != 2 || f.jwts[0] != testJWT || f.jwts[1] != "rotated-token" {
		t.Fatalf("login JWTs = %q, want the first token, then the rotated one", f.jwts)
	}
}

func TestKey_SignRS256_RefusedLogin(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantHint string
	}{
		{name: "unknown role", status: http.StatusBadRequest, wantHint: "the role does not exist"},
		{name: "service account not bound", status: http.StatusForbidden, wantHint: "does not bind this pod's service account"},
		{name: "no auth method at the mount", status: http.StatusNotFound, wantHint: "no Kubernetes auth method"},
		{name: "rate limited", status: http.StatusTooManyRequests, wantHint: "rate-limiting"},
		{name: "sealed", status: http.StatusServiceUnavailable, wantHint: "sealed"},
		{name: "server error", status: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, cfg := newFakeVault(t)
			f.set(func(f *fakeVault) { f.loginStatus = tt.status })
			k := newTestKey(t, cfg)

			sig, err := k.SignRS256(context.Background(), testDigest())
			if !errors.Is(err, ErrLoginRefused) {
				t.Fatalf("SignRS256 error = %v, want ErrLoginRefused", err)
			}
			if sig != nil {
				t.Fatalf("SignRS256 returned a signature with an error")
			}
			msg := err.Error()
			for _, want := range []string{testRole, "/v1/auth/kubernetes/login", fmt.Sprintf("HTTP %d", tt.status), "permission denied", tt.wantHint} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not name %q", msg, want)
				}
			}
			if strings.Contains(msg, testJWT) {
				t.Errorf("error %q holds the service account token", msg)
			}
			if _, signs := f.counts(); signs != 0 {
				t.Fatalf("sign requests = %d after a refused login, want 0", signs)
			}
		})
	}
}

func TestKey_SignRS256_RefusedSign(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		wantHint   string
		wantLogins int // for the refused signature and the next one
	}{
		{name: "policy without update", status: http.StatusForbidden, wantHint: "does not allow update on transit/sign/github-app", wantLogins: 2},
		{name: "not an RSA key", status: http.StatusBadRequest, wantHint: "must be an RSA key", wantLogins: 1},
		{name: "no Transit at the mount", status: http.StatusNotFound, wantHint: "no Transit engine", wantLogins: 1},
		{name: "rate limited", status: http.StatusTooManyRequests, wantHint: "rate-limiting", wantLogins: 1},
		{name: "server error", status: http.StatusInternalServerError, wantLogins: 1},
		{name: "sealed", status: http.StatusServiceUnavailable, wantHint: "sealed", wantLogins: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, cfg := newFakeVault(t)
			f.set(func(f *fakeVault) { f.signStatus = tt.status })
			k := newTestKey(t, cfg)

			_, err := k.SignRS256(context.Background(), testDigest())
			if !errors.Is(err, ErrSignRefused) {
				t.Fatalf("SignRS256 error = %v, want ErrSignRefused", err)
			}
			msg := err.Error()
			for _, want := range []string{"transit/keys/github-app", fmt.Sprintf("HTTP %d", tt.status), "permission denied", tt.wantHint} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not name %q", msg, want)
				}
			}
			if strings.Contains(msg, "hvs.") || strings.Contains(msg, "\n") {
				t.Errorf("error %q holds the Vault token or spans lines", msg)
			}

			// Only a 403 is about the token: the next signature logs in
			// again after one, and reuses the token after any other status.
			f.set(func(f *fakeVault) { f.signStatus = 0 })
			if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
				t.Fatalf("SignRS256 after the refusal: %v", err)
			}
			if logins, _ := f.counts(); logins != tt.wantLogins {
				t.Fatalf("logins = %d, want %d", logins, tt.wantLogins)
			}
		})
	}
}

func TestKey_SignRS256_RevokedTokenLogsInAgain(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
		t.Fatalf("first SignRS256: %v", err)
	}
	f.set(func(f *fakeVault) { f.issued = make(map[string]bool) }) // vault token revoke

	if _, err := k.SignRS256(context.Background(), testDigest()); !errors.Is(err, ErrSignRefused) {
		t.Fatalf("SignRS256 with a revoked token error = %v, want ErrSignRefused", err)
	}
	if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
		t.Fatalf("SignRS256 after the revocation: %v", err)
	}
	if logins, signs := f.counts(); logins != 2 || signs != 3 {
		t.Fatalf("logins, signs = %d, %d, want 2, 3", logins, signs)
	}
}

func TestKey_SignRS256_UnexpectedAnswer(t *testing.T) {
	tests := []struct {
		name      string
		loginBody string
		signBody  string
	}{
		{name: "login with no auth", loginBody: `{"data":{}}`},
		{name: "login with no client token", loginBody: `{"auth":{"client_token":"","lease_duration":60}}`},
		{name: "login with a negative lease", loginBody: `{"auth":{"client_token":"hvs.x","lease_duration":-1}}`},
		{name: "login that is not JSON", loginBody: `<html>proxy error</html>`},
		{name: "login answer too large", loginBody: `{"auth":{"client_token":"hvs.x","padding":"` + strings.Repeat("a", maxResponseBytes) + `"}}`},
		{name: "sign with no signature", signBody: `{"data":{}}`},
		{name: "signature without the vault prefix", signBody: `{"data":{"signature":"` + base64.StdEncoding.EncodeToString([]byte("sig")) + `"}}`},
		{name: "signature without a version", signBody: `{"data":{"signature":"vault:v:c2ln"}}`},
		{name: "signature with a version that is not a number", signBody: `{"data":{"signature":"vault:vX:c2ln"}}`},
		{name: "signature without a separator", signBody: `{"data":{"signature":"vault:v1c2ln"}}`},
		{name: "signature that is not base64", signBody: `{"data":{"signature":"vault:v1:not base64!"}}`},
		{name: "empty signature", signBody: `{"data":{"signature":"vault:v1:"}}`},
		{name: "sign that is not JSON", signBody: `not json`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, cfg := newFakeVault(t)
			f.set(func(f *fakeVault) {
				f.loginBody = tt.loginBody
				f.signBody = tt.signBody
				f.issued["hvs.x"] = true
			})
			k := newTestKey(t, cfg)

			sig, err := k.SignRS256(context.Background(), testDigest())
			if !errors.Is(err, ErrUnexpectedAnswer) {
				t.Fatalf("SignRS256 error = %v, want ErrUnexpectedAnswer", err)
			}
			if sig != nil {
				t.Fatalf("SignRS256 returned a signature with an error")
			}
			if errors.Is(err, ErrLoginRefused) || errors.Is(err, ErrSignRefused) {
				t.Fatalf("SignRS256 error = %v, want no refusal for a 200 answer", err)
			}
		})
	}
}

func TestKey_SignRS256_TokenFileProblems(t *testing.T) {
	tests := []struct {
		name    string
		content *string
		want    string
	}{
		{name: "missing", content: nil, want: "reading the service account token"},
		{name: "empty", content: ptr("  \n"), want: "is empty"},
		{name: "too large", content: ptr(strings.Repeat("t", maxTokenFileBytes+1)), want: "larger than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, cfg := newFakeVault(t)
			cfg.TokenFile = filepath.Join(t.TempDir(), "token")
			if tt.content != nil {
				if err := os.WriteFile(cfg.TokenFile, []byte(*tt.content), 0o600); err != nil {
					t.Fatalf("writing the token file: %v", err)
				}
			}
			k := newTestKey(t, cfg)

			_, err := k.SignRS256(context.Background(), testDigest())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("SignRS256 error = %v, want one that says %q", err, tt.want)
			}
			if errors.Is(err, ErrLoginRefused) {
				t.Fatalf("SignRS256 error = %v: Vault refused nothing", err)
			}
			if logins, signs := f.counts(); logins != 0 || signs != 0 {
				t.Fatalf("logins, signs = %d, %d, want nothing sent", logins, signs)
			}
		})
	}
}

func ptr(s string) *string { return &s }

func TestKey_SignRS256_FollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
	}))
	t.Cleanup(other.Close)
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)
	k := newTestKey(t, configFor(t, redirecting))

	_, err := k.SignRS256(context.Background(), testDigest())
	if !errors.Is(err, ErrLoginRefused) || !strings.Contains(err.Error(), "never followed") {
		t.Fatalf("SignRS256 error = %v, want ErrLoginRefused that says the redirect is never followed", err)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("requests to the redirect target = %d, want 0", n)
	}
}

func TestKey_SignRS256_RefusesAnUntrustedCertificate(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	// The fake's certificate is signed by no root of the system.
	cfg.CACertFile = ""
	k := newTestKey(t, cfg)

	_, err := k.SignRS256(context.Background(), testDigest())
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("SignRS256 error = %v, want a certificate error", err)
	}
	if logins, _ := f.counts(); logins != 0 {
		t.Fatalf("logins = %d over an untrusted connection, want 0", logins)
	}
}

func TestKey_SignRS256_ReportsAnUnreachableVault(t *testing.T) {
	_, srv, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	srv.Close()

	_, err := k.SignRS256(context.Background(), testDigest())
	if err == nil || errors.Is(err, ErrLoginRefused) || errors.Is(err, ErrUnexpectedAnswer) {
		t.Fatalf("SignRS256 error = %v, want a connection error", err)
	}
	if !strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("error %q does not name the Vault address %s", err, srv.URL)
	}
}

func TestKey_SignRS256_RefusesADigestOfTheWrongSize(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	for _, size := range []int{0, 20, 48, 64} {
		if _, err := k.SignRS256(context.Background(), make([]byte, size)); !errors.Is(err, ghkit.ErrDigestSize) {
			t.Fatalf("SignRS256(%d bytes) error = %v, want ghkit.ErrDigestSize", size, err)
		}
	}
	if logins, signs := f.counts(); logins != 0 || signs != 0 {
		t.Fatalf("logins, signs = %d, %d, want nothing sent", logins, signs)
	}
}

func TestKey_SignRS256_ConcurrentSignaturesShareOneLogin(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)

	const callers = 20
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Go(func() {
			if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("SignRS256: %v", err)
	}
	if logins, signs := f.counts(); logins != 1 || signs != callers {
		t.Fatalf("logins, signs = %d, %d, want 1, %d", logins, signs, callers)
	}
}

func TestKey_SignRS256_StopsWaitingForALoginWhenItsContextEnds(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	k.login <- struct{}{} // another call is logging in
	t.Cleanup(func() { <-k.login })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := k.SignRS256(ctx, testDigest())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("SignRS256 error = %v, want context.Canceled", err)
	}
	if logins, _ := f.counts(); logins != 0 {
		t.Fatalf("logins = %d, want 0", logins)
	}
}

func TestKey_StringHoldsNoSecret(t *testing.T) {
	_, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)
	if _, err := k.SignRS256(context.Background(), testDigest()); err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	s := k.String()
	want := "Transit key transit/keys/github-app at " + cfg.Address + " as role kubernetes/github-sts"
	if s != want {
		t.Fatalf("String() = %q, want %q", s, want)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, k); got != want {
			t.Errorf("Sprintf(%q) = %q, want %q", verb, got, want)
		}
	}
	if strings.Contains(s, "hvs.") || strings.Contains(s, testJWT) {
		t.Fatalf("String() = %q holds a token", s)
	}
}

func TestApp_SignsItsJWTInVault(t *testing.T) {
	f, _, cfg := newFakeVault(t)
	k := newTestKey(t, cfg)

	var verified atomic.Bool
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		verified.Store(verifyRS256(&f.key.PublicKey, token) == nil)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":42,"account":{"login":"depthmark"}}`))
	}))
	t.Cleanup(github.Close)

	app, err := ghkit.New(ghkit.AppID(12345), k, ghkit.WithBaseURL(github.URL))
	if err != nil {
		t.Fatalf("ghkit.New: %v", err)
	}
	inst, err := app.OrgInstallation(context.Background(), "depthmark")
	if err != nil {
		t.Fatalf("OrgInstallation: %v", err)
	}
	if inst.ID != 42 || !verified.Load() {
		t.Fatalf("installation %d, JWT verified = %v, want 42 and a JWT the Transit key signed", inst.ID, verified.Load())
	}
	if logins, signs := f.counts(); logins != 1 || signs != 1 {
		t.Errorf("logins, signs = %d, %d, want 1, 1", logins, signs)
	}
}

// verifyRS256 checks a compact JWT's RS256 signature against pub.
func verifyRS256(pub *rsa.PublicKey, token string) error {
	signingInput, encodedSig, ok := cutLast(token, ".")
	if !ok {
		return errors.New("not a compact JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(encodedSig)
	if err != nil {
		return fmt.Errorf("decoding the signature: %w", err)
	}
	digest := sha256.Sum256([]byte(signingInput))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}
