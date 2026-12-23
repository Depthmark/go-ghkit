// Package vault signs a GitHub App's JWT with a key held in the Transit
// secrets engine of HashiCorp Vault, for github.com/depthmark/go-ghkit. The
// private key never leaves Vault: the service sends a SHA-256 digest and
// receives a signature, and its Vault token needs update on that one key's
// sign path and nothing else.
//
// A Key logs in as one Kubernetes auth role and nothing else. There is no
// VAULT_TOKEN, no token helper and no other auth method: Vault exchanges the
// pod's Kubernetes service account token, whose path the caller passes as
// Config.TokenFile, for a Vault token, provided the role binds the pod's
// service account. The Key keeps that token until three quarters of its
// lease have passed, then logs in again; it never renews it.
//
// Like the core module, this one imports the standard library only.
package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/depthmark/go-ghkit"
)

// ServiceAccountTokenFile is where Kubernetes mounts a pod's service account
// token unless the pod projects one elsewhere. This package never reads it on
// its own: the service passes a path as Config.TokenFile, so the service alone
// decides where its configuration comes from.
const ServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

const (
	// requestTimeout bounds one login or one sign. A signature can need
	// both, and two of them fit inside go-ghkit's 10-second sign timeout.
	requestTimeout = 4 * time.Second

	// maxResponseBytes bounds what is read of any answer from Vault. A login
	// or a signature answer is well under a kilobyte.
	maxResponseBytes = 64 << 10

	// maxTokenFileBytes bounds the service account token read from disk. A
	// Kubernetes token is about a kilobyte.
	maxTokenFileBytes = 64 << 10

	// maxVaultMessageLen caps how much of Vault's error messages is kept.
	// They name the path or the role refused, which is what an operator
	// needs to fix a policy; the rest is noise in a log.
	maxVaultMessageLen = 300

	// maxMountLen caps a mount path. Vault sets no limit, but a mount path
	// longer than this is a mistake.
	maxMountLen = 128
)

var (
	// namePattern is what this package accepts for a role or a Transit key
	// name: Vault allows more, but these characters are all a URL path
	// segment carries unescaped, and a leading dot would allow "." and "..".
	namePattern = regexp.MustCompile(`^[0-9A-Za-z_-][0-9A-Za-z_.-]{0,127}$`)

	// mountPattern is one or more name segments separated by slashes, with
	// no leading, trailing or doubled slash.
	mountPattern = regexp.MustCompile(`^[0-9A-Za-z_-][0-9A-Za-z_.-]*(?:/[0-9A-Za-z_-][0-9A-Za-z_.-]*)*$`)
)

var (
	// ErrInvalidConfig marks a Config that NewKey refuses. Nothing was sent
	// to Vault.
	ErrInvalidConfig = errors.New("invalid Vault Transit signer configuration")

	// ErrLoginRefused marks a Kubernetes login that Vault answered with an
	// error status: the role does not exist, does not bind the pod's service
	// account, or the auth mount is wrong.
	ErrLoginRefused = errors.New("vault refused the Kubernetes login")

	// ErrSignRefused marks a sign request that Vault answered with an error
	// status: the token's policy does not allow it, or the key cannot sign
	// RS256. After a 403 the Key forgets its Vault token, so the next
	// signature logs in again; any other status says nothing against the
	// token, so the Key keeps it.
	ErrSignRefused = errors.New("vault refused to sign")

	// ErrUnexpectedAnswer marks a 200 answer from Vault that this package
	// cannot read: no client token, no signature, or a signature that is not
	// in Vault's vault:v<version>:<base64> form.
	ErrUnexpectedAnswer = errors.New("vault sent an answer this package cannot read")
)

// Config names Vault, the role a Key logs in as and the Transit key it signs
// with. Every field but CACertFile is required: nothing is guessed, not even
// Vault's default mount paths.
type Config struct {
	// Address is Vault's https URL, a scheme, a host and an optional port,
	// for example https://vault.example.com:8200.
	Address string
	// CACertFile is the path of a PEM file of the certificates that sign
	// Vault's TLS certificate, for a Vault behind a private certificate
	// authority. Empty trusts the system's roots.
	CACertFile string
	// AuthMount is the path the Kubernetes auth method is mounted at, without
	// the auth/ prefix: kubernetes when it was enabled with no -path.
	AuthMount string
	// Role is the Kubernetes auth role the pod logs in as.
	Role string
	// Mount is the path the Transit secrets engine is mounted at: transit
	// when it was enabled with no -path.
	Mount string
	// Key is the name of the Transit key that holds the App's private key.
	Key string
	// TokenFile is the path of the pod's Kubernetes service account token,
	// ServiceAccountTokenFile or a token projected for the audience the role
	// expects. It is read at each login, so a rotated token is picked up.
	TokenFile string
}

// Key signs with one Transit key, logged in as one Kubernetes auth role. It
// is a ghkit.Signer, and safe for concurrent use.
type Key struct {
	address   string
	authMount string
	role      string
	mount     string
	name      string
	tokenFile string
	client    *http.Client
	now       func() time.Time

	// login lets one call log in at a time while the others wait on their
	// own context, so concurrent signatures share one login.
	login chan struct{}

	mu        sync.Mutex
	token     string    // guarded by mu
	refreshAt time.Time // guarded by mu; zero for a token with no lease
}

var _ ghkit.Signer = (*Key)(nil)

// NewKey returns the Key that cfg names. It checks every field and reads
// CACertFile, but contacts nothing and does not read TokenFile: an
// unreachable Vault, a role that does not bind the pod, or a policy that
// does not allow the sign surfaces at the first signature, which a service
// can force at startup by looking up its installation.
func NewKey(cfg Config) (*Key, error) {
	address, err := parseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	if err := checkMount("auth mount", cfg.AuthMount); err != nil {
		return nil, err
	}
	if !namePattern.MatchString(cfg.Role) {
		return nil, fmt.Errorf("%w: role %q must be a Kubernetes auth role name of letters, digits, '_', '-' and '.', not starting with '.'", ErrInvalidConfig, cfg.Role)
	}
	if err := checkMount("Transit mount", cfg.Mount); err != nil {
		return nil, err
	}
	if !namePattern.MatchString(cfg.Key) {
		return nil, fmt.Errorf("%w: key %q must be a Transit key name of letters, digits, '_', '-' and '.', not starting with '.'", ErrInvalidConfig, cfg.Key)
	}
	tokenFile := strings.TrimSpace(cfg.TokenFile)
	if tokenFile == "" {
		return nil, fmt.Errorf("%w: TokenFile must be the path of the pod's service account token, such as %s", ErrInvalidConfig, ServiceAccountTokenFile)
	}
	client, err := newHTTPClient(strings.TrimSpace(cfg.CACertFile))
	if err != nil {
		return nil, err
	}
	return &Key{
		address:   address,
		authMount: cfg.AuthMount,
		role:      cfg.Role,
		mount:     cfg.Mount,
		name:      cfg.Key,
		tokenFile: tokenFile,
		client:    client,
		now:       time.Now,
		login:     make(chan struct{}, 1),
	}, nil
}

// parseAddress accepts an https URL with a host and nothing after it but an
// optional slash, and returns its scheme and host. Plain http is refused: the
// service account token, the Vault token and every signature would cross the
// network in clear.
func parseAddress(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%w: address %q is not a URL: %w", ErrInvalidConfig, raw, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%w: address %q must be an https URL: plain http would send the Vault token in clear", ErrInvalidConfig, raw)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%w: address %q must be Vault's scheme, host and port, with no credentials, path, query or fragment", ErrInvalidConfig, raw)
	}
	return "https://" + u.Host, nil
}

func checkMount(what, mount string) error {
	if len(mount) > maxMountLen || !mountPattern.MatchString(mount) {
		return fmt.Errorf("%w: %s %q must be a Vault mount path of at most %d characters, segments of letters, digits, '_', '-' and '.' separated by '/', with no leading or trailing '/'",
			ErrInvalidConfig, what, mount, maxMountLen)
	}
	return nil
}

// newHTTPClient builds the client of one Key: its own timeout, TLS 1.2 or
// later, the roots in caFile when there is one, and no redirect followed, so
// the Vault token is sent to Address and nowhere else.
func newHTTPClient(caFile string) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("%w: reading CACertFile: %w", ErrInvalidConfig, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("%w: CACertFile %s holds no PEM certificate", ErrInvalidConfig, caFile)
		}
		tlsConfig.RootCAs = pool
	}
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Transport:     transport,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// String names the key, the Vault it is in and the role it logs in as, for
// logs and errors. It holds no secret.
func (k *Key) String() string {
	return fmt.Sprintf("Transit key %s/keys/%s at %s as role %s/%s", k.mount, k.name, k.address, k.authMount, k.role)
}

// GoString is String, so %#v does not print the Vault token either.
func (k *Key) GoString() string { return k.String() }

// SignRS256 implements ghkit.Signer with Transit's sign operation: the
// digest, prehashed, sha2-256, pkcs1v15. It logs in first when the Key holds
// no Vault token, or one past three quarters of its lease.
func (k *Key) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ghkit.ErrDigestSize, len(digest), sha256.Size)
	}
	token, err := k.clientToken(ctx)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(signRequest{
		Input:              base64.StdEncoding.EncodeToString(digest),
		Prehashed:          true,
		HashAlgorithm:      "sha2-256",
		SignatureAlgorithm: "pkcs1v15",
	})
	if err != nil {
		return nil, fmt.Errorf("vault: encoding the sign request: %w", err)
	}
	var answer struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	path := k.mount + "/sign/" + k.name
	if err := k.call(ctx, path, token, body, &answer); err != nil {
		var refused *statusError
		if errors.As(err, &refused) {
			// Vault answers 403 for a token that was revoked or expired
			// early, and for one whose policies do not allow the sign,
			// which its role may have gained since: log in again next time.
			// A bad key, a rate limit or a sealed Vault does not void the
			// token, and a login for each failed signature would load Vault
			// and leave a live token behind.
			if refused.status == http.StatusForbidden {
				k.forget(token)
			}
			return nil, fmt.Errorf("%w: signing with %s: %s", ErrSignRefused, k, refused.describe(signHint(refused.status, path)))
		}
		return nil, fmt.Errorf("vault: signing with %s: %w", k, err)
	}
	sig, err := decodeSignature(answer.Data.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: signing with %s: %w", ErrUnexpectedAnswer, k, err)
	}
	return sig, nil
}

type signRequest struct {
	Input              string `json:"input"`
	Prehashed          bool   `json:"prehashed"`
	HashAlgorithm      string `json:"hash_algorithm"`
	SignatureAlgorithm string `json:"signature_algorithm"`
}

// clientToken returns the Vault token to sign with, logging in when the Key
// holds none that is fresh. One call logs in at a time; the others wait on
// their own context, then take the token it got.
func (k *Key) clientToken(ctx context.Context) (string, error) {
	if token, ok := k.cachedToken(); ok {
		return token, nil
	}
	select {
	case k.login <- struct{}{}:
	case <-ctx.Done():
		return "", fmt.Errorf("vault: waiting for the login as role %s/%s: %w", k.authMount, k.role, context.Cause(ctx))
	}
	defer func() { <-k.login }()
	if token, ok := k.cachedToken(); ok {
		return token, nil
	}

	token, lease, err := k.logIn(ctx)
	if err != nil {
		return "", err
	}
	k.mu.Lock()
	k.token = token
	k.refreshAt = time.Time{}
	if lease > 0 {
		k.refreshAt = k.now().Add(lease * 3 / 4)
	}
	k.mu.Unlock()
	return token, nil
}

func (k *Key) cachedToken() (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token == "" || (!k.refreshAt.IsZero() && !k.now().Before(k.refreshAt)) {
		return "", false
	}
	return k.token, true
}

// forget drops token if the Key still holds it, and leaves a newer one alone.
func (k *Key) forget(token string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token == token {
		k.token = ""
		k.refreshAt = time.Time{}
	}
}

// logIn exchanges the service account token for a Vault token, and returns
// it with its lease.
func (k *Key) logIn(ctx context.Context) (string, time.Duration, error) {
	jwt, err := readTokenFile(k.tokenFile)
	if err != nil {
		return "", 0, fmt.Errorf("vault: logging in as role %s/%s: %w", k.authMount, k.role, err)
	}
	body, err := json.Marshal(struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{Role: k.role, JWT: jwt})
	if err != nil {
		return "", 0, fmt.Errorf("vault: encoding the login request: %w", err)
	}
	var answer struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	path := "auth/" + k.authMount + "/login"
	if err := k.call(ctx, path, "", body, &answer); err != nil {
		var refused *statusError
		if errors.As(err, &refused) {
			return "", 0, fmt.Errorf("%w: role %s at %s: %s", ErrLoginRefused, k.role, k.address+"/v1/"+path, refused.describe(loginHint(refused.status)))
		}
		return "", 0, fmt.Errorf("vault: logging in as role %s/%s at %s: %w", k.authMount, k.role, k.address, err)
	}
	if answer.Auth == nil || answer.Auth.ClientToken == "" {
		return "", 0, fmt.Errorf("%w: the login as role %s/%s returned no client token", ErrUnexpectedAnswer, k.authMount, k.role)
	}
	if answer.Auth.LeaseDuration < 0 {
		return "", 0, fmt.Errorf("%w: the login as role %s/%s returned a negative lease", ErrUnexpectedAnswer, k.authMount, k.role)
	}
	return answer.Auth.ClientToken, time.Duration(answer.Auth.LeaseDuration) * time.Second, nil
}

// readTokenFile reads the service account token, at most maxTokenFileBytes.
// No error it returns holds the token.
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("reading the service account token: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("reading the service account token %s: %w", path, err)
	}
	if len(data) > maxTokenFileBytes {
		return "", fmt.Errorf("the service account token %s is larger than %d bytes", path, maxTokenFileBytes)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("the service account token %s is empty", path)
	}
	return token, nil
}

// call POSTs body to path under Address/v1/, with token as X-Vault-Token when
// it is not empty, and decodes a 200 answer into out. Any other status is a
// *statusError holding Vault's error messages.
func (k *Key) call(ctx context.Context, path, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.address+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("reading the answer: %w", err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("%w: the answer is larger than %d bytes", ErrUnexpectedAnswer, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return &statusError{status: resp.StatusCode, message: vaultMessage(data)}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: decoding the answer: %w", ErrUnexpectedAnswer, err)
	}
	return nil
}

// statusError is an answer from Vault with a status other than 200. It
// carries Vault's own messages, never the request.
type statusError struct {
	status  int
	message string
}

func (e *statusError) Error() string { return e.describe("") }

// describe words the refusal as one line: the status, Vault's messages and,
// when there is one, what usually causes it.
func (e *statusError) describe(hint string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d", e.status)
	if e.message != "" {
		fmt.Fprintf(&b, ": %s", e.message)
	}
	if hint != "" {
		fmt.Fprintf(&b, " (%s)", hint)
	}
	return b.String()
}

// vaultMessage extracts Vault's error messages, {"errors": [...]}, on one
// line and capped at maxVaultMessageLen.
func vaultMessage(body []byte) string {
	var answer struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	msg := strings.Join(strings.Fields(strings.Join(answer.Errors, "; ")), " ")
	if len(msg) > maxVaultMessageLen {
		msg = strings.ToValidUTF8(msg[:maxVaultMessageLen], "") + "..."
	}
	return msg
}

func loginHint(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "the role does not exist, or the token file is not a service account token"
	case http.StatusForbidden:
		return "the role does not bind this pod's service account and namespace, or the token's audience is not the one the role expects"
	case http.StatusNotFound:
		return "no Kubernetes auth method is mounted at this path"
	}
	return commonHint(status)
}

func signHint(status int, path string) string {
	switch status {
	case http.StatusBadRequest:
		return "the key does not exist or cannot sign RS256: it must be an RSA key"
	case http.StatusForbidden:
		return "the token's policy does not allow update on " + path + ", or the token has expired or was revoked"
	case http.StatusNotFound:
		return "no Transit engine is mounted at this path"
	}
	return commonHint(status)
}

func commonHint(status int) string {
	switch {
	case status == http.StatusTooManyRequests:
		return "Vault is rate-limiting this client"
	case status == http.StatusServiceUnavailable:
		return "Vault is sealed or not ready"
	case status >= 300 && status < 400:
		return "Vault redirected the request, which is never followed: set Address to the node that answers"
	}
	return ""
}

// decodeSignature decodes Transit's vault:v<version>:<base64> signature.
func decodeSignature(s string) ([]byte, error) {
	rest, ok := strings.CutPrefix(s, "vault:v")
	if !ok {
		return nil, errors.New("the signature does not start with vault:v")
	}
	version, encoded, ok := strings.Cut(rest, ":")
	if !ok || version == "" || strings.Trim(version, "0123456789") != "" {
		return nil, errors.New("the signature has no key version")
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("the signature is not base64: %w", err)
	}
	if len(sig) == 0 {
		return nil, errors.New("the signature is empty")
	}
	return sig, nil
}
