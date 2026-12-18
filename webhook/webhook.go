// Package webhook verifies a GitHub webhook delivery before a service reads
// it. It fills a gap in go-github, whose ValidatePayload takes the hash from
// the header it checks, falls back to HMAC-SHA1 under X-Hub-Signature, skips
// the check when the secret is empty, and reads an unbounded body.
//
// A Verifier accepts X-Hub-Signature-256 only, against the current secret
// and, during a rotation, the next one, over a body capped at a size the
// service names, and says which secret signed each delivery. It cannot be
// built without a secret.
//
// The package imports the standard library only.
package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
	// maxSecrets is the current secret and the next one: GitHub signs with
	// one secret at a time, so a rotation needs both until it switches.
	maxSecrets = 2

	// signaturePrefix names HMAC-SHA256, the only algorithm accepted.
	signaturePrefix = "sha256="

	// maxQuoted caps a header value an error repeats, so a long one
	// cannot flood the log that records the error.
	maxQuoted = 64
)

var (
	// eventPattern allows GitHub's event names, such as workflow_job and
	// projects_v2_item.
	eventPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

	// deliveryPattern allows the delivery ID. GitHub documents it as a
	// GUID without fixing its layout, so the pattern allows letters,
	// digits and hyphens rather than one UUID format.
	deliveryPattern = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)
)

var (
	// ErrInvalidConfig marks a value NewVerifier refuses.
	ErrInvalidConfig = errors.New("invalid webhook configuration")

	// ErrContentType marks a delivery whose Content-Type is not
	// application/json, as when the webhook is set to send form-encoded
	// payloads. Answer 415.
	ErrContentType = errors.New("unsupported webhook Content-Type")

	// ErrSignature marks a delivery without an X-Hub-Signature-256 that
	// one of the secrets made: missing, malformed, another algorithm, or
	// another secret. Answer 401.
	ErrSignature = errors.New("webhook signature refused")

	// ErrTooLarge marks a body over the cap, whatever its signature, so an
	// oversize delivery is never mistaken for a forged one. Answer 413.
	ErrTooLarge = errors.New("webhook body over the cap")

	// ErrMalformed marks an event name or a delivery ID outside its
	// pattern, or a body that could not be read. Answer 400.
	ErrMalformed = errors.New("malformed webhook delivery")
)

// Secret names the secret that signed a delivery, never its value.
type Secret int

const (
	// SecretCurrent is the first secret given to NewVerifier.
	SecretCurrent Secret = iota
	// SecretNext is the second secret, given during a rotation.
	SecretNext
)

// String returns "current" or "next".
func (s Secret) String() string {
	switch s {
	case SecretCurrent:
		return "current"
	case SecretNext:
		return "next"
	}
	return "Secret(" + strconv.Itoa(int(s)) + ")"
}

// Delivery is a webhook delivery that one of the secrets signed.
//
// GitHub signs the payload, not the headers: a payload replayed under
// another event name still verifies, so check the fields you act on.
type Delivery struct {
	// Event is the X-GitHub-Event header, such as "workflow_job".
	Event string
	// ID is the X-GitHub-Delivery header, the same for each redelivery.
	ID string
	// Payload is the body byte for byte, as signed.
	Payload []byte
	// Secret is the secret that signed the payload: SecretCurrent, or
	// SecretNext once GitHub signs with the next secret. A rotation is
	// finished when deliveries report SecretNext only; the next secret then
	// becomes the current one.
	Secret Secret
}

// Verifier checks webhook deliveries against one or two secrets. Build it
// once at startup and share it: it is safe for concurrent use.
type Verifier struct {
	// newMACs holds one keyed HMAC-SHA256 constructor per secret: a
	// closure keeps the secret out of anything that prints the Verifier.
	newMACs      []func() hash.Hash
	maxBodyBytes int64
}

// NewVerifier returns a Verifier that reads at most maxBodyBytes of a body
// and accepts a signature made with any of secrets: the current secret,
// then the next one during a rotation. It copies the secrets. It refuses a
// cap under 1 byte, no secret, an empty secret and more than two secrets
// with ErrInvalidConfig.
func NewVerifier(maxBodyBytes int64, secrets ...[]byte) (*Verifier, error) {
	if maxBodyBytes < 1 {
		return nil, fmt.Errorf("%w: the body cap must be at least 1 byte (got %d)", ErrInvalidConfig, maxBodyBytes)
	}
	if len(secrets) == 0 || len(secrets) > maxSecrets {
		return nil, fmt.Errorf("%w: give the current secret and at most one next secret (got %d secrets)",
			ErrInvalidConfig, len(secrets))
	}
	v := &Verifier{maxBodyBytes: maxBodyBytes}
	for i, secret := range secrets {
		if len(secret) == 0 {
			return nil, fmt.Errorf("%w: secret %d is empty", ErrInvalidConfig, i+1)
		}
		key := bytes.Clone(secret)
		v.newMACs = append(v.newMACs, func() hash.Hash { return hmac.New(sha256.New, key) })
	}
	return v, nil
}

// Verify returns the delivery r carries, and the secret that signed it,
// when its X-Hub-Signature-256 was made with one of the secrets. It checks
// the headers before it reads the body, and reads at most the cap plus one
// byte. On a refusal it returns no payload and an error wrapping
// ErrContentType, ErrSignature, ErrTooLarge or ErrMalformed.
func (v *Verifier) Verify(r *http.Request) (Delivery, error) {
	if err := checkContentType(r.Header); err != nil {
		return Delivery{}, err
	}
	want, err := signature(r.Header)
	if err != nil {
		return Delivery{}, err
	}
	event, err := header(r.Header, "X-GitHub-Event", eventPattern)
	if err != nil {
		return Delivery{}, err
	}
	id, err := header(r.Header, "X-GitHub-Delivery", deliveryPattern)
	if err != nil {
		return Delivery{}, err
	}
	payload, err := v.readBody(r)
	if err != nil {
		return Delivery{}, err
	}
	secret, ok := v.signed(payload, want)
	if !ok {
		return Delivery{}, fmt.Errorf("%w: no secret made this signature", ErrSignature)
	}
	return Delivery{Event: event, ID: id, Payload: payload, Secret: secret}, nil
}

func checkContentType(h http.Header) error {
	values := h.Values("Content-Type")
	if len(values) != 1 {
		return fmt.Errorf("%w: want one application/json (got %d values)", ErrContentType, len(values))
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("%w: want application/json (got %s)", ErrContentType, quote(values[0]))
	}
	return nil
}

// signature returns the MAC X-Hub-Signature-256 carries.
func signature(h http.Header) ([]byte, error) {
	values := h.Values("X-Hub-Signature-256")
	switch {
	case len(values) == 0 && len(h.Values("X-Hub-Signature")) > 0:
		return nil, fmt.Errorf("%w: only X-Hub-Signature, an HMAC-SHA1, is set", ErrSignature)
	case len(values) == 0:
		return nil, fmt.Errorf("%w: X-Hub-Signature-256 is missing", ErrSignature)
	case len(values) > 1:
		return nil, fmt.Errorf("%w: X-Hub-Signature-256 is set %d times", ErrSignature, len(values))
	}
	digits, ok := strings.CutPrefix(values[0], signaturePrefix)
	if !ok {
		// Repeat the algorithm only: the rest is a MAC of the payload.
		algorithm, _, _ := strings.Cut(values[0], "=")
		return nil, fmt.Errorf("%w: X-Hub-Signature-256 must start with %q (got %s)",
			ErrSignature, signaturePrefix, quote(algorithm))
	}
	mac, err := hex.DecodeString(digits)
	if err != nil || len(mac) != sha256.Size {
		return nil, fmt.Errorf("%w: X-Hub-Signature-256 must be %q and %d hex digits",
			ErrSignature, signaturePrefix, 2*sha256.Size)
	}
	return mac, nil
}

// header returns the one value of the header name, when it matches pattern.
func header(h http.Header, name string, pattern *regexp.Regexp) (string, error) {
	values := h.Values(name)
	if len(values) != 1 {
		return "", fmt.Errorf("%w: %s must be set once (got %d values)", ErrMalformed, name, len(values))
	}
	if !pattern.MatchString(values[0]) {
		return "", fmt.Errorf("%w: %s %s does not match %s", ErrMalformed, name, quote(values[0]), pattern)
	}
	return values[0], nil
}

// readBody reads r's body, refusing it as too large rather than truncating
// it: a truncated body would fail as a bad signature.
func (v *Verifier) readBody(r *http.Request) ([]byte, error) {
	if r.ContentLength > v.maxBodyBytes {
		return nil, fmt.Errorf("%w: Content-Length %d is over %d bytes", ErrTooLarge, r.ContentLength, v.maxBodyBytes)
	}
	if r.Body == nil {
		return []byte{}, nil
	}
	payload, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, v.maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, fmt.Errorf("%w: the body is over %d bytes", ErrTooLarge, v.maxBodyBytes)
		}
		return nil, fmt.Errorf("%w: reading the body: %w", ErrMalformed, err)
	}
	return payload, nil
}

// signed reports the first secret that made mac over payload, and whether
// one did. It checks every secret, so the time taken does not tell which
// one matched.
func (v *Verifier) signed(payload, mac []byte) (Secret, bool) {
	matched := -1
	for i, newMAC := range v.newMACs {
		h := newMAC()
		h.Write(payload)
		if hmac.Equal(h.Sum(nil), mac) && matched < 0 {
			matched = i
		}
	}
	return Secret(matched), matched >= 0
}

// quote returns s cut to maxQuoted bytes and quoted, for an error that
// repeats it: quoting escapes the line breaks a forged header could carry.
func quote(s string) string {
	if len(s) > maxQuoted {
		s = strings.ToValidUTF8(s[:maxQuoted], "") + "..."
	}
	return strconv.Quote(s)
}
