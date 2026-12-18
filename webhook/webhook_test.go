package webhook_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // signs the SHA-1 deliveries the verifier must refuse
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/depthmark/go-ghkit/webhook"
)

const (
	currentSecret = "current-webhook-secret"
	nextSecret    = "next-webhook-secret"
	testCap       = 1 << 10
	testEvent     = "workflow_job"
	testID        = "72d3162e-cc78-11e3-81ab-4c9367dc0958"
)

// testPayload has bytes a re-encoding would change: spacing, a non-ASCII
// character and a final newline.
var testPayload = []byte("{\"action\": \"completed\",  \"name\":\"caf\u00e9\"}\n")

var refusals = []error{webhook.ErrContentType, webhook.ErrSignature, webhook.ErrTooLarge, webhook.ErrMalformed}

func mac(newHash func() hash.Hash, secret string, body []byte) string {
	h := hmac.New(newHash, []byte(secret))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func sign(secret string, body []byte) string { return "sha256=" + mac(sha256.New, secret, body) }

// delivery returns the request GitHub sends for body, signed with secret.
func delivery(body []byte, secret string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", testEvent)
	r.Header.Set("X-GitHub-Delivery", testID)
	r.Header.Set("X-Hub-Signature-256", sign(secret, body))
	return r
}

func newVerifier(t *testing.T) *webhook.Verifier {
	t.Helper()
	v, err := webhook.NewVerifier(testCap, []byte(currentSecret), []byte(nextSecret))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestVerify_AcceptsTheCurrentAndTheNextSecret(t *testing.T) {
	atCap := bytes.Repeat([]byte("a"), testCap)
	tests := []struct {
		name       string
		secret     string
		payload    []byte
		wantSecret webhook.Secret
	}{
		{name: "current secret", secret: currentSecret, payload: testPayload, wantSecret: webhook.SecretCurrent},
		{name: "next secret", secret: nextSecret, payload: testPayload, wantSecret: webhook.SecretNext},
		{name: "body at the cap", secret: currentSecret, payload: atCap, wantSecret: webhook.SecretCurrent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := newVerifier(t).Verify(delivery(tt.payload, tt.secret))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if d.Event != testEvent || d.ID != testID {
				t.Errorf("got event %q, ID %q, want %q, %q", d.Event, d.ID, testEvent, testID)
			}
			if !bytes.Equal(d.Payload, tt.payload) {
				t.Errorf("got payload %q, want %q", d.Payload, tt.payload)
			}
			if d.Secret != tt.wantSecret {
				t.Errorf("got secret %v, want %v", d.Secret, tt.wantSecret)
			}
		})
	}
}

func TestVerify_ReportsTheSecretThatSigned(t *testing.T) {
	tests := []struct {
		name     string
		secrets  []string
		signedBy string
		want     webhook.Secret
	}{
		{name: "one secret", secrets: []string{currentSecret}, signedBy: currentSecret, want: webhook.SecretCurrent},
		{name: "current of two", secrets: []string{currentSecret, nextSecret}, signedBy: currentSecret, want: webhook.SecretCurrent},
		{name: "next of two", secrets: []string{currentSecret, nextSecret}, signedBy: nextSecret, want: webhook.SecretNext},
		{name: "the same secret twice", secrets: []string{currentSecret, currentSecret}, signedBy: currentSecret, want: webhook.SecretCurrent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var secrets [][]byte
			for _, s := range tt.secrets {
				secrets = append(secrets, []byte(s))
			}
			v, err := webhook.NewVerifier(testCap, secrets...)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			d, err := v.Verify(delivery(testPayload, tt.signedBy))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if d.Secret != tt.want {
				t.Errorf("got secret %v, want %v", d.Secret, tt.want)
			}
		})
	}
}

func TestSecret_String(t *testing.T) {
	for secret, want := range map[webhook.Secret]string{
		webhook.SecretCurrent: "current",
		webhook.SecretNext:    "next",
		webhook.Secret(7):     "Secret(7)",
	} {
		if got := secret.String(); got != want {
			t.Errorf("Secret(%d).String() = %q, want %q", int(secret), got, want)
		}
	}
}

func TestVerify_Refused(t *testing.T) {
	tests := []struct {
		name      string
		change    func(r *http.Request)
		want      error
		readsBody bool // only a signature that matches no secret needs the body
	}{
		{name: "no X-Hub-Signature-256", want: webhook.ErrSignature,
			change: func(r *http.Request) { r.Header.Del("X-Hub-Signature-256") }},
		{name: "empty X-Hub-Signature-256", want: webhook.ErrSignature,
			change: func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", "") }},
		{name: "no prefix", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Set("X-Hub-Signature-256", mac(sha256.New, currentSecret, testPayload))
			}},
		{name: "upper-case prefix", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Set("X-Hub-Signature-256", "SHA256="+mac(sha256.New, currentSecret, testPayload))
			}},
		{name: "not hex", want: webhook.ErrSignature,
			change: func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("zz", 32)) }},
		{name: "one hex digit short", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Set("X-Hub-Signature-256", sign(currentSecret, testPayload)[:len("sha256=")+63])
			}},
		{name: "sha1= prefix", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Set("X-Hub-Signature-256", "sha1="+mac(sha1.New, currentSecret, testPayload))
			}},
		{name: "sha512= prefix", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Set("X-Hub-Signature-256", "sha512="+mac(sha512.New, currentSecret, testPayload))
			}},
		{name: "X-Hub-Signature alone", want: webhook.ErrSignature,
			change: func(r *http.Request) {
				r.Header.Del("X-Hub-Signature-256")
				r.Header.Set("X-Hub-Signature", "sha1="+mac(sha1.New, currentSecret, testPayload))
			}},
		{name: "X-Hub-Signature-256 twice", want: webhook.ErrSignature,
			change: func(r *http.Request) { r.Header.Add("X-Hub-Signature-256", sign(currentSecret, testPayload)) }},
		{name: "another secret", want: webhook.ErrSignature, readsBody: true,
			change: func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", sign("another-secret", testPayload)) }},
		{name: "another payload", want: webhook.ErrSignature, readsBody: true,
			change: func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", sign(currentSecret, []byte("{}"))) }},
		{name: "form-encoded", want: webhook.ErrContentType,
			change: func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }},
		{name: "no Content-Type", want: webhook.ErrContentType,
			change: func(r *http.Request) { r.Header.Del("Content-Type") }},
		{name: "unparsable Content-Type", want: webhook.ErrContentType,
			change: func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset") }},
		{name: "no event", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Del("X-GitHub-Event") }},
		{name: "upper-case event", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Set("X-GitHub-Event", "Workflow_Job") }},
		{name: "event with a line break", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Set("X-GitHub-Event", "workflow_job\nX-Forged: 1") }},
		{name: "event over 64 characters", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Set("X-GitHub-Event", strings.Repeat("a", 65)) }},
		{name: "event twice", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Add("X-GitHub-Event", "push") }},
		{name: "no delivery ID", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Del("X-GitHub-Delivery") }},
		{name: "delivery ID with a slash", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Set("X-GitHub-Delivery", "72d3162e/../cc78") }},
		{name: "delivery ID over 64 characters", want: webhook.ErrMalformed,
			change: func(r *http.Request) { r.Header.Set("X-GitHub-Delivery", strings.Repeat("a", 65)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := delivery(testPayload, currentSecret)
			body := &countingReader{r: r.Body}
			r.Body = io.NopCloser(body)
			tt.change(r)
			d, err := newVerifier(t).Verify(r)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got error %v, want %v", err, tt.want)
			}
			for _, other := range refusals {
				if other != tt.want && errors.Is(err, other) {
					t.Errorf("error %v also wraps %v", err, other)
				}
			}
			if d.Event != "" || d.ID != "" || d.Payload != nil {
				t.Errorf("got %+v with the error, want no delivery", d)
			}
			if !tt.readsBody && body.n != 0 {
				t.Errorf("read %d body bytes before refusing the headers, want 0", body.n)
			}
		})
	}
}

func TestVerify_BodyOverTheCapIsTooLarge(t *testing.T) {
	over := bytes.Repeat([]byte("a"), testCap+1)
	tests := []struct {
		name          string
		secret        string
		contentLength int64 // -1 when the length is unknown, as with chunked encoding
		maxRead       int
	}{
		{name: "known length, right signature", secret: currentSecret, contentLength: testCap + 1, maxRead: 0},
		{name: "unknown length, right signature", secret: currentSecret, contentLength: -1, maxRead: testCap + 1},
		{name: "unknown length, wrong signature", secret: "another-secret", contentLength: -1, maxRead: testCap + 1},
		{name: "understated length", secret: currentSecret, contentLength: testCap, maxRead: testCap + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &countingReader{r: bytes.NewReader(over)}
			r := delivery(over, tt.secret)
			r.Body = io.NopCloser(body)
			r.ContentLength = tt.contentLength

			d, err := newVerifier(t).Verify(r)
			if !errors.Is(err, webhook.ErrTooLarge) || errors.Is(err, webhook.ErrSignature) {
				t.Fatalf("got error %v, want only %v", err, webhook.ErrTooLarge)
			}
			if d.Payload != nil {
				t.Errorf("got %d payload bytes, want none", len(d.Payload))
			}
			if body.n > tt.maxRead {
				t.Errorf("read %d bytes, want at most %d", body.n, tt.maxRead)
			}
		})
	}
}

// failingReader fails as a client that hangs up does.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestVerify_UnreadableBodyIsMalformed(t *testing.T) {
	r := delivery(testPayload, currentSecret)
	r.Body = io.NopCloser(failingReader{})

	_, err := newVerifier(t).Verify(r)
	if !errors.Is(err, webhook.ErrMalformed) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got error %v, want %v wrapping %v", err, webhook.ErrMalformed, io.ErrUnexpectedEOF)
	}
}

func TestNewVerifier_Refused(t *testing.T) {
	secret := []byte(currentSecret)
	tests := []struct {
		name    string
		cap     int64
		secrets [][]byte
	}{
		{name: "no secret", cap: testCap},
		{name: "nil secret", cap: testCap, secrets: [][]byte{nil}},
		{name: "empty secret", cap: testCap, secrets: [][]byte{{}}},
		{name: "empty next secret", cap: testCap, secrets: [][]byte{secret, {}}},
		{name: "three secrets", cap: testCap, secrets: [][]byte{secret, secret, secret}},
		{name: "cap of zero", cap: 0, secrets: [][]byte{secret}},
		{name: "negative cap", cap: -1, secrets: [][]byte{secret}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := webhook.NewVerifier(tt.cap, tt.secrets...)
			if !errors.Is(err, webhook.ErrInvalidConfig) {
				t.Fatalf("got error %v, want %v", err, webhook.ErrInvalidConfig)
			}
			if v != nil {
				t.Errorf("got a Verifier with the error, want nil")
			}
		})
	}
}

func TestNewVerifier_CopiesTheSecrets(t *testing.T) {
	secret := []byte(currentSecret)
	v, err := webhook.NewVerifier(testCap, secret)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	clear(secret)

	if _, err := v.Verify(delivery(testPayload, currentSecret)); err != nil {
		t.Fatalf("Verify after the caller cleared its secret: %v", err)
	}
}

func TestVerifier_PrintsNoSecret(t *testing.T) {
	v := newVerifier(t)
	var printed strings.Builder
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
		fmt.Fprintf(&printed, format+"\n", v)
		fmt.Fprintf(&printed, format+"\n", *v)
	}
	r := delivery(testPayload, "another-secret")
	if _, err := v.Verify(r); err != nil {
		fmt.Fprintf(&printed, "%v\n", err)
	}
	// A verified delivery names its secret, never its value or the MAC.
	for _, secret := range []string{currentSecret, nextSecret} {
		d, err := v.Verify(delivery(testPayload, secret))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&printed, format+"\n", d)
			fmt.Fprintf(&printed, format+"\n", d.Secret)
		}
	}

	for _, secret := range []string{
		currentSecret, nextSecret, hex.EncodeToString([]byte(currentSecret)),
		mac(sha256.New, currentSecret, testPayload), mac(sha256.New, nextSecret, testPayload),
	} {
		if strings.Contains(printed.String(), secret) {
			t.Errorf("printed output contains %q:\n%s", secret, printed.String())
		}
	}
}

func TestVerify_ConcurrentDeliveries(t *testing.T) {
	v := newVerifier(t)
	var wg sync.WaitGroup
	for i := range 50 {
		secret := currentSecret
		if i%2 == 1 {
			secret = nextSecret
		}
		r := delivery(testPayload, secret)
		wg.Go(func() {
			if _, err := v.Verify(r); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
	wg.Wait()
}
