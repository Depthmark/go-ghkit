package webhook_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"

	"github.com/depthmark/go-ghkit/webhook"
)

// readSecrets stands in for reading the current and the next secret from
// the files a service is given.
func readSecrets() (current, next []byte) {
	return []byte("current-webhook-secret"), []byte("next-webhook-secret")
}

// deliveryFromGitHub returns a request as GitHub sends it, signed with the
// next secret.
func deliveryFromGitHub() *http.Request {
	payload := []byte(`{"action":"completed","workflow_job":{"id":1}}`)
	mac := hmac.New(sha256.New, []byte("next-webhook-secret"))
	mac.Write(payload)
	r := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", "workflow_job")
	r.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	return r
}

func Example() {
	current, next := readSecrets()
	// Name the cap: a workflow_job delivery is a few KB, a push can be MBs.
	verifier, err := webhook.NewVerifier(1<<20, current, next)
	if err != nil {
		log.Fatal(err)
	}

	d, err := verifier.Verify(deliveryFromGitHub())
	switch {
	case errors.Is(err, webhook.ErrSignature):
		fmt.Println(http.StatusUnauthorized)
	case errors.Is(err, webhook.ErrTooLarge):
		fmt.Println(http.StatusRequestEntityTooLarge)
	case errors.Is(err, webhook.ErrContentType):
		fmt.Println(http.StatusUnsupportedMediaType)
	case err != nil:
		fmt.Println(http.StatusBadRequest)
	default:
		// Parse it with go-github: github.ParseWebHook(d.Event, d.Payload).
		// Count d.Secret: a rotation is done when only "next" arrives.
		fmt.Println(d.Event, d.ID, d.Secret)
	}
	// Output: workflow_job 72d3162e-cc78-11e3-81ab-4c9367dc0958 next
}

func ExampleHandler() {
	current, next := readSecrets()
	verifier, err := webhook.NewVerifier(1<<20, current, next)
	if err != nil {
		log.Fatal(err)
	}
	handler, err := webhook.NewHandler(verifier,
		func(w http.ResponseWriter, r *http.Request, d webhook.Delivery) {
			// Queue d, then answer within GitHub's 10 seconds.
			w.WriteHeader(http.StatusAccepted)
		},
		func(w http.ResponseWriter, r *http.Request, status int, err error) {
			// Log the reason; send the client a stable code only.
			slog.WarnContext(r.Context(), "webhook refused", "status", status, "err", err)
			http.Error(w, http.StatusText(status), status)
		})
	if err != nil {
		log.Fatal(err)
	}
	// Mount it without a method, so it answers a GET with its own 405.
	mux := http.NewServeMux()
	mux.Handle("/webhook", handler)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, deliveryFromGitHub())
	fmt.Println(w.Code)
	// Output: 202
}
