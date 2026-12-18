package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestVerify_ComputesEverySecretsMAC proves Verify never stops at the first
// secret that matches, so the time it takes does not tell which one did.
func TestVerify_ComputesEverySecretsMAC(t *testing.T) {
	payload := []byte(`{"action":"completed"}`)
	tests := []struct {
		name     string
		signedBy string
		accepted bool
	}{
		{name: "current secret", signedBy: "current", accepted: true},
		{name: "next secret", signedBy: "next", accepted: true},
		{name: "another secret", signedBy: "another", accepted: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := NewVerifier(1<<10, []byte("current"), []byte("next"))
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			calls := make([]int, len(v.newMACs))
			for i, newMAC := range v.newMACs {
				v.newMACs[i] = func() hash.Hash {
					calls[i]++
					return newMAC()
				}
			}

			mac := hmac.New(sha256.New, []byte(tt.signedBy))
			mac.Write(payload)
			r := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-GitHub-Event", "workflow_job")
			r.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
			r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))

			_, err = v.Verify(r)
			if accepted := err == nil; accepted != tt.accepted {
				t.Fatalf("Verify accepted %v (err %v), want %v", accepted, err, tt.accepted)
			}
			for i, n := range calls {
				if n != 1 {
					t.Errorf("secret %d's MAC was computed %d times, want 1", i, n)
				}
			}
		})
	}
}
