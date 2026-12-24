package ghkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNew_Refused(t *testing.T) {
	signer := testSigner(t)
	tests := []struct {
		name   string
		issuer Issuer
		signer Signer
		opts   []Option
	}{
		{name: "App ID 0", issuer: AppID(0), signer: signer},
		{name: "negative App ID", issuer: AppID(-1), signer: signer},
		{name: "empty client ID", issuer: ClientID(""), signer: signer},
		{name: "client ID with a space", issuer: ClientID("Iv23li abc"), signer: signer},
		{name: "client ID with a quote", issuer: ClientID(`Iv23li"abc`), signer: signer},
		{name: "client ID over 64 characters", issuer: ClientID(strings.Repeat("a", 65)), signer: signer},
		{name: "zero Issuer", issuer: Issuer{}, signer: signer},
		{name: "nil signer", issuer: AppID(1)},
		{name: "JWT lifetime 0", issuer: AppID(1), signer: signer, opts: []Option{WithJWTLifetime(0)}},
		{name: "negative JWT lifetime", issuer: AppID(1), signer: signer, opts: []Option{WithJWTLifetime(-time.Minute)}},
		{name: "JWT lifetime above 10 minutes", issuer: AppID(1), signer: signer, opts: []Option{WithJWTLifetime(10*time.Minute + time.Second)}},
		{name: "two Traces", issuer: AppID(1), signer: signer, opts: []Option{WithTrace(AuditTrace(nil)), WithTrace(&Trace{})}},
		{name: "a Trace, then a nil one", issuer: AppID(1), signer: signer, opts: []Option{WithTrace(AuditTrace(nil)), WithTrace(nil)}},
		{name: "http base URL off loopback", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("http://api.github.com")}},
		{name: "base URL with another scheme", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("ftp://api.github.com")}},
		{name: "base URL with a user", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("https://user:pass@api.github.com")}},
		{name: "base URL with a query", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("https://api.github.com?x=1")}},
		{name: "base URL with a fragment", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("https://api.github.com#x")}},
		{name: "base URL with no host", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("https:///api/v3")}},
		{name: "relative base URL", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("api.github.com")}},
		{name: "unparsable base URL", issuer: AppID(1), signer: signer, opts: []Option{WithBaseURL("https://api.github.com/%zz")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, err := New(tt.issuer, tt.signer, tt.opts...)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
			if app != nil {
				t.Fatal("New returned an App with its error")
			}
		})
	}
}

func TestNew_Accepted(t *testing.T) {
	signer := testSigner(t)
	tests := []struct {
		name        string
		issuer      Issuer
		opts        []Option
		wantIss     string
		wantBaseURL string
	}{
		{name: "defaults", issuer: AppID(12345), wantIss: "12345", wantBaseURL: DefaultBaseURL},
		{name: "new client ID", issuer: ClientID("Iv23liAbCdEf0123"), wantIss: "Iv23liAbCdEf0123", wantBaseURL: DefaultBaseURL},
		{name: "old client ID", issuer: ClientID("Iv1.0123456789abcdef"), wantIss: "Iv1.0123456789abcdef", wantBaseURL: DefaultBaseURL},
		{name: "GitHub Enterprise Server, trailing slash", issuer: AppID(1), opts: []Option{WithBaseURL("https://ghes.example.com/api/v3/")},
			wantIss: "1", wantBaseURL: "https://ghes.example.com/api/v3"},
		{name: "http on 127.0.0.1", issuer: AppID(1), opts: []Option{WithBaseURL("http://127.0.0.1:8080")},
			wantIss: "1", wantBaseURL: "http://127.0.0.1:8080"},
		{name: "http on localhost", issuer: AppID(1), opts: []Option{WithBaseURL("http://localhost")},
			wantIss: "1", wantBaseURL: "http://localhost"},
		{name: "http on ::1", issuer: AppID(1), opts: []Option{WithBaseURL("http://[::1]:80")},
			wantIss: "1", wantBaseURL: "http://[::1]:80"},
		{name: "JWT lifetime of 10 minutes", issuer: AppID(1), opts: []Option{WithJWTLifetime(10 * time.Minute)},
			wantIss: "1", wantBaseURL: DefaultBaseURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, err := New(tt.issuer, signer, tt.opts...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if app.iss != tt.wantIss {
				t.Errorf("iss = %q, want %q", app.iss, tt.wantIss)
			}
			if app.baseURL != tt.wantBaseURL {
				t.Errorf("base URL = %q, want %q", app.baseURL, tt.wantBaseURL)
			}
		})
	}
}

func TestNew_DefaultClientHasATimeout(t *testing.T) {
	app, err := New(AppID(1), testSigner(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if app.httpClient.Timeout != defaultHTTPTimeout {
		t.Fatalf("default client timeout = %s, want %s", app.httpClient.Timeout, defaultHTTPTimeout)
	}
}

func TestNew_CallersClientIsCopied(t *testing.T) {
	gh := newFakeGitHub(t)
	var sent atomic.Int32
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			sent.Add(1)
			return http.DefaultTransport.RoundTrip(r)
		}),
	}
	before := *client
	app, _ := newTestApp(t, gh.URL, testSigner(t), WithHTTPClient(client))

	if client.CheckRedirect != nil || client.Timeout != before.Timeout || client.Jar != before.Jar {
		t.Errorf("New changed the caller's client to %+v, want %+v", *client, before)
	}
	if app.httpClient.Timeout != client.Timeout {
		t.Errorf("the App's timeout = %s, want the caller's %s", app.httpClient.Timeout, client.Timeout)
	}
	if _, err := app.InstallationToken(context.Background(), 42, readContents()); err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if n := sent.Load(); n != 1 {
		t.Errorf("the caller's Transport sent %d requests, want 1", n)
	}
}

func TestApp_PrintingHidesTheCachedCredentials(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t))
	tok, err := app.InstallationToken(context.Background(), 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	jwt, ok := app.cachedJWT()
	if !ok || len(app.tokens) != 1 {
		t.Fatalf("cached JWT = %t, cached tokens = %d, want both cached", ok, len(app.tokens))
	}

	var text, jsonLog bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("started", "app", app)
	slog.New(slog.NewJSONHandler(&jsonLog, nil)).Info("started", "app", app)
	outputs := map[string]string{
		"slog text": text.String(),
		"slog JSON": jsonLog.String(),
	}
	want := "GitHub App 12345 at " + gh.URL
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		outputs[verb] = fmt.Sprintf(verb, app)
		if outputs[verb] != want {
			t.Errorf("Sprintf(%q) = %q, want %q", verb, outputs[verb], want)
		}
	}
	for name, out := range outputs {
		if strings.Contains(out, jwt) || strings.Contains(out, tok.Value) {
			t.Errorf("%s prints a cached credential: %s", name, out)
		}
	}
}

func TestAPIError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *APIError
		want string
	}{
		{name: "with a message", err: &APIError{Op: "doing it", StatusCode: 422, Message: "Bad"},
			want: `doing it: GitHub returned 422: "Bad"`},
		{name: "without a message", err: &APIError{Op: "doing it", StatusCode: 502},
			want: "doing it: GitHub returned 502"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
