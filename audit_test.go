package ghkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// syncBuffer is a bytes.Buffer a logger may write from the exchange's
// goroutine while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newAuditLogger logs JSON lines without their time to the buffer it
// returns.
func newAuditLogger() (*slog.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	dropTime := func(groups []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey && len(groups) == 0 {
			return slog.Attr{}
		}
		return a
	}
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{ReplaceAttr: dropTime})), buf
}

// auditLines parses each JSON line of out.
func auditLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for line := range strings.Lines(out) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("parsing the audit line %q: %v", line, err)
		}
		lines = append(lines, fields)
	}
	return lines
}

func TestAuditTrace_LogsEachEventOnce(t *testing.T) {
	wider := func(gh *fakeGitHub) {
		gh.grant = func(tokenBody) grantJSON {
			return grantJSON{Permissions: map[string]string{"contents": "write"}, RepositorySelection: "all"}
		}
	}
	tokenThenRevoke := func(t *testing.T, app *App) {
		tok, err := app.InstallationToken(context.Background(), 42, readContents())
		if err != nil {
			t.Fatalf("InstallationToken: %v", err)
		}
		_ = app.Revoke(context.Background(), tok)
	}
	tokenTwice := func(_ *testing.T, app *App) {
		_, _ = app.InstallationToken(context.Background(), 42, readContents())
		_, _ = app.InstallationToken(context.Background(), 42, readContents())
	}
	tokenOnce := func(_ *testing.T, app *App) {
		_, _ = app.InstallationToken(context.Background(), 42, readContents())
	}

	// Each line is "level msg", then the revocation's reason, if any.
	tests := []struct {
		name   string
		setup  func(*fakeGitHub)
		signer Signer
		run    func(*testing.T, *App)
		want   []string
	}{
		{name: "a token created, then served from the cache", run: tokenTwice, want: []string{"INFO installation token created"}},
		{name: "a wider grant", setup: wider, run: tokenOnce, want: []string{
			"WARN installation token refused",
			"INFO installation token revoked refused",
		}},
		{name: "a wider grant GitHub will not revoke", run: tokenOnce, setup: func(gh *fakeGitHub) {
			wider(gh)
			gh.revokeStatus = http.StatusInternalServerError
		}, want: []string{
			"WARN installation token refused",
			"WARN installation token revocation failed refused",
		}},
		{name: "a grant that does not decode", run: tokenOnce, setup: func(gh *fakeGitHub) {
			gh.rawGrant = `{"token":"ghs_fake1","expires_at":"2026-11-30T13:00:00Z","permissions":{"contents":{"level":"read"}}}`
		}, want: []string{
			"WARN installation token refused",
			"INFO installation token revoked refused",
		}},
		{name: "an answer cut short", run: tokenOnce, setup: func(gh *fakeGitHub) { gh.rawGrant = `{"token":"ghs_fake1",` }, want: []string{
			"WARN installation token request failed",
		}},
		{name: "GitHub refuses the request", run: tokenOnce, setup: func(gh *fakeGitHub) { gh.tokenStatus = http.StatusForbidden }, want: []string{
			"WARN installation token request failed",
		}},
		{name: "the key cannot sign", run: tokenOnce, signer: &countingSigner{err: errors.New("vault unreachable")}, want: []string{
			"WARN installation token request failed",
		}},
		{name: "a token revoked", run: tokenThenRevoke, want: []string{
			"INFO installation token created",
			"INFO installation token revoked requested",
		}},
		{name: "a revocation GitHub refuses", run: tokenThenRevoke, setup: func(gh *fakeGitHub) { gh.revokeStatus = http.StatusInternalServerError }, want: []string{
			"INFO installation token created",
			"WARN installation token revocation failed requested",
		}},
	}
	keyPEM := testKeyPEM(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			if tt.setup != nil {
				tt.setup(gh)
			}
			signer := tt.signer
			if signer == nil {
				signer = testSigner(t)
			}
			logger, out := newAuditLogger()
			app, _ := newTestApp(t, gh.URL, signer, WithTrace(AuditTrace(logger)))
			tt.run(t, app)

			var got []string
			for _, line := range auditLines(t, out.String()) {
				event := line["level"].(string) + " " + line["msg"].(string)
				if reason, ok := line["reason"].(string); ok {
					event += " " + reason
				}
				got = append(got, event)

				// A line with an error says it; a line about a token GitHub
				// returned names it by its hash.
				_, hasErr := line["error"]
				if wantErr := line["level"] == "WARN"; hasErr != wantErr {
					t.Errorf("%s: error %v, want one: %t", event, line["error"], wantErr)
				}
				hashed, hasHash := line["hashed_token"]
				if wantHash := !strings.HasSuffix(event, "request failed"); hasHash != wantHash || (hasHash && hashed != hashToken("ghs_fake1")) {
					t.Errorf("%s: hashed_token %v, want the hash of ghs_fake1: %t", event, hashed, wantHash)
				}
				if line["installation_id"] != float64(42) {
					t.Errorf("%s: installation_id %v, want 42", event, line["installation_id"])
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("audit lines\n%s\nwant %q", out, tt.want)
			}

			// The fake echoes each request's credential into its refusals.
			text := out.String()
			for _, probe := range []string{"ghs_", "eyJ", "PRIVATE KEY", "-----BEGIN", strings.Split(string(keyPEM), "\n")[1][:16]} {
				if strings.Contains(text, probe) {
					t.Fatalf("an audit line holds %q:\n%s", probe, text)
				}
			}
		})
	}
}

func TestAuditTrace_CreatedLineNamesWhatWasAskedAndGranted(t *testing.T) {
	tests := []struct {
		name string
		req  TokenRequest
		want string
	}{
		{
			name: "by ID",
			req:  TokenRequest{Permissions: map[string]string{"contents": "read"}, RepositoryIDs: []int64{9, 7}},
			want: `{"level":"INFO","msg":"installation token created","installation_id":42,"hashed_token":"` + hashToken("ghs_fake1") + `",` +
				`"permissions":{"contents":"read"},"repository_ids":[7,9],` +
				`"granted_permissions":{"contents":"read","metadata":"read"},"repository_selection":"selected",` +
				`"granted_repositories":["repo7","repo9"],"granted_repository_ids":[7,9],"expires_at":"2026-11-30T13:00:00Z"}`,
		},
		{
			name: "by name",
			req:  TokenRequest{Permissions: map[string]string{"contents": "read"}, Repositories: []string{"go-ghkit"}},
			want: `{"level":"INFO","msg":"installation token created","installation_id":42,"hashed_token":"` + hashToken("ghs_fake1") + `",` +
				`"permissions":{"contents":"read"},"repositories":["go-ghkit"],` +
				`"granted_permissions":{"contents":"read","metadata":"read"},"repository_selection":"selected",` +
				`"granted_repositories":["go-ghkit"],"granted_repository_ids":[0],"expires_at":"2026-11-30T13:00:00Z"}`,
		},
		{
			name: "every repository",
			req:  readContents(),
			want: `{"level":"INFO","msg":"installation token created","installation_id":42,"hashed_token":"` + hashToken("ghs_fake1") + `",` +
				`"permissions":{"contents":"read"},` +
				`"granted_permissions":{"contents":"read","metadata":"read"},"repository_selection":"all",` +
				`"expires_at":"2026-11-30T13:00:00Z"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			logger, out := newAuditLogger()
			app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(AuditTrace(logger)))
			if _, err := app.InstallationToken(context.Background(), 42, tt.req); err != nil {
				t.Fatalf("InstallationToken: %v", err)
			}
			if got := strings.TrimSuffix(out.String(), "\n"); got != tt.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// contextHandler records the span each log record's context carries.
type contextHandler struct {
	mu    sync.Mutex
	spans []any // guarded by mu
}

func (h *contextHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *contextHandler) Handle(ctx context.Context, _ slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.spans = append(h.spans, ctx.Value(spanKey{}))
	return nil
}

func (h *contextHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *contextHandler) WithGroup(string) slog.Handler      { return h }

func TestAuditTrace_LogsOnTheHooksContext(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.grant = func(body tokenBody) grantJSON {
		if body.Permissions["contents"] == "write" {
			return grantJSON{Permissions: map[string]string{"contents": "admin"}, RepositorySelection: "all"}
		}
		return grantJSON{Permissions: body.Permissions, RepositorySelection: "all"}
	}
	handler := &contextHandler{}
	trace := AuditTrace(slog.New(handler))
	// The service sets its own hooks beside the audit's.
	trace.TokenStart = func(ctx context.Context, _ TokenScope) context.Context {
		return context.WithValue(ctx, spanKey{}, "token span")
	}
	trace.RevokeStart = func(ctx context.Context) context.Context {
		return context.WithValue(ctx, spanKey{}, "revoke span")
	}
	app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(trace))

	tok, err := app.InstallationToken(context.Background(), 42, readContents())
	if err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	_ = app.Revoke(context.Background(), tok)
	_, _ = app.InstallationToken(context.Background(), 42, TokenRequest{Permissions: map[string]string{"contents": "write"}})

	handler.mu.Lock()
	defer handler.mu.Unlock()
	// Created, revoked, then refused and revoked.
	want := []any{"token span", "revoke span", "token span", "revoke span"}
	if !slices.Equal(handler.spans, want) {
		t.Fatalf("audit lines logged on spans %v, want %v", handler.spans, want)
	}
}

func TestAuditTrace_NilLoggerIsTheDefault(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	logger, out := newAuditLogger()
	slog.SetDefault(logger)

	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, testSigner(t), WithTrace(AuditTrace(nil)))
	if _, err := app.InstallationToken(context.Background(), 42, readContents()); err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	if !strings.Contains(out.String(), `"msg":"installation token created"`) {
		t.Fatalf("the default logger got %q, want the created line", out)
	}
}
