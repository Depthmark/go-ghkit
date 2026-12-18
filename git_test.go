package ghkit

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const gitToken = "ghs_gittoken"

func contentsRead() TokenRequest {
	return TokenRequest{Permissions: map[string]string{"contents": "read"}}
}

func basicFor(token string) string {
	return base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
}

// plainGit runs git for a test's setup, outside Git and without the
// user's configuration.
func plainGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = []string{
		"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
	}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// gitRemote is a stand-in for github.com's git host: git http-backend
// behind a check of the token, as GitHub asks for it.
type gitRemote struct {
	URL  string // the host, such as http://127.0.0.1:1234
	repo string // depthmark/go-ghkit.git on it
	bare string // that repository on disk

	status int           // when set, every request gets it
	delay  time.Duration // when set, every request waits for it

	mu             sync.Mutex
	authorizations []string // guarded by mu
}

// newGitRemote serves depthmark/go-ghkit.git to token; each set changes
// the remote before it serves.
func newGitRemote(t *testing.T, token string, set ...func(*gitRemote)) *gitRemote {
	t.Helper()
	execPath := strings.TrimSpace(plainGit(t, "", "--exec-path"))
	root := t.TempDir()
	plainGit(t, root, "init", "-q", "-b", "main", "work")
	work := filepath.Join(root, "work")
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte("contents of "+name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plainGit(t, work, "add", ".")
	plainGit(t, work, "commit", "-q", "-m", "init")
	bare := filepath.Join(root, "srv", "depthmark", "go-ghkit.git")
	plainGit(t, root, "clone", "-q", "--bare", work, bare)
	plainGit(t, bare, "config", "uploadpack.allowFilter", "true")
	plainGit(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")

	backend := &cgi.Handler{
		Path:       filepath.Join(execPath, "git-http-backend"),
		Env:        []string{"GIT_PROJECT_ROOT=" + filepath.Join(root, "srv"), "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull},
		InheritEnv: []string{"PATH"},
	}
	r := &gitRemote{bare: bare}
	for _, f := range set {
		f(r)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.authorizations = append(r.authorizations, req.Header.Get("Authorization"))
		r.mu.Unlock()
		if r.delay > 0 {
			select {
			case <-time.After(r.delay):
			case <-req.Context().Done():
				return
			}
		}
		if r.status != 0 {
			w.WriteHeader(r.status)
			return
		}
		if moved, ok := strings.CutPrefix(req.URL.String(), "/moved"); ok {
			// As GitHub answers for a renamed repository.
			http.Redirect(w, req, moved, http.StatusMovedPermanently)
			return
		}
		if req.Header.Get("Authorization") != "Basic "+basicFor(token) {
			w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	r.repo = srv.URL + "/depthmark/go-ghkit.git"
	return r
}

func (r *gitRemote) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.authorizations...)
}

// newGitApp returns an App whose git host is remote, with gitToken cached
// for installation 42 and contents: read.
func newGitApp(t *testing.T, remote *gitRemote, opts ...Option) *App {
	t.Helper()
	app, _ := newTestApp(t, remote.URL+"/api/v3", testSigner(t), opts...)
	seedToken(t, app, contentsRead(), gitToken)
	return app
}

// cloneMirror makes a blobless bare clone of remote through Git.
func cloneMirror(t *testing.T, app *App, remote *gitRemote) string {
	t.Helper()
	dir := t.TempDir()
	err := app.Git(t.Context(), 42, contentsRead(), GitRequest{
		Dir:  dir,
		Args: []string{"clone", "-q", "--bare", "--filter=blob:none", remote.repo, "mirror.git"},
	})
	if err != nil {
		t.Fatalf("Git clone: %v", err)
	}
	return filepath.Join(dir, "mirror.git")
}

func TestGit_FetchesWithTheTokenInItsEnvironmentOnly(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	app := newGitApp(t, remote)
	var events bytes.Buffer
	app.gitTraceSeen = func(e []byte) { events.Write(e) }

	mirror := cloneMirror(t, app, remote)
	var out bytes.Buffer
	if err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: mirror, Args: []string{"fetch", "-q", "origin", "main"}, Stdout: &out}); err != nil {
		t.Fatalf("Git fetch: %v", err)
	}

	seen := remote.seen()
	if len(seen) == 0 {
		t.Fatal("the git host received no request")
	}
	for i, got := range seen {
		if got != "Basic "+basicFor(gitToken) {
			t.Fatalf("request %d carried Authorization %q, want the token as x-access-token Basic auth", i, got)
		}
	}
	secrets := []string{gitToken, basicFor(gitToken)}
	if !bytes.Contains(events.Bytes(), []byte(`"argv"`)) {
		t.Fatal("the trace2 events hold no argv to check")
	}
	for _, secret := range secrets {
		if bytes.Contains(events.Bytes(), []byte(secret)) {
			t.Errorf("a trace2 event, argv included, holds %q", secret)
		}
	}
	config := plainGit(t, mirror, "config", "--list", "--show-origin")
	err := filepath.WalkDir(mirror, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s holds %q", path, secret)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(config, secret) {
			t.Errorf("git config --list holds %q:\n%s", secret, config)
		}
	}
}

func TestGit_InheritsNoGitVariable(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	app := newGitApp(t, remote)
	// Inherited, either would break the clone or leak the token.
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "not-a-repository"))
	t.Setenv("GIT_CONFIG_PARAMETERS", "'http.followRedirects'='true'")
	cloneMirror(t, app, remote)
}

func TestGit_RunsNoHook(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	app := newGitApp(t, remote)
	mirror := cloneMirror(t, app, remote)
	// A hook would see the token in its environment.
	marker := filepath.Join(t.TempDir(), "hook-ran")
	hook := filepath.Join(mirror, "hooks", "reference-transaction")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nenv > "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	plainGit(t, mirror, "config", "core.hooksPath", filepath.Join(mirror, "hooks"))
	if err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: mirror, Args: []string{"fetch", "-q", "origin", "+main:refs/checks/default"}}); err != nil {
		t.Fatalf("Git fetch: %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the mirror's reference-transaction hook ran (stat: %v)", err)
	}
	// The same fetch outside Git runs it, so the test can fail.
	plainGit(t, mirror, "update-ref", "refs/checks/other", "refs/checks/default")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the hook does not run even outside Git, so this test proves nothing: %v", err)
	}
}

func TestGit_RefusesWhatTheTokenMustNotReach(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	other := newGitRemote(t, gitToken) // accepts the token, were it sent
	mover := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+strings.TrimPrefix(r.URL.String(), "/moved"), http.StatusFound)
	}))
	t.Cleanup(mover.Close)
	// The redirecting host is the App's git host, so it gets the token;
	// the redirect must not carry it on.
	movingApp, _ := newTestApp(t, mover.URL+"/api/v3", testSigner(t))
	seedToken(t, movingApp, contentsRead(), gitToken)

	tests := []struct {
		name string
		app  *App
		args []string
	}{
		{name: "a redirect to another host", app: movingApp, args: []string{"ls-remote", mover.URL + "/moved/depthmark/go-ghkit.git"}},
		{name: "a redirect on the git host", app: newGitApp(t, remote), args: []string{"ls-remote", remote.URL + "/moved/depthmark/go-ghkit.git"}},
		{name: "a remote on another host", app: newGitApp(t, remote), args: []string{"ls-remote", other.repo}},
		{name: "a file remote", app: newGitApp(t, remote), args: []string{"ls-remote", "file://" + other.bare}},
		{name: "an ssh remote", app: newGitApp(t, remote), args: []string{"ls-remote", "ssh://git@127.0.0.1:1/depthmark/go-ghkit.git"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: t.TempDir(), Args: tt.args})
			if gitErr := errorAs[*GitError](t, err); gitErr.ExitCode == 0 {
				t.Errorf("got %v, want git to fail", err)
			}
			for i, got := range other.seen() {
				if got != "" {
					t.Errorf("request %d to the other host carried Authorization %q", i, got)
				}
			}
		})
	}
}

func TestGit_UnauthorizedDropsTheToken(t *testing.T) {
	tests := []struct {
		name     string
		remote   func(t *testing.T) *gitRemote
		wantKept bool
	}{
		{name: "401", remote: func(t *testing.T) *gitRemote { return newGitRemote(t, "ghs_another") }, wantKept: false},
		{name: "403", remote: func(t *testing.T) *gitRemote {
			return newGitRemote(t, gitToken, func(r *gitRemote) { r.status = http.StatusForbidden })
		}, wantKept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remote := tt.remote(t)
			app := newGitApp(t, remote)
			err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: t.TempDir(), Args: []string{"ls-remote", remote.repo}})
			if gitErr := errorAs[*GitError](t, err); gitErr.Class != GitAuth || gitErr.ExitCode != 128 {
				t.Fatalf("got class %q, exit %d (%v), want auth and 128", gitErr.Class, gitErr.ExitCode, err)
			}
			s, _ := newScope(42, contentsRead())
			if _, kept := app.cachedToken(s.key); kept != tt.wantKept {
				t.Errorf("token still cached: %v, want %v", kept, tt.wantKept)
			}
		})
	}
}

func TestGit_ReportsEachFailureClass(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	slow := newGitRemote(t, gitToken, func(r *gitRemote) { r.delay = 10 * time.Second })
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	closedApp, _ := newTestApp(t, closed.URL+"/api/v3", testSigner(t))
	seedToken(t, closedApp, contentsRead(), gitToken)

	tests := []struct {
		name    string
		app     *App
		timeout time.Duration
		args    []string
		want    GitErrorClass
	}{
		{name: "missing repository", app: newGitApp(t, remote), args: []string{"ls-remote", remote.URL + "/depthmark/missing.git"}, want: GitNotFound},
		{name: "closed host", app: closedApp, args: []string{"ls-remote", closed.URL + "/depthmark/go-ghkit.git"}, want: GitNetwork},
		{name: "deadline", app: newGitApp(t, slow), timeout: 500 * time.Millisecond, args: []string{"ls-remote", slow.repo}, want: GitTimeout},
		{name: "not a repository", app: newGitApp(t, remote), args: []string{"rev-parse", "HEAD"}, want: GitFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			if tt.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.timeout)
				defer cancel()
			}
			start := time.Now()
			err := tt.app.Git(ctx, 42, contentsRead(), GitRequest{Dir: t.TempDir(), Args: tt.args})
			if tt.timeout > 0 && time.Since(start) > tt.timeout+2*time.Second {
				t.Errorf("Git returned %s after its deadline; want git and its children killed at once", time.Since(start)-tt.timeout)
			}
			gitErr := errorAs[*GitError](t, err)
			if gitErr.Class != tt.want || gitErr.Op != tt.args[0] {
				t.Fatalf("got class %q, op %q (%v), want %q, %q", gitErr.Class, gitErr.Op, err, tt.want, tt.args[0])
			}
			if tt.want == GitTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("errors.Is(%v, context.DeadlineExceeded) = false", err)
			}
		})
	}
}

type gitSpanKey struct{}

func TestGit_ReportsLazyFetchesAndRegions(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	mirror := cloneMirror(t, newGitApp(t, remote), remote)

	var mu sync.Mutex
	var regions []GitRegion
	var onSpan []bool
	trace := &Trace{
		GitStart: func(ctx context.Context, cmd GitCommand) context.Context {
			return context.WithValue(ctx, gitSpanKey{}, cmd.Args[0])
		},
		GitRegionDone: func(ctx context.Context, _ GitCommand, r GitRegion) {
			mu.Lock()
			defer mu.Unlock()
			regions = append(regions, r)
			onSpan = append(onSpan, ctx.Value(gitSpanKey{}) != nil)
		},
	}
	app := newGitApp(t, remote, WithTrace(trace))

	var tar bytes.Buffer
	err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: mirror, Args: []string{"archive", "--format=tar", "HEAD", "--", "a.txt", "b.txt", "c.txt"}, Stdout: &tar})
	if err != nil {
		t.Fatalf("Git archive: %v", err)
	}
	if !bytes.Contains(tar.Bytes(), []byte("contents of c.txt")) {
		t.Fatal("the archive misses c.txt's contents")
	}
	lazy := 0
	for i, r := range regions {
		if !onSpan[i] {
			t.Errorf("region %+v was reported off the context GitStart returned", r)
		}
		if r.LazyFetch {
			lazy++
			if r.Objects < 1 || r.Duration <= 0 || r.Start.IsZero() || r.Process != "archive" || r.Depth != 0 {
				t.Errorf("lazy fetch %+v, want objects, a start, a duration, from archive at depth 0", r)
			}
		}
	}
	if lazy == 0 {
		t.Fatalf("archive reported no lazy fetch among %+v", regions)
	}

	regions = nil
	if err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: mirror, Args: []string{"fetch", "-q", "origin", "main"}}); err != nil {
		t.Fatalf("Git fetch: %v", err)
	}
	fetchRegions := 0
	for _, r := range regions {
		if r.Process == "fetch" && r.Category == "fetch" && r.Depth == 0 {
			fetchRegions++
		}
	}
	if fetchRegions == 0 {
		t.Fatalf("fetch reported none of its own regions among %+v", regions)
	}
}

func TestGit_HookArgumentsHoldNoSecret(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	refusing := newGitRemote(t, "ghs_another")
	var mu sync.Mutex
	var printed strings.Builder
	record := func(args ...any) {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range args {
			fmt.Fprintf(&printed, "%v %+v\n", a, a)
		}
	}
	trace := &Trace{
		GitStart:      func(ctx context.Context, cmd GitCommand) context.Context { record(cmd); return ctx },
		GitRegionDone: func(_ context.Context, cmd GitCommand, r GitRegion) { record(cmd, r) },
		GitDone:       func(_ context.Context, cmd GitCommand, err error) { record(cmd, err) },
	}
	app := newGitApp(t, remote, WithTrace(trace))
	_ = app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: t.TempDir(), Args: []string{"clone", "-q", "--bare", "--filter=blob:none", remote.repo, "m.git"}})
	err := app.Git(t.Context(), 42, contentsRead(), GitRequest{Dir: t.TempDir(), Args: []string{"ls-remote", refusing.repo}})
	record(err)

	if !strings.Contains(printed.String(), "ls-remote") {
		t.Fatalf("the hooks recorded nothing:\n%s", printed.String())
	}
	for _, secret := range []string{gitToken, "ghs_another", basicFor(gitToken), "x-access-token"} {
		if strings.Contains(printed.String(), secret) {
			t.Errorf("a hook argument or the error holds %q:\n%s", secret, printed.String())
		}
	}
}

func TestGit_RefusedBeforeAnythingRuns(t *testing.T) {
	remote := newGitRemote(t, gitToken)
	hooks := 0
	trace := &Trace{
		GitStart:   func(ctx context.Context, _ GitCommand) context.Context { hooks++; return ctx },
		TokenStart: func(ctx context.Context, _ TokenScope) context.Context { hooks++; return ctx },
	}
	app := newGitApp(t, remote, WithTrace(trace))
	rootApp, _ := newTestApp(t, remote.URL, testSigner(t), WithTrace(trace))

	tests := []struct {
		name           string
		app            *App
		installationID int64
		req            TokenRequest
		args           []string
		want           error
	}{
		{name: "no argument", app: app, installationID: 42, req: contentsRead(), want: ErrInvalidRequest},
		{name: "a global option first", app: app, installationID: 42, req: contentsRead(), args: []string{"-c", "http.followRedirects=true", "fetch"}, want: ErrInvalidRequest},
		{name: "an option as the subcommand", app: app, installationID: 42, req: contentsRead(), args: []string{"--git-dir=/tmp", "fetch"}, want: ErrInvalidRequest},
		{name: "installation 0", app: app, installationID: 0, req: contentsRead(), args: []string{"fetch"}, want: ErrInvalidRequest},
		{name: "no permission", app: app, installationID: 42, req: TokenRequest{}, args: []string{"fetch"}, want: ErrInvalidRequest},
		{name: "a base URL with no git host", app: rootApp, installationID: 42, req: contentsRead(), args: []string{"fetch"}, want: ErrInvalidConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.app.Git(t.Context(), tt.installationID, tt.req, GitRequest{Dir: t.TempDir(), Args: tt.args})
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
	if hooks != 0 || len(remote.seen()) != 0 {
		t.Errorf("got %d hook calls and %d requests, want none", hooks, len(remote.seen()))
	}
}

func TestGitURL(t *testing.T) {
	tests := []struct {
		baseURL string
		want    string
	}{
		{baseURL: "https://api.github.com", want: "https://github.com/"},
		{baseURL: "https://api.acme.ghe.com", want: "https://acme.ghe.com/"},
		{baseURL: "https://ghes.example.com/api/v3", want: "https://ghes.example.com/"},
		{baseURL: "https://ghes.example.com:8443/api/v3", want: "https://ghes.example.com:8443/"},
		{baseURL: "http://127.0.0.1:1234/api/v3", want: "http://127.0.0.1:1234/"},
	}
	for _, tt := range tests {
		got, err := gitURL(tt.baseURL)
		if err != nil || got != tt.want {
			t.Errorf("gitURL(%q) = %q, %v; want %q", tt.baseURL, got, err, tt.want)
		}
	}
	for _, baseURL := range []string{"https://ghes.example.com", "https://api.github.com/v3", "https://api.example.com", "https://ghes.example.com/api/v4"} {
		if _, err := gitURL(baseURL); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("gitURL(%q) = %v, want ErrInvalidConfig", baseURL, err)
		}
	}
}

func TestTailWriter_KeepsTheEnd(t *testing.T) {
	w := &tailWriter{max: 8}
	for _, s := range []string{"abc", "defgh", "ij", strings.Repeat("x", 20) + "12345678", "9"} {
		_, _ = io.WriteString(w, s)
	}
	if got := w.String(); got != "23456789" {
		t.Errorf("got %q, want the last 8 bytes", got)
	}
}
