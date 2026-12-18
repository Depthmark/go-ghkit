package ghkit

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// maxGitStderr is the end of git's standard error a GitError keeps.
	maxGitStderr = 4 << 10

	// gitWaitDelay bounds the wait for git's pipes once its context ended:
	// a child such as git-remote-https may hold them open after git dies.
	gitWaitDelay = 5 * time.Second
)

// subcommandPattern allows git's subcommands, such as fetch, ls-tree and
// cat-file, so an argument list cannot start with an option such as -c.
var subcommandPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// gitEnvAllowed lists the variables of the service's environment a git
// command inherits: where to find programs and temporary files, and the
// proxy and certificate settings a corporate network needs. Every other
// variable, GIT_* ones included, stays out.
var gitEnvAllowed = []string{
	"PATH", "TMPDIR", "SYSTEMROOT",
	"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

// GitRequest is one git command to run as an installation.
type GitRequest struct {
	// Dir is the directory git runs in, such as a bare mirror; empty is
	// the service's working directory.
	Dir string
	// Args are git's arguments without "git", starting with the
	// subcommand, such as {"fetch", "--depth=1", "origin", "main"}.
	Args []string
	// Stdin feeds git; nil is empty.
	Stdin io.Reader
	// Stdout receives git's output; nil discards it.
	Stdout io.Writer
}

// GitErrorClass sorts a failed git command for a metric or a retry.
type GitErrorClass string

const (
	// GitAuth is a token GitHub refused: a 401, or a 403 for a permission
	// or a limit.
	GitAuth GitErrorClass = "auth"
	// GitNotFound is a repository or a ref that does not exist, or that
	// the token cannot see.
	GitNotFound GitErrorClass = "not_found"
	// GitNetwork is a connection that failed or broke.
	GitNetwork GitErrorClass = "network"
	// GitTimeout is a context that ended before git did.
	GitTimeout GitErrorClass = "timeout"
	// GitFailed is any other failure: a refused protocol or redirect, a bad
	// argument, a local error.
	GitFailed GitErrorClass = "git"
)

// GitError is a git command that failed. It never holds the token.
type GitError struct {
	// Op is the subcommand, such as "fetch".
	Op string
	// Class sorts the failure.
	Class GitErrorClass
	// ExitCode is git's exit status, or -1 when git did not exit by itself.
	ExitCode int
	// Stderr is the end of git's standard error, at most 4 KiB.
	Stderr string
	err    error
}

func (e *GitError) Error() string {
	last := strings.TrimSpace(e.Stderr)
	if i := strings.LastIndexByte(last, '\n'); i >= 0 {
		last = last[i+1:]
	}
	if last == "" && e.err != nil {
		last = e.err.Error()
	}
	return fmt.Sprintf("git %s: %s (exit %d): %s", e.Op, e.Class, e.ExitCode, quote(last))
}

// Unwrap returns the context's error for GitTimeout, or the error starting
// git, so errors.Is(err, context.DeadlineExceeded) holds after a deadline.
func (e *GitError) Unwrap() error { return e.err }

// Git runs one git command as installationID, with a token InstallationToken
// caches for req, and reports it to Trace. The token reaches git only
// through its environment, as an http.extraHeader scoped to the git host of
// the base URL: github.com for api.github.com, SUBDOMAIN.ghe.com for
// api.SUBDOMAIN.ghe.com, and HOST for a GitHub Enterprise Server's
// https://HOST/api/v3. It never appears in git's arguments or in a file,
// and no other host, no redirect and no other protocol gets it.
//
// git reads no system or global configuration, never prompts, runs no hook
// and starts no background maintenance, so no process outlives the command
// holding the token. A 401 drops the cached token, as InstallationTransport
// does; nothing is retried.
//
// It refuses an invalid installation ID or request, and arguments that do
// not start with a subcommand, with ErrInvalidRequest, and a base URL whose
// git host is unknown with ErrInvalidConfig, before anything runs or is
// reported. A failed command returns a *GitError; a token request that
// fails returns its error.
func (a *App) Git(ctx context.Context, installationID int64, req TokenRequest, cmd GitRequest) (err error) {
	s, err := newScope(installationID, req)
	if err != nil {
		return err
	}
	if len(cmd.Args) == 0 || !subcommandPattern.MatchString(cmd.Args[0]) {
		first := ""
		if len(cmd.Args) > 0 {
			first = cmd.Args[0]
		}
		return fmt.Errorf("%w: git's arguments must start with a subcommand matching %s (got %s)",
			ErrInvalidRequest, subcommandPattern, quote(first))
	}
	remote, err := gitURL(a.baseURL)
	if err != nil {
		return err
	}

	info := GitCommand{InstallationID: installationID, Args: slices.Clone(cmd.Args), Dir: cmd.Dir}
	if a.trace.GitStart != nil {
		ctx = a.trace.GitStart(ctx, info)
	}
	if a.trace.GitDone != nil {
		defer func() { a.trace.GitDone(ctx, info, err) }()
	}

	tok, err := a.token(ctx, installationID, s)
	if err != nil {
		return err
	}
	regions, unauthorized, err := a.runGit(ctx, remote, tok.Value, cmd)
	if a.trace.GitRegionDone != nil {
		for _, r := range regions {
			a.trace.GitRegionDone(ctx, info, r)
		}
	}
	if unauthorized {
		// GitHub no longer accepts the token: drop it, or every command
		// would carry it until its refresh, up to 50 minutes away.
		a.forget(tok)
	}
	return err
}

// gitURL returns the git host of an API base URL, as scheme://host/, the
// prefix git matches the token's http.extraHeader against.
func gitURL(baseURL string) (string, error) {
	// New checked the base URL, so it parses.
	u, _ := url.Parse(baseURL)
	host := u.Hostname()
	switch {
	case u.Path == "" && host == "api.github.com":
		return u.Scheme + "://github.com/", nil
	case u.Path == "" && strings.HasPrefix(host, "api.") && strings.HasSuffix(host, ".ghe.com"):
		return u.Scheme + "://" + strings.TrimPrefix(u.Host, "api.") + "/", nil
	case u.Path == "/api/v3":
		return u.Scheme + "://" + u.Host + "/", nil
	}
	return "", fmt.Errorf("%w: the git host of base URL %q is unknown; use https://api.github.com, https://api.SUBDOMAIN.ghe.com or https://HOST/api/v3",
		ErrInvalidConfig, baseURL)
}

// runGit runs cmd with token for remote, and returns the regions its trace2
// events timed and whether GitHub refused the token.
func (a *App) runGit(ctx context.Context, remote, token string, cmd GitRequest) ([]GitRegion, bool, error) {
	op := cmd.Args[0]
	traceFile, err := os.CreateTemp("", "ghkit-git-trace2-*.json")
	if err != nil {
		return nil, false, &GitError{Op: op, Class: GitFailed, ExitCode: -1, err: fmt.Errorf("creating the trace file: %w", err)}
	}
	tracePath := traceFile.Name()
	_ = traceFile.Close()
	defer func() { _ = os.Remove(tracePath) }()

	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	scheme, _, _ := strings.Cut(remote, "://")
	config := [][2]string{
		{"http." + remote + ".extraHeader", "Authorization: Basic " + basic},
		{"http.followRedirects", "false"},
		{"protocol.allow", "never"},
		{"protocol." + scheme + ".allow", "always"},
		{"credential.helper", ""},
		{"core.hooksPath", os.DevNull},
		{"maintenance.auto", "false"},
		{"gc.auto", "0"},
	}
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_TRACE2_EVENT=" + tracePath,
		"LC_ALL=C",
		"LANG=C",
		"GIT_CONFIG_COUNT=" + strconv.Itoa(len(config)),
	}
	for i, kv := range config {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	for _, name := range gitEnvAllowed {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}

	stderr := &tailWriter{max: maxGitStderr}
	c := exec.CommandContext(ctx, "git", cmd.Args...) //nolint:gosec // the arguments are the caller's git command, with no shell
	c.Dir = cmd.Dir
	c.Env = env
	c.Stdin = cmd.Stdin
	c.Stdout = cmd.Stdout
	c.Stderr = stderr
	c.WaitDelay = gitWaitDelay
	inProcessGroup(c)
	runErr := c.Run()

	events := readGitTrace(tracePath)
	if a.gitTraceSeen != nil {
		a.gitTraceSeen(events)
	}
	regions := parseGitTrace(bytes.NewReader(events))
	if runErr == nil {
		return regions, false, nil
	}
	text := redact(stderr.String(), token, basic)
	gitErr := &GitError{Op: op, ExitCode: -1, Stderr: text}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		gitErr.ExitCode = exitErr.ExitCode()
	}
	unauthorized := false
	switch {
	case ctx.Err() != nil:
		gitErr.Class, gitErr.err = GitTimeout, ctx.Err()
	case exitErr == nil:
		gitErr.Class, gitErr.err = GitFailed, runErr
	default:
		gitErr.Class, unauthorized = classifyGit(text)
	}
	return regions, unauthorized, gitErr
}

// gitMessages sorts git's standard error, printed in the C locale. GitHub
// answers a token it does not accept with 401, and git, having no other
// credential and no prompt, then fails to read a username.
var gitMessages = []struct {
	class        GitErrorClass
	unauthorized bool
	texts        []string
}{
	{GitAuth, true, []string{"returned error: 401", "Authentication failed", "could not read Username", "Invalid username or password"}},
	{GitAuth, false, []string{"returned error: 403", "Permission to", "denied to"}},
	{GitNotFound, false, []string{"returned error: 404", "Repository not found", "not found", "couldn't find remote ref"}},
	{GitNetwork, false, []string{
		"Could not resolve host", "Failed to connect", "Connection refused", "Connection reset", "Couldn't connect",
		"timed out", "RPC failed", "early EOF", "unexpected disconnect", "Recv failure", "Empty reply", "SSL",
	}},
}

func classifyGit(stderr string) (GitErrorClass, bool) {
	for _, m := range gitMessages {
		for _, text := range m.texts {
			if strings.Contains(stderr, text) {
				return m.class, m.unauthorized
			}
		}
	}
	return GitFailed, false
}

// redact removes the token and the Basic value from git's output, should a
// server or a git version ever repeat them.
func redact(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

// tailWriter keeps the last max bytes written to it.
type tailWriter struct {
	max int
	buf bytes.Buffer
}

func (w *tailWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= w.max {
		w.buf.Reset()
		p = p[len(p)-w.max:]
	} else if over := w.buf.Len() + len(p) - w.max; over > 0 {
		w.buf.Next(over)
	}
	w.buf.Write(p)
	return n, nil
}

func (w *tailWriter) String() string { return strings.ToValidUTF8(w.buf.String(), "") }
