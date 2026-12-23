package ghkit

import (
	"context"
	"log/slog"
)

// AuditTrace returns a Trace that logs one line to logger for each
// installation token the App creates, refuses or fails to get, and for
// each revocation, so a service keeps a record of every token it was
// handed without writing one:
//
//   - "installation token created", at Info;
//   - "installation token refused", at Warn: GitHub granted more than was
//     asked, or an answer the App cannot check, and the App revoked it;
//   - "installation token request failed", at Warn: no token, such as when
//     GitHub refused or the key could not sign;
//   - "installation token revoked", at Info, with the reason "requested"
//     for a call to Revoke and "refused" for a token the App refused;
//   - "installation token revocation failed", at Warn.
//
// A line holds the installation_id, the permissions and the repositories
// or repository_ids asked, and, once GitHub returned a token, its
// hashed_token, granted_permissions, repository_selection,
// granted_repositories, granted_repository_ids and expires_at, with the
// error under "error". The hashed_token is the SHA-256 GitHub's audit log
// records for the events the token performs, so the two logs join; no line
// holds the token, the App JWT or key material. A token served from the
// cache logs nothing, so a client of InstallationTransport logs a line
// each time its token is replaced, not one per request.
//
// Each line is logged on the hook's context, the caller's that started
// the exchange, so a handler that reads the span from the context adds
// the job's trace ID. The Trace sets TokenExchanged and TokenRevoked only:
// set its other fields for spans before passing it to WithTrace, which New
// accepts once. A nil logger is slog.Default(), so no audit line is
// dropped.
func AuditTrace(logger *slog.Logger) *Trace {
	if logger == nil {
		logger = slog.Default()
	}
	a := auditLog{logger: logger}
	return &Trace{TokenExchanged: a.exchanged, TokenRevoked: a.revoked}
}

// auditLog writes AuditTrace's lines.
type auditLog struct {
	logger *slog.Logger
}

func (l auditLog) exchanged(ctx context.Context, e TokenExchange) {
	attrs := []slog.Attr{slog.Int64("installation_id", e.Scope.InstallationID)}
	if e.HashedToken != "" {
		attrs = append(attrs, slog.String("hashed_token", e.HashedToken))
	}
	attrs = append(attrs, slog.Any("permissions", e.Scope.Permissions))
	if e.Scope.Repositories != nil {
		attrs = append(attrs, slog.Any("repositories", e.Scope.Repositories))
	}
	if e.Scope.RepositoryIDs != nil {
		attrs = append(attrs, slog.Any("repository_ids", e.Scope.RepositoryIDs))
	}
	if e.HashedToken != "" {
		attrs = append(attrs,
			slog.Any("granted_permissions", e.Permissions),
			slog.String("repository_selection", e.RepositorySelection),
		)
		if e.Repositories != nil {
			attrs = append(attrs,
				slog.Any("granted_repositories", e.Repositories),
				slog.Any("granted_repository_ids", e.RepositoryIDs),
			)
		}
		if !e.ExpiresAt.IsZero() {
			attrs = append(attrs, slog.Time("expires_at", e.ExpiresAt))
		}
	}

	switch {
	case e.Err == nil:
		l.logger.LogAttrs(ctx, slog.LevelInfo, "installation token created", attrs...)
	case e.HashedToken != "":
		l.logger.LogAttrs(ctx, slog.LevelWarn, "installation token refused", append(attrs, slog.Any("error", e.Err))...)
	default:
		l.logger.LogAttrs(ctx, slog.LevelWarn, "installation token request failed", append(attrs, slog.Any("error", e.Err))...)
	}
}

func (l auditLog) revoked(ctx context.Context, r TokenRevocation) {
	var attrs []slog.Attr
	if r.InstallationID != 0 {
		attrs = append(attrs, slog.Int64("installation_id", r.InstallationID))
	}
	reason := "requested"
	if r.Refused {
		reason = "refused"
	}
	attrs = append(attrs, slog.String("hashed_token", r.HashedToken), slog.String("reason", reason))

	if r.Err != nil {
		l.logger.LogAttrs(ctx, slog.LevelWarn, "installation token revocation failed", append(attrs, slog.Any("error", r.Err))...)
		return
	}
	l.logger.LogAttrs(ctx, slog.LevelInfo, "installation token revoked", attrs...)
}
