package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/shakibdshy/signet-auth/internal/audit"
	"github.com/shakibdshy/signet-auth/internal/core"
	"github.com/shakibdshy/signet-auth/internal/secret"
)

const usernameProvider = core.UsernameProvider

var usernamePattern = regexp.MustCompile(`^[a-z0-9_.]+$`)

func (s *Service) normalizeUsername(raw string) string {
	value := strings.TrimSpace(raw)
	if s.deps.Username != nil && s.deps.Username.Normalize != nil {
		return s.deps.Username.Normalize(value)
	}
	return strings.ToLower(value)
}

func (s *Service) validateUsername(raw string) string {
	username := s.normalizeUsername(raw)
	minLength, maxLength := 3, 30
	if s.deps.Username != nil {
		if s.deps.Username.MinLength > 0 {
			minLength = s.deps.Username.MinLength
		}
		if s.deps.Username.MaxLength > 0 {
			maxLength = s.deps.Username.MaxLength
		}
	}
	if len(username) < minLength || len(username) > maxLength || !usernamePattern.MatchString(username) {
		return ""
	}
	if s.deps.Username != nil {
		for _, reserved := range s.deps.Username.Reserved {
			if username == strings.ToLower(reserved) {
				return ""
			}
		}
	}
	return username
}

func (s *Service) findUserByUsername(ctx context.Context, raw string) (*core.User, error) {
	username := s.normalizeUsername(raw)
	if username == "" {
		return nil, core.ErrNotFound
	}
	account, err := s.deps.Store.AccountByProvider(ctx, usernameProvider, username)
	if err != nil {
		return nil, err
	}
	return s.deps.Store.UserByID(ctx, account.UserID)
}

// SetUsername adds a Username when the User has none or replaces the current
// one after a recent Session proves the request is intentional. The new
// Account is created before the old one is deleted so a storage failure never
// strands the User without a handle; the delete failure rolls the new Account
// back. Changes for one User are serialized through an optional Store lock, or
// an in-process lock otherwise, so concurrent replacements cannot delete each
// other's Accounts.
func (s *Service) SetUsername(ctx context.Context, in core.SetUsernameInput) (*core.SetUsernameResult, error) {
	if in.UserID == "" || in.SessionToken == "" {
		return nil, core.ErrForbidden
	}
	if err := s.allow(ctx, "set-username", in.RateLimitKey); err != nil {
		return nil, err
	}
	if err := s.verifySetUsernameSession(ctx, in.UserID, in.SessionToken); err != nil {
		return nil, err
	}
	username := s.validateUsername(in.Username)
	if username == "" {
		return nil, core.ErrInvalidUsername
	}
	unlock, err := s.lockUsername(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	existing, err := s.deps.Store.AccountByProvider(ctx, usernameProvider, username)
	if err == nil {
		if existing.UserID == in.UserID {
			return &core.SetUsernameResult{Username: username}, nil
		}
		return nil, core.ErrUsernameTaken
	}
	if !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	user, err := s.deps.Store.UserByID(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	accounts, err := s.deps.Store.AccountsForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	oldAccounts := make([]*core.Account, 0, len(accounts))
	for _, account := range accounts {
		if account.Provider == usernameProvider {
			oldAccounts = append(oldAccounts, account)
		}
	}
	now := s.deps.Clock.Now()
	created := &core.Account{
		ID: secret.NewID(), UserID: user.ID, Provider: usernameProvider,
		ProviderUserID: username, Email: user.Email, CreatedAt: now,
	}
	if err := s.deps.Store.CreateAccount(ctx, created); err != nil {
		// The unique constraint may have rejected a concurrent claim. The
		// per-User lock makes the same-User case an idempotent no-op; another
		// owner maps to ErrUsernameTaken, and no claim preserves the Store
		// error.
		claimed, lookupErr := s.deps.Store.AccountByProvider(ctx, usernameProvider, username)
		switch {
		case lookupErr == nil && claimed.UserID == in.UserID:
			return &core.SetUsernameResult{Username: username}, nil
		case lookupErr == nil:
			return nil, core.ErrUsernameTaken
		default:
			return nil, err
		}
	}
	var removed []*core.Account
	for _, account := range oldAccounts {
		if err := s.deps.Store.DeleteAccount(ctx, account.ID); err != nil {
			s.rollbackUsernameChange(ctx, user.ID, created, removed)
			return nil, err
		}
		removed = append(removed, account)
	}
	if s.deps.FlushSessions != nil {
		s.deps.FlushSessions(ctx)
	}
	s.logInfo("username_set", "user_id", user.ID)
	audit.Emit(ctx, s.deps.AuditSink, s.deps.Logger, core.AuditEvent{Name: audit.UsernameSet, UserID: user.ID, Outcome: "success"})
	return &core.SetUsernameResult{Username: username}, nil
}

const usernameCleanupTimeout = 5 * time.Second

func (s *Service) verifySetUsernameSession(ctx context.Context, userID, token string) error {
	session, err := s.deps.Store.SessionByHash(ctx, secret.Digest(token))
	if err != nil || session == nil || session.RevokedAt != nil || session.UserID != userID {
		return core.ErrForbidden
	}
	fresh, err := s.deps.IsSessionFresh(ctx, token, s.deps.FreshWindow)
	if err != nil || !fresh {
		return core.ErrSessionNotFresh
	}
	return nil
}

func (s *Service) lockUsername(ctx context.Context, userID string) (func(), error) {
	if locker, ok := s.deps.Store.(core.UserAccountLocker); ok {
		return locker.LockUserAccounts(ctx, userID)
	}
	return s.usernameLocks.Lock(ctx, userID)
}

func (s *Service) rollbackUsernameChange(ctx context.Context, userID string, created *core.Account, removed []*core.Account) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), usernameCleanupTimeout)
	defer cancel()
	if err := s.deps.Store.DeleteAccount(cleanupCtx, created.ID); err != nil {
		s.logWarn("set_username_rollback_failed",
			"user_id", userID, "account_id", created.ID, "error", err)
	}
	for i := len(removed) - 1; i >= 0; i-- {
		account := removed[i]
		if err := s.deps.Store.CreateAccount(cleanupCtx, account); err != nil {
			s.logWarn("set_username_restore_failed",
				"user_id", userID, "account_id", account.ID,
				"username", account.ProviderUserID, "error", err)
		}
	}
}

// claimUsername ensures a Username is free before a User is created.
func (s *Service) claimUsername(ctx context.Context, raw string) (string, error) {
	username := s.validateUsername(raw)
	if username == "" {
		return "", core.ErrInvalidUsername
	}
	_, err := s.deps.Store.AccountByProvider(ctx, usernameProvider, username)
	if err == nil {
		return "", core.ErrUsernameTaken
	}
	if !errors.Is(err, core.ErrNotFound) {
		return "", err
	}
	return username, nil
}
