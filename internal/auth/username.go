package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"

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
// back.
func (s *Service) SetUsername(ctx context.Context, in core.SetUsernameInput) (*core.SetUsernameResult, error) {
	if in.UserID == "" || in.SessionToken == "" {
		return nil, core.ErrForbidden
	}
	if err := s.allow(ctx, "set-username", in.RateLimitKey); err != nil {
		return nil, err
	}
	fresh, err := s.deps.IsSessionFresh(ctx, in.SessionToken, s.deps.FreshWindow)
	if err != nil || !fresh {
		return nil, core.ErrSessionNotFresh
	}
	username := s.validateUsername(in.Username)
	if username == "" {
		return nil, core.ErrInvalidUsername
	}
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
	now := s.deps.Clock.Now()
	created := &core.Account{
		ID: secret.NewID(), UserID: user.ID, Provider: usernameProvider,
		ProviderUserID: username, Email: user.Email, CreatedAt: now,
	}
	if err := s.deps.Store.CreateAccount(ctx, created); err != nil {
		// The unique constraint may have rejected a concurrent claim; surface it
		// with the same sentinel as the availability check above.
		if claimed, lookupErr := s.deps.Store.AccountByProvider(ctx, usernameProvider, username); lookupErr == nil &&
			claimed.UserID != in.UserID {
			return nil, core.ErrUsernameTaken
		}
		return nil, err
	}
	accounts, err := s.deps.Store.AccountsForUser(ctx, user.ID)
	if err != nil {
		_ = s.deps.Store.DeleteAccount(ctx, created.ID)
		return nil, err
	}
	var removed []*core.Account
	for _, account := range accounts {
		if account.Provider != usernameProvider || account.ID == created.ID {
			continue
		}
		if err := s.deps.Store.DeleteAccount(ctx, account.ID); err != nil {
			if rollbackErr := s.deps.Store.DeleteAccount(ctx, created.ID); rollbackErr != nil {
				s.logWarn("set_username_rollback_failed", "user_id", user.ID, "error", rollbackErr)
			}
			for _, old := range removed {
				if restoreErr := s.deps.Store.CreateAccount(ctx, old); restoreErr != nil {
					s.logWarn("set_username_restore_failed", "user_id", user.ID, "error", restoreErr)
				}
			}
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
