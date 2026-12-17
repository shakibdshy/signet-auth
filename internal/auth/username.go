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

// SetUsername assigns a unique Username to a User who does not have one.
func (s *Service) SetUsername(ctx context.Context, in core.SetUsernameInput) error {
	if err := s.allow(ctx, "set-username", in.RateLimitKey); err != nil {
		return err
	}
	user, err := s.deps.Store.UserByID(ctx, in.UserID)
	if err != nil {
		return err
	}
	accounts, err := s.deps.Store.AccountsForUser(ctx, user.ID)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if account.Provider == usernameProvider {
			return core.ErrUsernameAlreadySet
		}
	}
	username, err := s.claimUsername(ctx, in.Username)
	if err != nil {
		return err
	}
	account := &core.Account{
		ID: secret.NewID(), UserID: user.ID, Provider: usernameProvider,
		ProviderUserID: username, Email: user.Email, CreatedAt: s.deps.Clock.Now(),
	}
	if err := s.deps.Store.CreateAccount(ctx, account); err != nil {
		return err
	}
	s.logInfo("set_username", "user_id", user.ID)
	audit.Emit(ctx, s.deps.AuditSink, s.deps.Logger, core.AuditEvent{
		Name: audit.UsernameSet, UserID: user.ID, Outcome: "success",
	})
	return nil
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
