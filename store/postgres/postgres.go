// Package postgres provides a PostgreSQL implementation of signet.Store.
package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/keyedlock"
	"github.com/shakibdshy/signet-auth/internal/sqlfiles"
)

// Migrations contains the default schema, applied explicitly by Migrate.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// Store implements signet.Store on a caller-owned connection pool.
type Store struct {
	pool  *pgxpool.Pool
	locks keyedlock.Locker
}

var _ signet.Store = (*Store)(nil)

// New returns a Store backed by pool. The caller owns the pool's lifecycle.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Migrate applies the embedded default schema. It is not part of signet.Store.
// Every statement is idempotent, so repeated calls are safe.
func (s *Store) Migrate(ctx context.Context) error {
	statements, err := sqlfiles.Load(Migrations, "migrations")
	if err != nil {
		return err
	}
	for _, statement := range statements {
		if _, err := s.pool.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// CreateUser implements the corresponding signet.Store method.
func (s *Store) CreateUser(ctx context.Context, user *signet.User) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO signet_users (id, email, email_verified, name, avatar_url, disabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
		user.ID, user.Email, user.EmailVerified, user.Name, user.AvatarURL, user.Disabled, user.CreatedAt, user.UpdatedAt)
	return err
}

// UserByID implements the corresponding signet.Store method.
func (s *Store) UserByID(ctx context.Context, id string) (*signet.User, error) {
	return scanUser(s.pool.QueryRow(ctx,
		"SELECT id, email, email_verified, name, avatar_url, disabled, created_at, updated_at FROM signet_users WHERE id = $1", id))
}

// UsersByIDs implements the corresponding signet.Store method.
func (s *Store) UsersByIDs(ctx context.Context, ids []string) (map[string]*signet.User, error) {
	users := make(map[string]*signet.User, len(ids))
	if len(ids) == 0 {
		return users, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := s.pool.Query(ctx,
		"SELECT id, email, email_verified, name, avatar_url, disabled, created_at, updated_at FROM signet_users WHERE id IN ("+
			strings.Join(placeholders, ", ")+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users[user.ID] = user
	}
	return users, rows.Err()
}

// UserByEmail implements the corresponding signet.Store method.
func (s *Store) UserByEmail(ctx context.Context, email string) (*signet.User, error) {
	return scanUser(s.pool.QueryRow(ctx,
		"SELECT id, email, email_verified, name, avatar_url, disabled, created_at, updated_at FROM signet_users WHERE email = $1", email))
}

// UpdateUser implements the corresponding signet.Store method.
func (s *Store) UpdateUser(ctx context.Context, user *signet.User) error {
	tag, err := s.pool.Exec(ctx,
		"UPDATE signet_users SET email = $1, email_verified = $2, name = $3, avatar_url = $4, disabled = $5, updated_at = $6 WHERE id = $7",
		user.Email, user.EmailVerified, user.Name, user.AvatarURL, user.Disabled, user.UpdatedAt, user.ID)
	return requireRows(tag.RowsAffected(), err)
}

// DeleteUser implements the corresponding signet.Store method.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM signet_users WHERE id = $1", id)
	return err
}

// CreateAccount implements the corresponding signet.Store method.
func (s *Store) CreateAccount(ctx context.Context, account *signet.Account) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO signet_accounts (id, user_id, provider, provider_user_id, email, email_verified, password_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
		account.ID, account.UserID, account.Provider, account.ProviderUserID, account.Email,
		account.EmailVerified, account.PasswordHash, account.CreatedAt)
	return err
}

// AccountsForUser implements the corresponding signet.Store method.
func (s *Store) AccountsForUser(ctx context.Context, userID string) ([]*signet.Account, error) {
	rows, err := s.pool.Query(ctx,
		"SELECT id, user_id, provider, provider_user_id, email, email_verified, password_hash, created_at FROM signet_accounts WHERE user_id = $1", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []*signet.Account
	for rows.Next() {
		account, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// AccountByProvider implements the corresponding signet.Store method.
func (s *Store) AccountByProvider(ctx context.Context, provider, providerUserID string) (*signet.Account, error) {
	return scanAccount(s.pool.QueryRow(ctx,
		"SELECT id, user_id, provider, provider_user_id, email, email_verified, password_hash, created_at FROM signet_accounts WHERE provider = $1 AND provider_user_id = $2",
		provider, providerUserID))
}

// UpdateAccount implements the corresponding signet.Store method.
func (s *Store) UpdateAccount(ctx context.Context, account *signet.Account) error {
	tag, err := s.pool.Exec(ctx,
		"UPDATE signet_accounts SET email = $1, email_verified = $2, password_hash = $3 WHERE id = $4",
		account.Email, account.EmailVerified, account.PasswordHash, account.ID)
	return requireRows(tag.RowsAffected(), err)
}

// DeleteAccount implements the corresponding signet.Store method.
func (s *Store) DeleteAccount(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM signet_accounts WHERE id = $1", id)
	return err
}

// LockUserAccounts serializes Username changes for one User across service
// instances sharing the database, using a PostgreSQL advisory lock. The lock
// lives on a short-lived dedicated connection so waiting callers cannot starve
// the application's connection pool.
func (s *Store) LockUserAccounts(ctx context.Context, userID string) (func(), error) {
	unlockLocal, err := s.locks.Lock(ctx, userID)
	if err != nil {
		return nil, err
	}
	poolCfg := s.pool.Config()
	connCfg := poolCfg.ConnConfig.Copy()
	if poolCfg.BeforeConnect != nil {
		if err := poolCfg.BeforeConnect(ctx, connCfg); err != nil {
			unlockLocal()
			return nil, err
		}
	}
	conn, err := pgx.ConnectConfig(ctx, connCfg)
	if err != nil {
		unlockLocal()
		return nil, err
	}
	key := advisoryLockKey(userID)
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = conn.Close(closeCtx)
		cancel()
		unlockLocal()
		return nil, err
	}
	return func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", key)
		cancel()
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = conn.Close(closeCtx)
		closeCancel()
		unlockLocal()
	}, nil
}

func advisoryLockKey(userID string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("signet:username:" + userID))
	return int64(h.Sum64()) //nolint:gosec // G115: advisory lock keys use the full 64-bit space.
}

// CreateSession implements the corresponding signet.Store method.
func (s *Store) CreateSession(ctx context.Context, session *signet.Session) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO signet_sessions (id, user_id, token_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at, user_agent) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
		session.ID, session.UserID, session.TokenHash, session.CreatedAt, session.LastSeenAt,
		session.IdleExpiresAt, session.AbsoluteExpiresAt, session.RevokedAt, session.UserAgent)
	return err
}

// SessionByHash implements the corresponding signet.Store method.
func (s *Store) SessionByHash(ctx context.Context, hash string) (*signet.Session, error) {
	return scanSession(s.pool.QueryRow(ctx,
		"SELECT id, user_id, token_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at, user_agent FROM signet_sessions WHERE token_hash = $1", hash))
}

// TouchSession implements the corresponding signet.Store method.
func (s *Store) TouchSession(ctx context.Context, id string, idleExpiresAt time.Time) error {
	tag, err := s.pool.Exec(ctx, "UPDATE signet_sessions SET idle_expires_at = $1 WHERE id = $2", idleExpiresAt, id)
	return requireRows(tag.RowsAffected(), err)
}

// DeleteSession implements the corresponding signet.Store method.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM signet_sessions WHERE id = $1", id)
	return err
}

// DeleteSessionsForUser implements the corresponding signet.Store method.
func (s *Store) DeleteSessionsForUser(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM signet_sessions WHERE user_id = $1", userID)
	return err
}

// ListSessionsForUser implements the corresponding signet.Store method.
func (s *Store) ListSessionsForUser(ctx context.Context, userID string) ([]*signet.Session, error) {
	rows, err := s.pool.Query(ctx,
		"SELECT id, user_id, token_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at, user_agent FROM signet_sessions WHERE user_id = $1", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []*signet.Session
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// CreateToken implements the corresponding signet.Store method.
func (s *Store) CreateToken(ctx context.Context, token *signet.Token) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO signet_tokens (id, user_id, kind, hash, expires_at, used_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
		token.ID, token.UserID, string(token.Kind), token.Hash, token.ExpiresAt, token.UsedAt, token.CreatedAt)
	return err
}

// ConsumeToken implements the corresponding signet.Store method.
func (s *Store) ConsumeToken(ctx context.Context, kind signet.TokenKind, hash string) (*signet.Token, error) {
	return scanToken(s.pool.QueryRow(ctx,
		"UPDATE signet_tokens SET used_at = NOW() WHERE kind = $1 AND hash = $2 AND used_at IS NULL RETURNING id, user_id, kind, hash, expires_at, used_at, created_at",
		string(kind), hash))
}

// TokenByHash implements the corresponding signet.Store method.
func (s *Store) TokenByHash(ctx context.Context, kind signet.TokenKind, hash string) (*signet.Token, error) {
	return scanToken(s.pool.QueryRow(ctx,
		"SELECT id, user_id, kind, hash, expires_at, used_at, created_at FROM signet_tokens WHERE kind = $1 AND hash = $2", string(kind), hash))
}

// DeleteTokensForUser implements the corresponding signet.Store method.
func (s *Store) DeleteTokensForUser(ctx context.Context, userID string, kind signet.TokenKind) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM signet_tokens WHERE user_id = $1 AND kind = $2", userID, string(kind))
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(row rowScanner) (*signet.User, error) {
	var user signet.User
	err := row.Scan(&user.ID, &user.Email, &user.EmailVerified, &user.Name, &user.AvatarURL, &user.Disabled, &user.CreatedAt, &user.UpdatedAt)
	return &user, mapNoRows(err)
}

func scanAccount(row rowScanner) (*signet.Account, error) {
	var account signet.Account
	var provider string
	err := row.Scan(&account.ID, &account.UserID, &provider, &account.ProviderUserID,
		&account.Email, &account.EmailVerified, &account.PasswordHash, &account.CreatedAt)
	account.Provider = provider
	return &account, mapNoRows(err)
}

func scanSession(row rowScanner) (*signet.Session, error) {
	var session signet.Session
	err := row.Scan(&session.ID, &session.UserID, &session.TokenHash, &session.CreatedAt,
		&session.LastSeenAt, &session.IdleExpiresAt, &session.AbsoluteExpiresAt, &session.RevokedAt, &session.UserAgent)
	return &session, mapNoRows(err)
}

func scanToken(row rowScanner) (*signet.Token, error) {
	var token signet.Token
	var kind string
	err := row.Scan(&token.ID, &token.UserID, &kind, &token.Hash, &token.ExpiresAt, &token.UsedAt, &token.CreatedAt)
	token.Kind = signet.TokenKind(kind)
	return &token, mapNoRows(err)
}

func mapNoRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return signet.ErrNotFound
	}
	return err
}

func requireRows(rows int64, err error) error {
	if err != nil {
		return err
	}
	if rows == 0 {
		return signet.ErrNotFound
	}
	return nil
}
