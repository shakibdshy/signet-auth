package main

// The TOTP store persists Second factor enrollment state in the example's own
// schema — the same bring-your-own-schema model as the passkey store. The
// table matches the reference schema documented in the Second factor guide:
// one row per User (a User has at most one enrollment, Put upserts), the
// secret arrives already encrypted with TOTPKey, and the backup codes arrive
// as digests, so the store never sees usable credentials.

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
)

var _ signet.TOTPStore = (*totpStore)(nil)

type totpStore struct {
	pool *pgxpool.Pool
}

func newTOTPStore(pool *pgxpool.Pool) *totpStore {
	return &totpStore{pool: pool}
}

const (
	createTOTPStatesTable = `
CREATE TABLE IF NOT EXISTS signet_totp_states (
    user_id TEXT PRIMARY KEY,       -- one enrollment per User
    secret TEXT NOT NULL,           -- encrypted with TOTPKey before it reaches you
    backup_codes TEXT NOT NULL,     -- the ten digests, serialized however you choose
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (user_id) REFERENCES signet_users(id) ON DELETE CASCADE
)`

	upsertTOTPState = `
INSERT INTO signet_totp_states (user_id, secret, backup_codes, verified)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id) DO UPDATE SET
    secret = EXCLUDED.secret,
    backup_codes = EXCLUDED.backup_codes,
    verified = EXCLUDED.verified`

	selectTOTPStateByUser = `
SELECT secret, backup_codes, verified
FROM signet_totp_states WHERE user_id = $1`

	deleteTOTPStateByUser = `
DELETE FROM signet_totp_states WHERE user_id = $1`
)

// Migrate creates the example's TOTP state table. The statement is
// idempotent, so repeated calls are safe.
func (s *totpStore) Migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, createTOTPStatesTable)
	return err
}

// Get returns the enrollment state for a User. A missing row answers
// signet.ErrNotFound — the service treats that as "not enrolled".
func (s *totpStore) Get(ctx context.Context, userID string) (*signet.TOTPState, error) {
	row := s.pool.QueryRow(ctx, selectTOTPStateByUser, userID)
	state := &signet.TOTPState{}
	var backupCodes string
	if err := row.Scan(&state.Secret, &backupCodes, &state.Verified); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, signet.ErrNotFound
		}
		return nil, err
	}
	state.BackupCodes = splitBackupCodes(backupCodes)
	return state, nil
}

// Put upserts the enrollment state: enrollment writes the pending row,
// the first successful code flips Verified, and each consumed backup code
// rewrites the remaining digests.
func (s *totpStore) Put(ctx context.Context, userID string, state *signet.TOTPState) error {
	_, err := s.pool.Exec(ctx, upsertTOTPState,
		userID, state.Secret, joinBackupCodes(state.BackupCodes), state.Verified)
	return err
}

// Delete removes the enrollment. Disabling Second factor is the only caller;
// deleting an already-removed row is harmless.
func (s *totpStore) Delete(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, deleteTOTPStateByUser, userID)
	return err
}

// joinBackupCodes serialises the digest list; an empty list stores "".
func joinBackupCodes(codes []string) string {
	return strings.Join(codes, ",")
}

// splitBackupCodes parses the stored digest list; "" reads back as nil.
func splitBackupCodes(stored string) []string {
	if stored == "" {
		return nil
	}
	return strings.Split(stored, ",")
}
