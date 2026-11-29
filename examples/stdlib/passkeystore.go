package main

// The passkey store persists WebAuthn credentials in the example's own
// schema — the same bring-your-own-schema model as the organization store.
// The table matches the reference schema documented in the Passkeys guide:
// the row is keyed by the WebAuthn credential ID, the public key is stored as
// opaque bytes, and ON DELETE CASCADE makes user deletion remove credentials.

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
)

var _ signet.PasskeyStore = (*passkeyStore)(nil)

type passkeyStore struct {
	pool *pgxpool.Pool
}

func newPasskeyStore(pool *pgxpool.Pool) *passkeyStore {
	return &passkeyStore{pool: pool}
}

const (
	createPasskeyCredentialsTable = `
CREATE TABLE IF NOT EXISTS signet_passkey_credentials (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    aaguid TEXT NOT NULL DEFAULT '',
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '',
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (user_id) REFERENCES signet_users(id) ON DELETE CASCADE
)`

	createPasskeyCredentialsUserIndex = `
CREATE INDEX IF NOT EXISTS idx_signet_passkeys_user ON signet_passkey_credentials(user_id)`

	upsertPasskeyCredential = `
INSERT INTO signet_passkey_credentials
    (id, user_id, public_key, aaguid, sign_count, transports,
     backup_eligible, backup_state, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO UPDATE SET
    user_id = EXCLUDED.user_id,
    public_key = EXCLUDED.public_key,
    aaguid = EXCLUDED.aaguid,
    sign_count = EXCLUDED.sign_count,
    transports = EXCLUDED.transports,
    backup_eligible = EXCLUDED.backup_eligible,
    backup_state = EXCLUDED.backup_state,
    created_at = EXCLUDED.created_at`

	selectPasskeyCredentialsByUser = `
SELECT id, user_id, public_key, aaguid, sign_count, transports,
       backup_eligible, backup_state, created_at
FROM signet_passkey_credentials WHERE user_id = $1`

	selectPasskeyCredentialByID = `
SELECT id, user_id, public_key, aaguid, sign_count, transports,
       backup_eligible, backup_state, created_at
FROM signet_passkey_credentials WHERE id = $1`

	updatePasskeyCredential = `
UPDATE signet_passkey_credentials
SET user_id = $2, public_key = $3, aaguid = $4, sign_count = $5,
    transports = $6, backup_eligible = $7, backup_state = $8, created_at = $9
WHERE id = $1`

	deletePasskeyCredential = `
DELETE FROM signet_passkey_credentials WHERE id = $1`
)

// Migrate creates the example's passkey credential table. Every statement is
// idempotent, so repeated calls are safe.
func (s *passkeyStore) Migrate(ctx context.Context) error {
	for _, statement := range []string{
		createPasskeyCredentialsTable,
		createPasskeyCredentialsUserIndex,
	} {
		if _, err := s.pool.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// CreateCredential persists one credential. Re-enrolling an authenticator
// overwrites its previous record, because a credential ID is stable per
// authenticator and Relying party.
func (s *passkeyStore) CreateCredential(ctx context.Context, c *signet.WebAuthnCredential) error {
	_, err := s.pool.Exec(ctx, upsertPasskeyCredential,
		c.ID, c.UserID, c.PublicKey, c.AAGUID, c.SignCount,
		joinTransports(c.Transports), c.BackupEligible, c.BackupState, c.CreatedAt)
	return err
}

func (s *passkeyStore) CredentialsByUser(ctx context.Context, userID string) ([]*signet.WebAuthnCredential, error) {
	rows, err := s.pool.Query(ctx, selectPasskeyCredentialsByUser, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	credentials := make([]*signet.WebAuthnCredential, 0)
	for rows.Next() {
		credential, err := scanPasskeyCredential(rows)
		if err != nil {
			return nil, err
		}
		credentials = append(credentials, credential)
	}
	return credentials, rows.Err()
}

func (s *passkeyStore) CredentialByID(ctx context.Context, id string) (*signet.WebAuthnCredential, error) {
	row := s.pool.QueryRow(ctx, selectPasskeyCredentialByID, id)
	credential, err := scanPasskeyCredential(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, signet.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return credential, nil
}

// UpdateCredential rewrites the stored record; Signet rotates the signature
// counter and backup flags on every successful ceremony.
func (s *passkeyStore) UpdateCredential(ctx context.Context, c *signet.WebAuthnCredential) error {
	tag, err := s.pool.Exec(ctx, updatePasskeyCredential,
		c.ID, c.UserID, c.PublicKey, c.AAGUID, c.SignCount,
		joinTransports(c.Transports), c.BackupEligible, c.BackupState, c.CreatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return signet.ErrNotFound
	}
	return nil
}

// DeleteCredential removes one credential. Removing an already-removed
// credential is not an error; the service checks existence first.
func (s *passkeyStore) DeleteCredential(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, deletePasskeyCredential, id)
	return err
}

// rowScanner accepts both a pgx.Row and a pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanPasskeyCredential scans one credential row from either a Query or a
// QueryRow.
func scanPasskeyCredential(row rowScanner) (*signet.WebAuthnCredential, error) {
	credential := &signet.WebAuthnCredential{}
	var transports string
	if err := row.Scan(&credential.ID, &credential.UserID, &credential.PublicKey, &credential.AAGUID,
		&credential.SignCount, &transports, &credential.BackupEligible, &credential.BackupState, &credential.CreatedAt); err != nil {
		return nil, err
	}
	credential.Transports = splitTransports(transports)
	return credential, nil
}

// joinTransports serialises the transports list; an empty list stores "".
func joinTransports(transports []string) string {
	return strings.Join(transports, ",")
}

// splitTransports parses the stored transports list; "" reads back as nil.
func splitTransports(stored string) []string {
	if stored == "" {
		return nil
	}
	return strings.Split(stored, ",")
}
