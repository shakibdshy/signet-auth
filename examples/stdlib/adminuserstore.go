package main

// The admin user store backs the guarded admin-management endpoints with an
// application-owned view of the user population. Signet's required Store
// contract deliberately has no "list all Users" method — ordinary flows
// never need one — so this optional one-method adapter is all it takes to
// enable user listing. The rows become safe UserInfo values on the wire;
// no password verifiers or secrets ride along. An application that keeps
// its user population in its own schema would query that table here.

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
)

var _ signet.AdminUserStore = (*adminUserStore)(nil)

type adminUserStore struct {
	pool *pgxpool.Pool
}

func newAdminUserStore(pool *pgxpool.Pool) *adminUserStore {
	return &adminUserStore{pool: pool}
}

const selectAllUsersForAdmin = `
SELECT id, email, email_verified, name, avatar_url, disabled, created_at, updated_at
FROM signet_users ORDER BY created_at`

// ListUsersForAdmin backs GET /auth/admin-users. This example reads the
// bundled signet_users table so the demo keeps one user population; the
// same method could just as well project rows from an application-owned
// table. The endpoints calling it still require the users:* permissions,
// so wiring this store alone changes nothing until an Authorizer grants
// them — see the admin role in authorization.go.
func (s *adminUserStore) ListUsersForAdmin(ctx context.Context) ([]*signet.User, error) {
	rows, err := s.pool.Query(ctx, selectAllUsersForAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := make([]*signet.User, 0)
	for rows.Next() {
		user := &signet.User{}
		if err := rows.Scan(&user.ID, &user.Email, &user.EmailVerified,
			&user.Name, &user.AvatarURL, &user.Disabled, &user.CreatedAt, &user.UpdatedAt); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}
