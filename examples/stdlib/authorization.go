package main

import (
	"context"

	"github.com/shakibdshy/signet-auth"
)

// newAuthorizer grants organization creation to the ordinary user role. Every
// other permission remains ungranted, so those routes stay deny-by-default —
// unless SIGNET_ADMIN_EMAIL names a User: the roles callback resolves that
// User's email on every check and adds the admin role for them, demonstrating
// application-managed roles (Signet never stores roles itself; the
// Authorizer's role seam is yours).
//
// The admin role carries the guarded admin-management permissions that work
// against the bundled Store and the example's AdminUserStore. Granting
// PermissionUsersSetRole additionally requires wiring Config.RoleWriter, so
// it stays out of the demo set.
func newAuthorizer(demoAdminEmail string, store signet.Store) signet.Authorizer {
	roles := func(ctx context.Context, userID string) []string {
		assigned := []string{"user"}
		if demoAdminEmail == "" {
			return assigned
		}
		if user, err := store.UserByID(ctx, userID); err == nil && user.Email == demoAdminEmail {
			assigned = append(assigned, "admin")
		}
		return assigned
	}
	return signet.NewMemoryAuthorizer(
		signet.RoleStatements{
			"user":  {signet.PermissionOrgsCreate},
			"admin": {signet.PermissionUsersBan, signet.PermissionUsersImpersonate, signet.PermissionSessionsRevoke},
		},
		roles,
	)
}

// newAuthorizeIn returns Signet's built-in organization policy: member-add,
// member-remove and member-role go to the organization's owners and admins,
// re-reading membership on every check. Signet also installs this policy
// automatically when AuthorizeIn is unset; the example wires it explicitly so
// the seam stays visible.
func newAuthorizeIn(store signet.OrganizationStore) signet.AuthorizeIn {
	return signet.NewOrgAuthorizeIn(store)
}
