package main

import (
	"context"
	"testing"
	"time"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
)

// exampleOrgStore is a test-only in-memory OrganizationStore with the same
// membership semantics as the Postgres store used by the running example.
type exampleOrgStore struct {
	members map[string]map[string]string // orgID -> userID -> role
}

var _ signet.OrganizationStore = (*exampleOrgStore)(nil)

func (s *exampleOrgStore) Create(_ context.Context, org *signet.Organization) error {
	s.members[org.ID] = map[string]string{org.OwnerID: "owner"}
	return nil
}

func (s *exampleOrgStore) List(context.Context, string) ([]*signet.Organization, error) {
	return nil, nil
}

func (s *exampleOrgStore) AddMember(_ context.Context, orgID, userID, role string) error {
	if s.members[orgID] == nil {
		s.members[orgID] = make(map[string]string)
	}
	s.members[orgID][userID] = role
	return nil
}

func (s *exampleOrgStore) RemoveMember(_ context.Context, orgID, userID string) error {
	delete(s.members[orgID], userID)
	return nil
}

func (s *exampleOrgStore) MemberRole(_ context.Context, orgID, userID string) (string, error) {
	role, ok := s.members[orgID][userID]
	if !ok {
		return "", signet.ErrNotFound
	}
	return role, nil
}

func (s *exampleOrgStore) SetMemberRole(_ context.Context, orgID, userID, role string) error {
	s.members[orgID][userID] = role
	return nil
}

func (s *exampleOrgStore) Members(context.Context, string) ([]*signet.MemberInfo, error) {
	return nil, nil
}

func TestNewAuthorizerGrantsOnlyOrgCreate(t *testing.T) {
	a := newAuthorizer("", nil)
	if !a.Authorize(context.Background(), "u1", "organizations", "create") {
		t.Fatal("user role must grant organizations:create")
	}
	for _, p := range []struct{ resource, action string }{
		{"users", "ban"}, {"users", "set-role"}, {"sessions", "revoke"},
		{"api-keys", "create"}, {"api-keys", "revoke"},
	} {
		if a.Authorize(context.Background(), "u1", p.resource, p.action) {
			t.Fatalf("user role must not grant %s:%s", p.resource, p.action)
		}
	}
	if roles := a.Roles(context.Background(), "u1"); len(roles) != 1 || roles[0] != "user" {
		t.Fatalf("roles = %v; want [user]", roles)
	}
}

func TestNewAuthorizerGrantsAdminByEmail(t *testing.T) {
	users := testutil.NewStore()
	ctx := context.Background()
	now := time.Now()
	for _, user := range []*signet.User{
		{ID: "admin-1", Email: "admin@example.com", CreatedAt: now, UpdatedAt: now},
		{ID: "plain-1", Email: "plain@example.com", CreatedAt: now, UpdatedAt: now},
	} {
		if err := users.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	a := newAuthorizer("admin@example.com", users)
	if roles := a.Roles(ctx, "admin-1"); len(roles) != 2 {
		t.Fatalf("demo admin roles = %v; want [user admin]", roles)
	}
	if !a.Authorize(ctx, "admin-1", "users", "ban") {
		t.Fatal("demo admin must grant users:ban")
	}
	if a.Authorize(ctx, "plain-1", "users", "ban") {
		t.Fatal("other users must stay deny-by-default")
	}
}

func TestNewAuthorizeInOwnerAdminOnly(t *testing.T) {
	store := &exampleOrgStore{members: map[string]map[string]string{
		"org1": {"owner1": "owner", "admin1": "admin", "member1": "member"},
	}}
	in := newAuthorizeIn(store)
	for _, user := range []string{"owner1", "admin1"} {
		for _, action := range []string{"member-add", "member-remove", "member-role"} {
			if !in.AuthorizeIn(context.Background(), user, "org1", "organizations", action) {
				t.Fatalf("%s denied organizations:%s", user, action)
			}
		}
	}
	for _, user := range []string{"member1", "outsider"} {
		if in.AuthorizeIn(context.Background(), user, "org1", "organizations", "member-add") {
			t.Fatalf("%s must be denied", user)
		}
	}
	if in.AuthorizeIn(context.Background(), "owner1", "org1", "organizations", "create") {
		t.Fatal("org-scoped policy must not grant global organizations:create")
	}
}
