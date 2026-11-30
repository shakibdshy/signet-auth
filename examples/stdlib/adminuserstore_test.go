package main

// Tests for the example's admin-management wiring. The Postgres test runs
// Signet's own AdminUserStore conformance suite against the example's store
// — the same suite an application-owned implementation is expected to pass —
// against SIGNET_TEST_DATABASE_URL (it truncates signet_users, so use a
// dedicated database). The endpoint test pins the authorization shape with
// the example's own authorizer: admin routes answer 403 for everyone until
// the demo admin email is configured, and the named User gets through.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
	"github.com/shakibdshy/signet-auth/store/conformance"
	"github.com/shakibdshy/signet-auth/store/postgres"
)

func TestAdminUserStoreConformance(t *testing.T) {
	dsn := os.Getenv("SIGNET_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set SIGNET_TEST_DATABASE_URL to exercise the Postgres admin user store")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	authStore := postgres.New(pool)
	if err := authStore.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// The conformance suite starts from an empty store; child tables cascade.
	if _, err := pool.Exec(ctx, "DELETE FROM signet_users"); err != nil {
		t.Fatal(err)
	}
	conformance.RunAdminUsers(t, func(_ *testing.T) (signet.AdminUserStore, func(context.Context, *signet.User) error) {
		return newAdminUserStore(pool), authStore.CreateUser
	})
}

func TestAdminEndpointsDenyByDefaultAndGrantByEmail(t *testing.T) {
	users := testutil.NewStore()
	// The example's own authorizer: admin role granted to the demo email only.
	cfg := testutil.NewConfig()
	cfg.Store = users
	cfg.Mailer = testutil.NewMailer()
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.PathPrefix = "/auth"
	cfg.AdminUserStore = &memoryAdminStore{users: users}
	cfg.Authorizer = newAuthorizer("admin@example.com", users)
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	adminToken := signInSession(t, client, "admin@example.com")
	memberToken := signInSession(t, client, "member@example.com")

	list := func(sessionToken string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/admin-users", nil)
		req.AddCookie(&http.Cookie{
			Name: "__Host-signet_session", Value: sessionToken,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		client.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Without the admin role the endpoint stays deny-by-default.
	if rec := list(memberToken); rec.Code != http.StatusForbidden {
		t.Fatalf("member status = %d, body = %s; want 403", rec.Code, rec.Body.String())
	}

	// The named demo admin lists the population through the AdminUserStore.
	rec := list(adminToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Users []struct {
			Email string `json:"email"`
		} `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed.Users) != 2 {
		t.Fatalf("admin-users body = %s", rec.Body.String())
	}
	seen := map[string]bool{}
	for _, user := range listed.Users {
		seen[user.Email] = true
	}
	if !seen["admin@example.com"] || !seen["member@example.com"] {
		t.Fatalf("admin-users missing members: %v", seen)
	}
}

// memoryAdminStore adapts the test store to the one-method contract.
type memoryAdminStore struct {
	users *testutil.Store
}

func (s *memoryAdminStore) ListUsersForAdmin(ctx context.Context) ([]*signet.User, error) {
	return s.users.ListUsersForAdmin(ctx)
}

// signInSession signs a user up and in, and returns the session token.
func signInSession(t *testing.T, client *signet.Client, email string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: email, Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp %s: %v", email, err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: email, Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn %s: %v", email, err)
	}
	return signIn.SessionToken
}
