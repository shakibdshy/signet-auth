package main

// Tests for the example's passkey wiring. The Postgres store round-trips
// against SIGNET_TEST_DATABASE_URL, like the organization store test. The
// endpoint test pins the reason the deployed demo used to fail: with Passkeys
// unconfigured every passkey endpoint answers 403 for everyone, and with it
// configured an authenticated user registers, lists and deletes without any
// permission involved — the library gates these endpoints by enabled config,
// a fresh Session and session-matches-user, never by Authorizer permissions.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
	"github.com/shakibdshy/signet-auth/store/postgres"
)

var _ signet.PasskeyStore = (*passkeyStore)(nil)

// memoryPasskeyStore is an in-memory PasskeyStore for endpoint tests.
type memoryPasskeyStore struct {
	mu    sync.Mutex
	creds map[string]*signet.WebAuthnCredential
}

func newMemoryPasskeyStore() *memoryPasskeyStore {
	return &memoryPasskeyStore{creds: make(map[string]*signet.WebAuthnCredential)}
}

func (s *memoryPasskeyStore) CreateCredential(_ context.Context, c *signet.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds[c.ID] = c
	return nil
}

func (s *memoryPasskeyStore) CredentialsByUser(_ context.Context, userID string) ([]*signet.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	credentials := make([]*signet.WebAuthnCredential, 0)
	for _, credential := range s.creds {
		if credential.UserID == userID {
			credentials = append(credentials, credential)
		}
	}
	return credentials, nil
}

func (s *memoryPasskeyStore) CredentialByID(_ context.Context, id string) (*signet.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if credential, ok := s.creds[id]; ok {
		return credential, nil
	}
	return nil, signet.ErrNotFound
}

func (s *memoryPasskeyStore) UpdateCredential(_ context.Context, c *signet.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.creds[c.ID]; !ok {
		return signet.ErrNotFound
	}
	s.creds[c.ID] = c
	return nil
}

func (s *memoryPasskeyStore) DeleteCredential(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.creds, id)
	return nil
}

// passkeyConfig wires the example's passkey configuration onto a testutil
// baseline, mirroring main.go.
func passkeyConfig(t *testing.T, store signet.PasskeyStore) signet.Config {
	t.Helper()
	cfg := testutil.NewConfig()
	cfg.Store = testutil.NewStore()
	cfg.Mailer = testutil.NewMailer()
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.PathPrefix = "/auth"
	cfg.Passkeys = &signet.PasskeysConfig{
		RPID:          "example.com",
		RPDisplayName: "Signet demo",
		RPOrigins:     []string{"https://example.com"},
		Store:         store,
	}
	return cfg
}

// passkeySession signs a user up and in, and returns the user ID and session
// token. The session is fresh, which passkey registration requires.
func passkeySession(t *testing.T, client *signet.Client, email string) (string, string) {
	t.Helper()
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: email, Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp %s: %v", email, err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: email, Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn %s: %v", email, err)
	}
	return signIn.User.ID, signIn.SessionToken
}

// csrfFor fetches a CSRF token and its cookie, as a browser would.
func csrfFor(t *testing.T, client *signet.Client) (string, *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/csrf-token", nil)
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("csrf token status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token == "" {
		t.Fatalf("csrf token body = %s", rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if strings.Contains(cookie.Name, "csrf") {
			return body.Token, cookie
		}
	}
	t.Fatalf("csrf-token response set no csrf cookie: %v", rec.Result().Cookies())
	return "", nil
}

func TestPasskeyEndpointsForAuthenticatedUser(t *testing.T) {
	passkeys := newMemoryPasskeyStore()
	client, err := signet.New(passkeyConfig(t, passkeys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	userID, sessionToken := passkeySession(t, client, "passkey@example.com")
	sessionCookie := &http.Cookie{
		Name: "__Host-signet_session", Value: sessionToken,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
	csrfToken, csrfCookie := csrfFor(t, client)
	post := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.AddCookie(sessionCookie)
		req.AddCookie(csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfToken)
		client.Handler().ServeHTTP(rec, req)
		return rec
	}
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(sessionCookie)
		client.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Register-begin answers ceremony options, never 403 for the owner.
	begin := post("/auth/passkeys/register-begin", `{}`)
	if begin.Code != http.StatusOK {
		t.Fatalf("register-begin status = %d, body = %s", begin.Code, begin.Body.String())
	}
	var ceremony struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(begin.Body.Bytes(), &ceremony); err != nil || ceremony.Token == "" {
		t.Fatalf("register-begin body = %s", begin.Body.String())
	}

	// List answers without 403 and is empty before any enrollment.
	list := get("/auth/passkeys")
	if list.Code != http.StatusOK {
		t.Fatalf("passkeys list status = %d, body = %s", list.Code, list.Body.String())
	}
	if !strings.Contains(list.Body.String(), `"passkeys":[]`) {
		t.Fatalf("passkeys list body = %s, want an empty passkeys array", list.Body.String())
	}

	// Delete an owned credential: seed one for the session's user, then
	// delete it through the endpoint and see the list drain. The handler
	// derives the user from the Session, so the body needs only the id.
	if err := passkeys.CreateCredential(context.Background(), &signet.WebAuthnCredential{
		ID: "cred-1", UserID: userID, AAGUID: "test-aaguid", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
	if listed := get("/auth/passkeys"); listed.Code != http.StatusOK ||
		!strings.Contains(listed.Body.String(), `"id":"cred-1"`) {
		t.Fatalf("passkeys list body = %s, want the seeded credential", listed.Body.String())
	}
	if deleted := post("/auth/passkeys/delete", `{"credential_id":"cred-1"}`); deleted.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", deleted.Code, deleted.Body.String())
	}
	if listed := get("/auth/passkeys"); listed.Code != http.StatusOK ||
		!strings.Contains(listed.Body.String(), `"passkeys":[]`) {
		t.Fatalf("passkeys list after delete = %s, want empty", listed.Body.String())
	}

	// With Passkeys unconfigured the endpoints stay 403 for everyone — the
	// exact failure the deployed demo shipped before this wiring existed.
	disabledCfg := testutil.NewConfig()
	disabledCfg.Store = testutil.NewStore()
	disabledCfg.Mailer = testutil.NewMailer()
	disabledCfg.RateLimiter = &testutil.Limiter{Allowed: true}
	disabledCfg.PathPrefix = "/auth"
	disabled, err := signet.New(disabledCfg)
	if err != nil {
		t.Fatalf("New disabled: %v", err)
	}
	_, disabledToken := passkeySession(t, disabled, "disabled@example.com")
	disabledCSRFToken, disabledCSRFCookie := csrfFor(t, disabled)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/passkeys/register-begin", strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{
		Name: "__Host-signet_session", Value: disabledToken,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	req.AddCookie(disabledCSRFCookie)
	req.Header.Set("X-CSRF-Token", disabledCSRFToken)
	disabled.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "forbidden") {
		t.Fatalf("disabled register-begin status = %d, body = %s; want 403 forbidden",
			rec.Code, rec.Body.String())
	}
}

func TestPasskeyStoreRoundTrip(t *testing.T) {
	dsn := os.Getenv("SIGNET_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set SIGNET_TEST_DATABASE_URL to exercise the Postgres passkey store")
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
	store := newPasskeyStore(pool)
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		"DELETE FROM signet_passkey_credentials WHERE id LIKE 'pk-test-%'; DELETE FROM signet_users WHERE id LIKE 'pk-test-%'"); err != nil {
		t.Fatal(err)
	}

	// The credential table references signet_users, so seed the User first.
	user := &signet.User{ID: "pk-test-user", Email: "pk-test@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := authStore.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	credential := &signet.WebAuthnCredential{
		ID: "pk-test-cred", UserID: user.ID, PublicKey: []byte{1, 2, 3},
		AAGUID: "test-aaguid", SignCount: 1, Transports: []string{"internal", "hybrid"},
		BackupEligible: true, BackupState: false, CreatedAt: time.Now(),
	}
	if err := store.CreateCredential(ctx, credential); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	byUser, err := store.CredentialsByUser(ctx, user.ID)
	if err != nil || len(byUser) != 1 || byUser[0].ID != credential.ID {
		t.Fatalf("CredentialsByUser = (%v, %v)", byUser, err)
	}
	if len(byUser[0].Transports) != 2 || byUser[0].Transports[0] != "internal" {
		t.Fatalf("transports round-trip = %v", byUser[0].Transports)
	}
	byID, err := store.CredentialByID(ctx, credential.ID)
	if err != nil || byID.AAGUID != credential.AAGUID || string(byID.PublicKey) != string(credential.PublicKey) {
		t.Fatalf("CredentialByID = (%v, %v)", byID, err)
	}
	credential.SignCount = 5
	if err := store.UpdateCredential(ctx, credential); err != nil {
		t.Fatalf("UpdateCredential: %v", err)
	}
	updated, err := store.CredentialByID(ctx, credential.ID)
	if err != nil || updated.SignCount != 5 {
		t.Fatalf("after UpdateCredential = (%v, %v)", updated, err)
	}
	if _, err := store.CredentialByID(ctx, "pk-test-missing"); err == nil {
		t.Fatal("CredentialByID(missing) error = nil, want ErrNotFound")
	}
	if err := store.DeleteCredential(ctx, credential.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if err := store.DeleteCredential(ctx, credential.ID); err != nil {
		t.Fatalf("DeleteCredential of a removed credential: %v", err)
	}
	if byUser, err := store.CredentialsByUser(ctx, user.ID); err != nil || len(byUser) != 0 {
		t.Fatalf("CredentialsByUser after delete = (%v, %v)", byUser, err)
	}
	// User deletion cascades: deleting the User removes their credentials.
	other := &signet.WebAuthnCredential{ID: "pk-test-cred-2", UserID: user.ID, PublicKey: []byte{9}, CreatedAt: time.Now()}
	if err := store.CreateCredential(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := authStore.DeleteUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if byUser, err := store.CredentialsByUser(ctx, user.ID); err != nil || len(byUser) != 0 {
		t.Fatalf("credentials survive user deletion = (%v, %v)", byUser, err)
	}
}
