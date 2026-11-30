package main

// Tests for the example's Second factor wiring. The endpoint test walks the
// full TOTP flow over HTTP — enrol, confirm with a real code, then sign in to
// a Two-factor challenge — with the same in-memory stores the other endpoint
// tests use, mirroring the wiring in main.go. The Postgres store round-trips
// against SIGNET_TEST_DATABASE_URL, like the passkey and organization store
// tests: upsert semantics, digest round-trip, idempotent Delete and the
// ON DELETE CASCADE behind "deleting a User removes their enrollment".

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: TOTP requires HMAC-SHA1.
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// memoryTOTPStore is an in-memory TOTPStore for endpoint tests.
type memoryTOTPStore struct {
	mu     sync.Mutex
	states map[string]*signet.TOTPState
}

func newMemoryTOTPStore() *memoryTOTPStore {
	return &memoryTOTPStore{states: make(map[string]*signet.TOTPState)}
}

func (s *memoryTOTPStore) Get(_ context.Context, userID string) (*signet.TOTPState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.states[userID]
	if !ok {
		return nil, signet.ErrNotFound
	}
	clone := *state
	clone.BackupCodes = append([]string(nil), state.BackupCodes...)
	return &clone, nil
}

func (s *memoryTOTPStore) Put(_ context.Context, userID string, state *signet.TOTPState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := *state
	clone.BackupCodes = append([]string(nil), state.BackupCodes...)
	s.states[userID] = &clone
	return nil
}

func (s *memoryTOTPStore) Delete(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.states, userID)
	return nil
}

// verified reports whether a User's enrollment is confirmed.
func (s *memoryTOTPStore) verified(userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.states[userID]
	return ok && state.Verified
}

// totpCode computes the six-digit code a authenticator would show for the
// otpauth URI at the given instant.
func totpCode(t *testing.T, uri string, at time.Time) string {
	t.Helper()
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("parse URI: %v", err)
	}
	secret := parsed.Query().Get("secret")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	counter := uint64(at.Unix() / 30) //nolint:gosec // TOTP counters are non-negative in practice.
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000)
}

func TestTOTPFlowThroughEndpoints(t *testing.T) {
	clock := &testutil.Clock{At: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	states := newMemoryTOTPStore()
	cfg := testutil.NewConfig()
	cfg.Store = testutil.NewStore()
	cfg.Mailer = testutil.NewMailer()
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.PathPrefix = "/auth"
	cfg.TOTPStore = states
	cfg.TOTPKey = []byte("0123456789abcdef0123456789abcdef")
	cfg.Clock = clock
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	userID, sessionToken := passkeySession(t, client, "totp@example.com")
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

	// Enrol with the current password: the endpoint answers a totp_uri, the
	// confirmation challenge and ten backup codes.
	enable := post("/auth/enable-two-factor", `{"password":"correct horse"}`)
	if enable.Code != http.StatusOK {
		t.Fatalf("enable-two-factor status = %d, body = %s", enable.Code, enable.Body.String())
	}
	var enrolled struct {
		TOTPURI     string   `json:"totp_uri"`
		Challenge   string   `json:"challenge"`
		BackupCodes []string `json:"backup_codes"`
	}
	if err := json.Unmarshal(enable.Body.Bytes(), &enrolled); err != nil ||
		enrolled.TOTPURI == "" || enrolled.Challenge == "" || len(enrolled.BackupCodes) != 10 {
		t.Fatalf("enable-two-factor body = %s", enable.Body.String())
	}
	if states.verified(userID) {
		t.Fatal("enrollment must stay pending until a code is verified")
	}

	// Confirm with a real code from the otpauth secret: the state flips to
	// Verified and the response issues a Session.
	code := totpCode(t, enrolled.TOTPURI, clock.At)
	confirm := post("/auth/verify-two-factor",
		fmt.Sprintf(`{"challenge":%q,"code":%q}`, enrolled.Challenge, code))
	if confirm.Code != http.StatusOK {
		t.Fatalf("verify-two-factor status = %d, body = %s", confirm.Code, confirm.Body.String())
	}
	if !states.verified(userID) {
		t.Fatal("enrollment still pending after a verified code")
	}

	// The next sign-in now stops at a Two-factor challenge instead of a
	// Session; verifying the challenge completes the sign-in.
	signIn, err := client.SignIn(context.Background(), signet.SignInInput{
		Email: "totp@example.com", Password: "correct horse",
	})
	if err != nil {
		t.Fatalf("SignIn after enrolment: %v", err)
	}
	if signIn.SessionToken != "" || signIn.TwoFactorChallenge == "" {
		t.Fatalf("enrolled sign-in should return a challenge: %+v", signIn)
	}
	challenge := post("/auth/verify-two-factor",
		fmt.Sprintf(`{"challenge":%q,"code":%q}`, signIn.TwoFactorChallenge, totpCode(t, enrolled.TOTPURI, clock.At)))
	if challenge.Code != http.StatusOK {
		t.Fatalf("challenge verify status = %d, body = %s", challenge.Code, challenge.Body.String())
	}
	var session struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(challenge.Body.Bytes(), &session); err != nil || session.SessionToken == "" {
		t.Fatalf("challenge verify body = %s", challenge.Body.String())
	}
}

func TestTOTPStoreRoundTrip(t *testing.T) {
	dsn := os.Getenv("SIGNET_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set SIGNET_TEST_DATABASE_URL to exercise the Postgres TOTP store")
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
	store := newTOTPStore(pool)
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		"DELETE FROM signet_totp_states WHERE user_id LIKE 'totp-test-%'; DELETE FROM signet_users WHERE id LIKE 'totp-test-%'"); err != nil {
		t.Fatal(err)
	}

	// The state table references signet_users, so seed the User first.
	user := &signet.User{ID: "totp-test-user", Email: "totp-test@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := authStore.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, user.ID); err != signet.ErrNotFound {
		t.Fatalf("Get(missing) = %v, want ErrNotFound", err)
	}
	pending := &signet.TOTPState{
		Secret:      "encrypted-secret",
		BackupCodes: []string{"digest-1", "digest-2"},
		Verified:    false,
	}
	if err := store.Put(ctx, user.ID, pending); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get(ctx, user.ID)
	if err != nil || got.Secret != "encrypted-secret" ||
		len(got.BackupCodes) != 2 || got.BackupCodes[0] != "digest-1" || got.Verified {
		t.Fatalf("Get after pending Put = (%+v, %v)", got, err)
	}

	// Put upserts: the confirmation and every consumed backup code rewrite
	// the row in place.
	pending.Verified = true
	pending.BackupCodes = []string{"digest-2"}
	if err := store.Put(ctx, user.ID, pending); err != nil {
		t.Fatalf("Put after verify: %v", err)
	}
	confirmed, err := store.Get(ctx, user.ID)
	if err != nil || !confirmed.Verified || len(confirmed.BackupCodes) != 1 {
		t.Fatalf("Get after verified Put = (%+v, %v)", confirmed, err)
	}

	if err := store.Delete(ctx, user.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := store.Delete(ctx, user.ID); err != nil {
		t.Fatalf("Delete of a removed enrollment: %v", err)
	}
	if _, err := store.Get(ctx, user.ID); err != signet.ErrNotFound {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}

	// User deletion cascades: deleting the User removes their enrollment.
	if err := store.Put(ctx, user.ID, pending); err != nil {
		t.Fatal(err)
	}
	if err := authStore.DeleteUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, user.ID); err != signet.ErrNotFound {
		t.Fatalf("enrollment survives user deletion: %v", err)
	}
}
