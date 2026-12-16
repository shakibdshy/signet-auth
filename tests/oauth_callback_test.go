package tests

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
)

func stateFromURL(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	return parsed.Query().Get("state")
}

func oauthCallbackClient(t *testing.T, provider signet.OAuthProvider) (*signet.Client, *testutil.Store) {
	t.Helper()
	store := testutil.NewStore()
	cfg := testutil.NewConfig()
	cfg.Store = store
	cfg.Mailer = fakeMailer{}
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.OAuth = &signet.OAuthConfig{
		Providers:        []signet.OAuthProvider{provider},
		RedirectBaseURL:  "https://app.example.com",
		AllowedRedirects: []string{"https://app.example.com/dashboard"},
		StateKey:         make([]byte, 32),
	}
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client, store
}

func startOAuth(t *testing.T, client *signet.Client) string {
	t.Helper()
	result, err := client.OAuthStart(context.Background(), signet.OAuthStartInput{
		Provider: "google", Redirect: "https://app.example.com/dashboard",
	})
	if err != nil {
		t.Fatalf("OAuthStart: %v", err)
	}
	return stateFromURL(t, result.URL)
}

func TestOAuthCallbackCreatesUserWithVerifiedEmail(t *testing.T) {
	client, store := oauthCallbackClient(t, fakeOAuthProvider{name: "google"})
	state := startOAuth(t, client)
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{Code: "code", State: state})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if !result.User.EmailVerified || result.User.Email != "user@example.com" {
		t.Errorf("User = %+v, want verified email", result.User)
	}
	accounts, err := store.AccountsForUser(context.Background(), result.User.ID)
	if err != nil || len(accounts) != 1 || accounts[0].Provider != "google" || accounts[0].PasswordHash != "" {
		t.Fatalf("Accounts = (%v, %v), want one provider Account", accounts, err)
	}
	if len(store.Sessions) != 1 {
		t.Errorf("sessions = %d, want 1", len(store.Sessions))
	}
}

func TestOAuthCallbackStoresProviderDisplayName(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "user@example.com", EmailVerified: true, Name: "Ada Lovelace",
		AvatarURL: "https://example.com/ada.png",
	}}
	client, store := oauthCallbackClient(t, provider)
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if result.User.Name != "Ada Lovelace" {
		t.Errorf("User.Name = %q, want the provider display name", result.User.Name)
	}
	if result.User.AvatarURL != "https://example.com/ada.png" {
		t.Errorf("User.AvatarURL = %q, want the provider avatar URL", result.User.AvatarURL)
	}
	stored, err := store.UserByID(context.Background(), result.User.ID)
	if err != nil || stored.Name != "Ada Lovelace" || stored.AvatarURL != "https://example.com/ada.png" {
		t.Errorf("stored User = (%q, %q) (err %v), want persisted display hints", stored.Name, stored.AvatarURL, err)
	}
}

func TestOAuthCallbackBackfillsOnlyEmptyDisplayName(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "user@example.com", EmailVerified: true, Name: "Provider Name",
		AvatarURL: "https://example.com/provider.png",
	}}

	// Empty display name: backfilled from the provider assertion.
	client, store := oauthCallbackClient(t, provider)
	if _, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "password123",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if result.User.Name != "Provider Name" {
		t.Errorf("backfilled User.Name = %q, want Provider Name", result.User.Name)
	}
	if result.User.AvatarURL != "https://example.com/provider.png" {
		t.Errorf("backfilled User.AvatarURL = %q, want provider avatar", result.User.AvatarURL)
	}
	if stored, _ := store.UserByID(context.Background(), result.User.ID); stored.Name != "Provider Name" || stored.AvatarURL != "https://example.com/provider.png" {
		t.Errorf("stored User = (%q, %q), want backfill persisted", stored.Name, stored.AvatarURL)
	}

	// User-chosen display name: never overwritten by the provider assertion.
	client, store = oauthCallbackClient(t, provider)
	if _, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "password123", Name: "Chosen Name",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err = client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if result.User.Name != "Chosen Name" {
		t.Errorf("User.Name = %q, want the user-chosen name preserved", result.User.Name)
	}
	if stored, _ := store.UserByID(context.Background(), result.User.ID); stored.Name != "Chosen Name" {
		t.Errorf("stored User.Name = %q, want Chosen Name preserved", stored.Name)
	}

	// User-chosen avatar: never overwritten by the provider assertion.
	client, store = oauthCallbackClient(t, provider)
	seeded := &signet.User{
		ID: "seed-user", Email: "user@example.com", Name: "Chosen Name",
		AvatarURL: "https://example.com/chosen.png",
	}
	if err := store.CreateUser(context.Background(), seeded); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	result, err = client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if result.User.AvatarURL != "https://example.com/chosen.png" {
		t.Errorf("User.AvatarURL = %q, want the user-chosen avatar preserved", result.User.AvatarURL)
	}
}

func TestOAuthCallbackBackfillsWhitespaceOnlyDisplayName(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "user@example.com", EmailVerified: true, Name: "Provider Name",
	}}
	client, _ := oauthCallbackClient(t, provider)
	if _, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "password123", Name: "   ",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil {
		t.Fatalf("OAuthCallback = (%v, %v)", result, err)
	}
	if result.User.Name != "Provider Name" {
		t.Errorf("User.Name = %q, want whitespace treated as empty and backfilled", result.User.Name)
	}
}

// failingUpdateStore fails UpdateUser so display-hint backfill persistence
// errors can be exercised: sign-in must still succeed.
type failingUpdateStore struct{ *testutil.Store }

func (failingUpdateStore) UpdateUser(_ context.Context, _ *signet.User) error {
	return errors.New("store unavailable")
}

func TestOAuthCallbackDisplayHintFailureDoesNotFailSignIn(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "user@example.com", EmailVerified: true, Name: "Provider Name",
		AvatarURL: "https://example.com/provider.png",
	}}
	cfg := testutil.NewConfig()
	cfg.Store = failingUpdateStore{testutil.NewStore()}
	cfg.Mailer = fakeMailer{}
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.OAuth = &signet.OAuthConfig{
		Providers:        []signet.OAuthProvider{provider},
		RedirectBaseURL:  "https://app.example.com",
		AllowedRedirects: []string{"https://app.example.com/dashboard"},
		StateKey:         make([]byte, 32),
	}
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "password123",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.User == nil || result.SessionToken == "" {
		t.Fatalf("OAuthCallback = (%v, %v), want sign-in to succeed despite backfill failure", result, err)
	}
	if result.User.Name != "" {
		t.Errorf("User.Name = %q, want empty when backfill persistence failed", result.User.Name)
	}
}

func TestOAuthCallbackAutoLinksExistingUser(t *testing.T) {
	client, store := oauthCallbackClient(t, fakeOAuthProvider{name: "google"})
	existing, err := client.SignUp(context.Background(), signet.SignUpInput{Email: "user@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	state := startOAuth(t, client)
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{Code: "code", State: state})
	if err != nil || result.User == nil || result.User.ID != existing.User.ID {
		t.Fatalf("OAuthCallback = (%v, %v), want the existing User", result, err)
	}
	accounts, _ := store.AccountsForUser(context.Background(), existing.User.ID)
	if len(accounts) != 2 {
		t.Errorf("Accounts = %d, want credential and provider Accounts", len(accounts))
	}
}

func TestOAuthCallbackRequiresExplicitLinkForUnverifiedEmail(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "unverified@example.com", EmailVerified: false,
	}}
	client, store := oauthCallbackClient(t, provider)
	state := startOAuth(t, client)
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{Code: "code", State: state})
	if err != nil || result.User != nil || result.LinkToken == "" {
		t.Fatalf("OAuthCallback = (%v, %v), want a link token and no User", result, err)
	}
	if len(store.Users) != 0 {
		t.Errorf("users = %d, want none for an unverified email", len(store.Users))
	}
	user, err := client.SignUp(context.Background(), signet.SignUpInput{Email: "owner@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	if err := client.LinkOAuthAccount(context.Background(), signet.LinkOAuthAccountInput{
		UserID: user.User.ID, LinkToken: result.LinkToken,
	}); err != nil {
		t.Fatalf("LinkOAuthAccount: %v", err)
	}
	if err := client.LinkOAuthAccount(context.Background(), signet.LinkOAuthAccountInput{
		UserID: user.User.ID, LinkToken: result.LinkToken,
	}); !errors.Is(err, signet.ErrTokenInvalid) {
		t.Fatalf("replayed link token error = %v, want ErrTokenInvalid", err)
	}
}

func TestOAuthLinkBackfillsDisplayHints(t *testing.T) {
	provider := fakeOAuthProvider{name: "google", identity: &signet.OAuthIdentity{
		Provider: "google", ProviderUserID: "provider-user",
		Email: "unverified@example.com", EmailVerified: false,
		Name: "Provider Name", AvatarURL: "https://example.com/provider.png",
	}}

	// Empty display fields are filled from the linked provider identity.
	client, store := oauthCallbackClient(t, provider)
	user, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "owner@example.com", Password: "password123",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.LinkToken == "" {
		t.Fatalf("OAuthCallback = (%v, %v), want a link token", result, err)
	}
	if err := client.LinkOAuthAccount(context.Background(), signet.LinkOAuthAccountInput{
		UserID: user.User.ID, LinkToken: result.LinkToken,
	}); err != nil {
		t.Fatalf("LinkOAuthAccount: %v", err)
	}
	stored, err := store.UserByID(context.Background(), user.User.ID)
	if err != nil || stored.Name != "Provider Name" || stored.AvatarURL != "https://example.com/provider.png" {
		t.Errorf("stored User = (%q, %q) (err %v), want link backfilled hints", stored.Name, stored.AvatarURL, err)
	}

	// User-chosen values are preserved at linking time.
	client, store = oauthCallbackClient(t, provider)
	seeded := &signet.User{
		ID: "seed-owner", Email: "owner@example.com", Name: "Chosen Name",
		AvatarURL: "https://example.com/chosen.png",
	}
	if err := store.CreateUser(context.Background(), seeded); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	result, err = client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{
		Code: "code", State: startOAuth(t, client),
	})
	if err != nil || result.LinkToken == "" {
		t.Fatalf("OAuthCallback = (%v, %v), want a link token", result, err)
	}
	if err := client.LinkOAuthAccount(context.Background(), signet.LinkOAuthAccountInput{
		UserID: seeded.ID, LinkToken: result.LinkToken,
	}); err != nil {
		t.Fatalf("LinkOAuthAccount: %v", err)
	}
	stored, err = store.UserByID(context.Background(), seeded.ID)
	if err != nil || stored.Name != "Chosen Name" || stored.AvatarURL != "https://example.com/chosen.png" {
		t.Errorf("stored User = (%q, %q) (err %v), want chosen hints preserved", stored.Name, stored.AvatarURL, err)
	}
}

func TestOAuthCallbackRejectsTamperedState(t *testing.T) {
	client, _ := oauthCallbackClient(t, fakeOAuthProvider{name: "google"})
	_, err := client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{Code: "code", State: "tampered"})
	if !errors.Is(err, signet.ErrOAuthInvalidState) {
		t.Fatalf("OAuthCallback error = %v, want ErrOAuthInvalidState", err)
	}
}

func TestOAuthCallbackHTTPRedirectsWithSession(t *testing.T) {
	client, _ := oauthCallbackClient(t, fakeOAuthProvider{name: "google"})
	state := startOAuth(t, client)
	req := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "https://app.example.com/dashboard" {
		t.Errorf("Location = %q", rec.Header().Get("Location"))
	}
	if findCookie(rec.Result().Cookies(), "__Host-signet_session") == nil {
		t.Error("expected a session cookie")
	}
}

func TestOAuthCallbackRateLimited(t *testing.T) {
	cfg := testutil.NewConfig()
	cfg.Store = testutil.NewStore()
	cfg.Mailer = fakeMailer{}
	cfg.RateLimiter = &testutil.Limiter{Allowed: false}
	cfg.OAuth = &signet.OAuthConfig{
		Providers:        []signet.OAuthProvider{fakeOAuthProvider{name: "google"}},
		RedirectBaseURL:  "https://app.example.com",
		AllowedRedirects: []string{"https://app.example.com/dashboard"},
		StateKey:         make([]byte, 32),
	}
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.OAuthCallback(context.Background(), signet.OAuthCallbackInput{Code: "code", State: "state"})
	if !errors.Is(err, signet.ErrRateLimited) {
		t.Fatalf("OAuthCallback error = %v, want ErrRateLimited", err)
	}
}
