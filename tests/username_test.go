package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
)

func usernameClient(t *testing.T, configure func(*signet.Config)) (*signet.Client, *testutil.Store) {
	t.Helper()
	store := testutil.NewStore()
	cfg := testutil.NewConfig()
	cfg.Store = store
	cfg.Mailer = testutil.NewMailer()
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	if configure != nil {
		configure(&cfg)
	}
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client, store
}

func TestUsernameSignUpAndSignIn(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "Ada.Lovelace",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	accounts, _ := store.AccountsForUser(ctx, signUp.User.ID)
	var found bool
	for _, account := range accounts {
		if account.Provider == "username" && account.ProviderUserID == "ada.lovelace" {
			found = true
		}
	}
	if !found {
		t.Fatalf("username Account missing: %+v", accounts)
	}
	result, err := client.SignIn(ctx, signet.SignInInput{Username: "ADA.LOVELACE", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn by username: %v", err)
	}
	if result.User.ID != signUp.User.ID || result.SessionToken == "" {
		t.Fatalf("result = %+v", result)
	}
}

func TestUsernameSignInIsCaseInsensitiveAndGenericOnFailure(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	for _, name := range []string{"ada", "ADA", "Ada"} {
		if _, err := client.SignIn(ctx, signet.SignInInput{Username: name, Password: "correct horse"}); err != nil {
			t.Fatalf("SignIn %q: %v", name, err)
		}
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "ada", Password: "wrong password"}); !errors.Is(err, signet.ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "missing", Password: "wrong password"}); !errors.Is(err, signet.ErrInvalidCredentials) {
		t.Fatalf("unknown username error = %v", err)
	}
}

func TestUsernameDuplicateRejected(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	for i, email := range []string{"one@example.com", "two@example.com"} {
		in := signet.SignUpInput{Email: email, Password: "correct horse", Username: "taken"}
		_, err := client.SignUp(ctx, in)
		if i == 0 && err != nil {
			t.Fatalf("first SignUp: %v", err)
		}
		if i == 1 && !errors.Is(err, signet.ErrUsernameTaken) {
			t.Fatalf("duplicate error = %v, want ErrUsernameTaken", err)
		}
	}
}

func TestSignInRejectsBothIdentifiers(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	_, err := client.SignIn(ctx, signet.SignInInput{
		Email: "user@example.com", Username: "ada", Password: "correct horse",
	})
	if !errors.Is(err, signet.ErrInvalidEmail) {
		t.Fatalf("error = %v, want ErrInvalidEmail", err)
	}
}

func TestInvalidUsernameUsesDedicatedSentinel(t *testing.T) {
	client, _ := usernameClient(t, nil)
	_, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ab",
	})
	if !errors.Is(err, signet.ErrInvalidUsername) {
		t.Fatalf("error = %v, want ErrInvalidUsername", err)
	}
}

func TestUsernameValidationAndReservedNames(t *testing.T) {
	client, _ := usernameClient(t, func(cfg *signet.Config) {
		cfg.Username = &signet.UsernameConfig{Reserved: []string{"admin"}}
	})
	ctx := context.Background()
	for _, name := range []string{"ab", "has space", "bad-name", "admin"} {
		if _, err := client.SignUp(ctx, signet.SignUpInput{
			Email: name + "@example.com", Password: "correct horse", Username: name,
		}); err == nil {
			t.Errorf("username %q should be rejected", name)
		}
	}
}

func setUsernameSession(t *testing.T, client *signet.Client, email, password string) (string, string) {
	t.Helper()
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{Email: email, Password: password})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: email, Password: password})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	return signUp.User.ID, signIn.SessionToken
}

func TestSetUsernameAddsToUserWithoutOne(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	userID, sessionToken := setUsernameSession(t, client, "user@example.com", "correct horse")

	result, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: userID, SessionToken: sessionToken, Username: "Ada.Lovelace",
	})
	if err != nil {
		t.Fatalf("SetUsername: %v", err)
	}
	if result.Username != "ada.lovelace" {
		t.Fatalf("result = %+v, want normalized ada.lovelace", result)
	}
	accounts, _ := store.AccountsForUser(ctx, userID)
	if countUsernameAccounts(accounts) != 1 {
		t.Fatalf("username accounts = %d, want 1 (%+v)", countUsernameAccounts(accounts), accounts)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{
		Username: "ADA.LOVELACE", Password: "correct horse",
	}); err != nil {
		t.Fatalf("SignIn by new username: %v", err)
	}
}

func TestSetUsernameReplacesAndAudits(t *testing.T) {
	sink := &fakeAuditSink{}
	client, store := usernameClient(t, func(cfg *signet.Config) { cfg.AuditSink = sink })
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: "user@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	result, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: signUp.User.ID, SessionToken: signIn.SessionToken, Username: "Grace.Hopper",
	})
	if err != nil {
		t.Fatalf("SetUsername: %v", err)
	}
	if result.Username != "grace.hopper" {
		t.Fatalf("result = %+v", result)
	}
	accounts, _ := store.AccountsForUser(ctx, signUp.User.ID)
	if countUsernameAccounts(accounts) != 1 {
		t.Fatalf("username accounts = %d, want 1 (%+v)", countUsernameAccounts(accounts), accounts)
	}
	for _, account := range accounts {
		if account.Provider == "username" && account.ProviderUserID != "grace.hopper" {
			t.Fatalf("stale username account remains: %+v", account)
		}
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "ada", Password: "correct horse"}); !errors.Is(err, signet.ErrInvalidCredentials) {
		t.Fatalf("old username error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "grace.hopper", Password: "correct horse"}); err != nil {
		t.Fatalf("new username sign-in: %v", err)
	}
	if !hasEvent(sink.names(), "username_set") {
		t.Fatalf("audit events = %v, want username_set", sink.names())
	}
}

func TestSetUsernameSameNameIsNoOp(t *testing.T) {
	sink := &fakeAuditSink{}
	client, store := usernameClient(t, func(cfg *signet.Config) { cfg.AuditSink = sink })
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: "user@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	beforeAccounts := len(store.Accounts)
	beforeEvents := len(sink.names())
	result, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: signUp.User.ID, SessionToken: signIn.SessionToken, Username: "  ADA ",
	})
	if err != nil {
		t.Fatalf("SetUsername: %v", err)
	}
	if result.Username != "ada" {
		t.Fatalf("result = %+v, want ada", result)
	}
	if len(store.Accounts) != beforeAccounts {
		t.Fatalf("accounts = %d, want unchanged %d", len(store.Accounts), beforeAccounts)
	}
	if len(sink.names()) != beforeEvents {
		t.Fatalf("audit events = %v, want none emitted for no-op", sink.names()[beforeEvents:])
	}
}

func TestSetUsernameValidationAndTaken(t *testing.T) {
	client, _ := usernameClient(t, func(cfg *signet.Config) {
		cfg.Username = &signet.UsernameConfig{Reserved: []string{"admin"}}
	})
	ctx := context.Background()
	userID, token := setUsernameSession(t, client, "user@example.com", "correct horse")

	for _, name := range []string{"", "ab", "has space", "bad-name", "admin"} {
		if _, err := client.SetUsername(ctx, signet.SetUsernameInput{
			UserID: userID, SessionToken: token, Username: name,
		}); !errors.Is(err, signet.ErrInvalidUsername) {
			t.Errorf("username %q error = %v, want ErrInvalidUsername", name, err)
		}
	}
	if _, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "other@example.com", Password: "correct horse", Username: "taken",
	}); err != nil {
		t.Fatalf("second SignUp: %v", err)
	}
	if _, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: userID, SessionToken: token, Username: "TAKEN",
	}); !errors.Is(err, signet.ErrUsernameTaken) {
		t.Fatalf("taken error = %v, want ErrUsernameTaken", err)
	}
}

func TestSetUsernameRequiresFreshSessionAndRateLimit(t *testing.T) {
	limiter := &testutil.Limiter{Allowed: true}
	client, store := usernameClient(t, func(cfg *signet.Config) { cfg.RateLimiter = limiter })
	ctx := context.Background()
	userID, token := setUsernameSession(t, client, "user@example.com", "correct horse")

	if _, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: userID, SessionToken: token, Username: "ada",
	}); err != nil {
		t.Fatalf("SetUsername: %v", err)
	}
	foundKey := false
	for _, key := range limiter.Keys {
		if len(key) >= len("set-username|") && key[:len("set-username|")] == "set-username|" {
			foundKey = true
		}
	}
	if !foundKey {
		t.Fatalf("limiter keys = %v, want set-username key", limiter.Keys)
	}

	sessionForToken(t, store, token).CreatedAt = time.Now().Add(-time.Hour)
	if _, err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: userID, SessionToken: token, Username: "grace",
	}); !errors.Is(err, signet.ErrSessionNotFresh) {
		t.Fatalf("stale error = %v, want ErrSessionNotFresh", err)
	}

	freshClient, _ := usernameClient(t, func(cfg *signet.Config) { cfg.RateLimiter = limiter })
	freshID, freshToken := setUsernameSession(t, freshClient, "fresh@example.com", "correct horse")
	limiter.Allowed = false
	if _, err := freshClient.SetUsername(ctx, signet.SetUsernameInput{
		UserID: freshID, SessionToken: freshToken, Username: "grace",
	}); !errors.Is(err, signet.ErrRateLimited) {
		t.Fatalf("rate-limited error = %v, want ErrRateLimited", err)
	}
}

func TestSetUsernameRollsBackWhenOldAccountDeleteFails(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: "user@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	var oldID string
	accounts, _ := store.AccountsForUser(ctx, signUp.User.ID)
	for _, account := range accounts {
		if account.Provider == "username" {
			oldID = account.ID
		}
	}
	if oldID == "" {
		t.Fatal("sign-up username account missing")
	}
	store.FailAccountDeleteFor = oldID
	_, err = client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: signUp.User.ID, SessionToken: signIn.SessionToken, Username: "grace",
	})
	if !errors.Is(err, testutil.ErrStore) {
		t.Fatalf("SetUsername error = %v, want store failure", err)
	}
	store.FailAccountDeleteFor = ""
	accounts, _ = store.AccountsForUser(ctx, signUp.User.ID)
	if countUsernameAccounts(accounts) != 1 {
		t.Fatalf("username accounts = %d, want only the old one (%+v)", countUsernameAccounts(accounts), accounts)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "ada", Password: "correct horse"}); err != nil {
		t.Fatalf("old username sign-in after rollback: %v", err)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "grace", Password: "correct horse"}); !errors.Is(err, signet.ErrInvalidCredentials) {
		t.Fatalf("rolled-back username sign-in error = %v, want ErrInvalidCredentials", err)
	}
}

func TestSetUsernameRejectsMissingSession(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SetUsername(ctx, signet.SetUsernameInput{UserID: "user-1", Username: "ada"}); !errors.Is(err, signet.ErrForbidden) {
		t.Fatalf("missing session error = %v, want ErrForbidden", err)
	}
	if _, err := client.SetUsername(ctx, signet.SetUsernameInput{SessionToken: "token", Username: "ada"}); !errors.Is(err, signet.ErrForbidden) {
		t.Fatalf("missing user error = %v, want ErrForbidden", err)
	}
}

func TestSetUsernameRollsBackEarlierDeletesWhenDegradedStateFails(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signIn, err := client.SignIn(ctx, signet.SignInInput{Email: "user@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	duplicate := &signet.Account{
		ID: "dup-username", UserID: signUp.User.ID, Provider: "username",
		ProviderUserID: "ada2", Email: "user@example.com", CreatedAt: time.Now(),
	}
	store.Accounts = append(store.Accounts, duplicate)
	var oldIDs []string
	accounts, _ := store.AccountsForUser(ctx, signUp.User.ID)
	for _, account := range accounts {
		if account.Provider == "username" {
			oldIDs = append(oldIDs, account.ID)
		}
	}
	if len(oldIDs) != 2 {
		t.Fatalf("precondition: username accounts = %v, want 2", oldIDs)
	}
	store.FailAccountDeleteFor = oldIDs[1]
	_, err = client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: signUp.User.ID, SessionToken: signIn.SessionToken, Username: "grace",
	})
	if !errors.Is(err, testutil.ErrStore) {
		t.Fatalf("SetUsername error = %v, want store failure", err)
	}
	store.FailAccountDeleteFor = ""
	accounts, _ = store.AccountsForUser(ctx, signUp.User.ID)
	if countUsernameAccounts(accounts) != 2 {
		t.Fatalf("username accounts = %d, want both originals restored (%+v)", countUsernameAccounts(accounts), accounts)
	}
	for _, name := range []string{"ada", "ada2"} {
		if _, err := client.SignIn(ctx, signet.SignInInput{Username: name, Password: "correct horse"}); err != nil {
			t.Fatalf("old username %q sign-in after rollback: %v", name, err)
		}
	}
}

func signInForSetUsername(t *testing.T, client *signet.Client, email, password string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/signin", strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`))
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP sign-in = %d, body %s", rec.Code, rec.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode sign-in response: %v", err)
	}
	return rec, body.CSRFToken
}

func setUsernameRequest(client *signet.Client, signInRec *httptest.ResponseRecorder, csrf, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/set-username", strings.NewReader(body))
	for _, c := range signInRec.Result().Cookies() {
		req.AddCookie(c)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSetUsernameHTTPEndpoint(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "user@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signInRec, csrf := signInForSetUsername(t, client, "user@example.com", "correct horse")
	rec := setUsernameRequest(client, signInRec, csrf, `{"username":"Ada.Lovelace"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Username != "ada.lovelace" {
		t.Fatalf("username = %q, want ada.lovelace", body.Username)
	}
	if _, err := client.SignIn(ctx, signet.SignInInput{Username: "ada.lovelace", Password: "correct horse"}); err != nil {
		t.Fatalf("sign in by new username: %v", err)
	}
}

func TestSetUsernameHTTPRejectsUnauthenticated(t *testing.T) {
	client, _ := usernameClient(t, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/set-username", strings.NewReader(`{"username":"ada"}`))
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s, want 401", rec.Code, rec.Body.String())
	}
}

func TestSetUsernameHTTPRequiresCSRF(t *testing.T) {
	client, _ := usernameClient(t, nil)
	if _, err := client.SignUp(context.Background(), signet.SignUpInput{Email: "user@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signInRec, _ := signInForSetUsername(t, client, "user@example.com", "correct horse")
	rec := setUsernameRequest(client, signInRec, "", `{"username":"ada"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "csrf") {
		t.Fatalf("status = %d, body = %s, want 403 csrf", rec.Code, rec.Body.String())
	}
}

func TestSetUsernameHTTPErrorCodes(t *testing.T) {
	client, _ := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "user@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	if _, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "other@example.com", Password: "correct horse", Username: "taken",
	}); err != nil {
		t.Fatalf("second SignUp: %v", err)
	}
	signInRec, csrf := signInForSetUsername(t, client, "user@example.com", "correct horse")
	rec := setUsernameRequest(client, signInRec, csrf, `{"username":"ab"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_input") {
		t.Fatalf("invalid: %d %s", rec.Code, rec.Body.String())
	}
	rec = setUsernameRequest(client, signInRec, csrf, `{"username":"taken"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "username_taken") {
		t.Fatalf("taken: %d %s", rec.Code, rec.Body.String())
	}
	for _, payload := range []string{`{`, `{}`} {
		rec = setUsernameRequest(client, signInRec, csrf, payload)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_input") {
			t.Fatalf("payload %q: %d %s", payload, rec.Code, rec.Body.String())
		}
	}
}

func TestSetUsernameHTTPStaleSession(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "user@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signInRec, csrf := signInForSetUsername(t, client, "user@example.com", "correct horse")
	var sessionCookie string
	for _, c := range signInRec.Result().Cookies() {
		if strings.Contains(c.Name, "session") {
			sessionCookie = c.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("session cookie missing")
	}
	sessionForToken(t, store, sessionCookie).CreatedAt = time.Now().Add(-time.Hour)
	rec := setUsernameRequest(client, signInRec, csrf, `{"username":"ada"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "session_not_fresh") {
		t.Fatalf("stale: %d %s, want 403 session_not_fresh", rec.Code, rec.Body.String())
	}
}

func countUsernameAccounts(accounts []*signet.Account) int {
	count := 0
	for _, account := range accounts {
		if account.Provider == "username" {
			count++
		}
	}
	return count
}
