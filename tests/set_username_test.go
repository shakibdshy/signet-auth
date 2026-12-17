package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shakibdshy/signet-auth"
)

func signUpEmailOnly(t *testing.T, client *signet.Client) *signet.User {
	t.Helper()
	result, err := client.SignUp(context.Background(), signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	return result.User
}

func TestSetUsernameCreatesAccountAndAllowsUsernameSignIn(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	user := signUpEmailOnly(t, client)
	if err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: user.ID, Username: " Ada.Lovelace ",
	}); err != nil {
		t.Fatalf("SetUsername: %v", err)
	}
	accounts, err := store.AccountsForUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("AccountsForUser: %v", err)
	}
	var found bool
	for _, account := range accounts {
		if account.Provider == "username" {
			found = true
			if account.ProviderUserID != "ada.lovelace" || account.Email != "user@example.com" {
				t.Errorf("username Account = %+v, want normalized Username and User email", account)
			}
		}
	}
	if !found {
		t.Fatalf("username Account missing: %+v", accounts)
	}
	result, err := client.SignIn(ctx, signet.SignInInput{
		Username: "ADA.LOVELACE", Password: "correct horse",
	})
	if err != nil {
		t.Fatalf("SignIn by username: %v", err)
	}
	if result.User.ID != user.ID {
		t.Fatalf("SignIn User = %q, want %q", result.User.ID, user.ID)
	}
}

func TestSetUsernameRejectsInvalidAndTaken(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	user := signUpEmailOnly(t, client)
	for _, raw := range []string{"ab", "bad name", "Ada!", strings.Repeat("a", 31)} {
		err := client.SetUsername(ctx, signet.SetUsernameInput{UserID: user.ID, Username: raw})
		if !errors.Is(err, signet.ErrInvalidUsername) {
			t.Errorf("SetUsername(%q) error = %v, want ErrInvalidUsername", raw, err)
		}
	}
	if _, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "taken@example.com", Password: "correct horse", Username: "taken",
	}); err != nil {
		t.Fatalf("SignUp second user: %v", err)
	}
	if err := client.SetUsername(ctx, signet.SetUsernameInput{
		UserID: user.ID, Username: "TAKEN",
	}); !errors.Is(err, signet.ErrUsernameTaken) {
		t.Fatalf("taken error = %v, want ErrUsernameTaken", err)
	}
	accounts, _ := store.AccountsForUser(ctx, user.ID)
	for _, account := range accounts {
		if account.Provider == "username" {
			t.Fatalf("failed SetUsername created account: %+v", account)
		}
	}
}

func TestSetUsernameIsOneTimeOnly(t *testing.T) {
	client, store := usernameClient(t, nil)
	ctx := context.Background()
	signUp, err := client.SignUp(ctx, signet.SignUpInput{
		Email: "user@example.com", Password: "correct horse", Username: "ada",
	})
	if err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	for _, name := range []string{"bob", "ada"} {
		err := client.SetUsername(ctx, signet.SetUsernameInput{UserID: signUp.User.ID, Username: name})
		if !errors.Is(err, signet.ErrUsernameAlreadySet) {
			t.Errorf("SetUsername(%q) error = %v, want ErrUsernameAlreadySet", name, err)
		}
	}
	accounts, _ := store.AccountsForUser(ctx, signUp.User.ID)
	var usernames []string
	for _, account := range accounts {
		if account.Provider == "username" {
			usernames = append(usernames, account.ProviderUserID)
		}
	}
	if len(usernames) != 1 || usernames[0] != "ada" {
		t.Fatalf("username Accounts = %v, want only ada", usernames)
	}
}

func TestSetUsernameHTTPEndpoint(t *testing.T) {
	client, _, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signInRec := signInOverHTTPWithUserAgent(t, client, "")
	var signInBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(signInRec.Body.Bytes(), &signInBody); err != nil {
		t.Fatalf("decode sign-in: %v", err)
	}
	post := func(payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/set-username", strings.NewReader(payload))
		for _, c := range signInRec.Result().Cookies() {
			req.AddCookie(c)
		}
		req.Header.Set("X-CSRF-Token", signInBody.CSRFToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		client.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := post(`{"username":"x"}`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"invalid_input"`) {
		t.Fatalf("invalid set-username = %d %s, want 400 invalid_input", rec.Code, rec.Body.String())
	}
	if rec := post(`{"username":"ada"}`); rec.Code != http.StatusOK {
		t.Fatalf("set-username = %d %s", rec.Code, rec.Body.String())
	}
	body := meResponse(t, client, sessionCookieFromResponse(t, signInRec))
	if got, _ := body["username"].(string); got != "ada" {
		t.Fatalf("GET /me username = %#v, want \"ada\"", body["username"])
	}
	if rec := post(`{"username":"bob"}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"username_already_set"`) {
		t.Fatalf("second set-username = %d %s, want 409 username_already_set", rec.Code, rec.Body.String())
	}
}

func TestSetUsernameHTTPRequiresAuthAndCSRF(t *testing.T) {
	client, _, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/set-username", strings.NewReader(`{"username":"ada"}`))
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session = %d, want 401", rec.Code)
	}
	signInRec := signInOverHTTPWithUserAgent(t, client, "")
	req = httptest.NewRequest(http.MethodPost, "/set-username", strings.NewReader(`{"username":"ada"}`))
	for _, c := range signInRec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no CSRF = %d, want 403", rec.Code)
	}
}
