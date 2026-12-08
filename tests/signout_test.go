package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
)

func TestSignOutRevokesSession(t *testing.T) {
	client, store, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.SignIn(context.Background(), signet.SignInInput{Email: "user@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if err := client.SignOut(context.Background(), signet.SignOutInput{SessionToken: result.SessionToken}); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if len(store.Sessions) != 0 {
		t.Errorf("sessions = %d, want 0 after sign-out", len(store.Sessions))
	}
}

func TestSignOutUnknownTokenIsSuccessfulNoOp(t *testing.T) {
	client, _, _ := newAuthClient()
	if err := client.SignOut(context.Background(), signet.SignOutInput{SessionToken: "unknown-token"}); err != nil {
		t.Fatalf("SignOut(unknown) error = %v, want nil", err)
	}
}

func TestSignOutHTTPEndpoint(t *testing.T) {
	client, store, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	result, err := client.SignIn(context.Background(), signet.SignInInput{Email: "user@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	body, err := json.Marshal(map[string]string{"session_token": result.SessionToken})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/signout", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body = %s", rec.Code, rec.Body.String())
	}
	if len(store.Sessions) != 0 {
		t.Errorf("sessions = %d, want 0 after sign-out", len(store.Sessions))
	}
}

func TestSignOutDoesNotLogToken(t *testing.T) {
	var logs bytes.Buffer
	cfg := testutil.NewConfig()
	cfg.Store = testutil.NewStore()
	cfg.Mailer = fakeMailer{}
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.PasswordHasher = testutil.FastHasher{}
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.SignOut(context.Background(), signet.SignOutInput{SessionToken: "secret-session-token"}); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if strings.Contains(logs.String(), "secret-session-token") {
		t.Errorf("logs leaked the Session token: %q", logs.String())
	}
}

func TestFullHTTPAuthFlow(t *testing.T) {
	client, store, _ := newAuthClient()
	handler := client.Handler()
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("/signup", `{"email":"user@example.com","password":"password123"}`); rec.Code != http.StatusCreated {
		t.Fatalf("sign-up status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec := post("/signin", `{"email":"user@example.com","password":"password123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-in status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var signedIn struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &signedIn); err != nil {
		t.Fatalf("decode sign-in: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"session_token": signedIn.SessionToken})
	if rec := post("/signout", string(body)); rec.Code != http.StatusNoContent {
		t.Fatalf("sign-out status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(store.Sessions) != 0 {
		t.Errorf("sessions = %d, want 0", len(store.Sessions))
	}
}

func TestSignOutHTTPFallsBackToSessionCookie(t *testing.T) {
	for name, body := range map[string]string{
		"empty session_token": `{"session_token":""}`,
		"empty object":        `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			client, store, _ := newAuthClient()
			if err := signUp(client); err != nil {
				t.Fatalf("SignUp: %v", err)
			}
			signInRec, _ := signInOverHTTP(t, client)
			var signedIn struct {
				CSRFToken string `json:"csrf_token"`
			}
			if err := json.Unmarshal(signInRec.Body.Bytes(), &signedIn); err != nil || signedIn.CSRFToken == "" {
				t.Fatalf("decode sign-in csrf_token: %v, body = %s", err, signInRec.Body.String())
			}
			cookies := signInRec.Result().Cookies()
			sessionCookie := findCookie(cookies, "__Host-signet_session")
			if sessionCookie == nil {
				t.Fatalf("missing session cookie in %+v", cookies)
			}

			// Pre-check: old cookie authenticates /me before sign-out.
			meBefore := httptest.NewRecorder()
			meReqBefore := httptest.NewRequest(http.MethodGet, "/me", nil)
			meReqBefore.AddCookie(sessionCookie)
			client.Handler().ServeHTTP(meBefore, meReqBefore)
			if meBefore.Code != http.StatusOK {
				t.Fatalf("GET /me before sign-out = %d, want 200; body = %s", meBefore.Code, meBefore.Body.String())
			}

			req := httptest.NewRequest(http.MethodPost, "/signout", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", signedIn.CSRFToken)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			client.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST /signout status = %d, want 204; body = %s", rec.Code, rec.Body.String())
			}
			cleared := findCookie(rec.Result().Cookies(), "__Host-signet_session")
			if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
				t.Errorf("cleared cookie = %+v, want MaxAge < 0 and empty value", cleared)
			}
			if len(store.Sessions) != 0 {
				t.Errorf("sessions = %d, want 0 after cookie-backed sign-out", len(store.Sessions))
			}

			// Repro step 3: GET /me with the old cookie must return 401.
			meAfter := httptest.NewRecorder()
			meReqAfter := httptest.NewRequest(http.MethodGet, "/me", nil)
			meReqAfter.AddCookie(sessionCookie)
			client.Handler().ServeHTTP(meAfter, meReqAfter)
			if meAfter.Code != http.StatusUnauthorized {
				t.Fatalf("GET /me after sign-out = %d, want 401; body = %s", meAfter.Code, meAfter.Body.String())
			}
		})
	}
}

func TestSignOutHTTPAlreadyDeadSessionReturns204(t *testing.T) {
	client, store, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	signInRec, _ := signInOverHTTP(t, client)
	var signedIn struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(signInRec.Body.Bytes(), &signedIn); err != nil {
		t.Fatalf("decode sign-in: %v", err)
	}
	cookies := signInRec.Result().Cookies()

	postSignOut := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/signout", strings.NewReader(`{"session_token":""}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", signedIn.CSRFToken)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		client.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := postSignOut(); rec.Code != http.StatusNoContent {
		t.Fatalf("first sign-out status = %d, want 204; body = %s", rec.Code, rec.Body.String())
	}
	if len(store.Sessions) != 0 {
		t.Fatalf("sessions = %d, want 0 before repeating sign-out", len(store.Sessions))
	}
	if rec := postSignOut(); rec.Code != http.StatusNoContent {
		t.Fatalf("repeat sign-out for dead session status = %d, want 204; body = %s", rec.Code, rec.Body.String())
	}
}

func TestSignOutHTTPCookieFallbackRespectsCSRF(t *testing.T) {
	client, store, _ := newAuthClient()
	if err := signUp(client); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	cookie := signInCookie(t, client)

	req := httptest.NewRequest(http.MethodPost, "/signout", strings.NewReader(`{"session_token":""}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /signout without CSRF = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
	if len(store.Sessions) != 1 {
		t.Errorf("sessions = %d, want 1 (CSRF-rejected sign-out must not revoke)", len(store.Sessions))
	}
	meRec := httptest.NewRecorder()
	meReq := httptest.NewRequest(http.MethodGet, "/me", nil)
	meReq.AddCookie(cookie)
	client.Handler().ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Errorf("GET /me after CSRF-rejected sign-out = %d, want 200", meRec.Code)
	}
}
