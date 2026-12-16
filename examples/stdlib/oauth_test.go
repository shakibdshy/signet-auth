package main

// Tests for the demo's env-driven OAuth and CORS wiring. These pin the
// derivation the provider consoles depend on: Signet appends
// "/oauth/callback" to RedirectBaseURL, so with PathPrefix "/auth" the base
// must be "<APP_URL>/auth" — registering the bare origin 404s at the
// callback and fails at Google/GitHub with redirect_uri_mismatch.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shakibdshy/signet-auth"
)

// testStateKey is base64 for 32 zero bytes.
const testStateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func clearOAuthEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
		"GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET",
		"SIGNET_OAUTH_STATE_KEY", "SIGNET_OAUTH_REDIRECT_BASE_URL",
		"SIGNET_OAUTH_ALLOWED_REDIRECTS", "SIGNET_FRONTEND_URL",
		"SIGNET_CORS_ORIGINS",
	} {
		t.Setenv(name, "")
	}
}

func providerNames(t *testing.T, cfgProviders []signet.OAuthProvider) []string {
	names := make([]string, 0, len(cfgProviders))
	for _, p := range cfgProviders {
		names = append(names, p.Name())
	}
	return names
}

func TestOAuthConfigDisabledWithoutProviders(t *testing.T) {
	clearOAuthEnv(t)
	cfg, err := oauthConfig("https://api.example.com", "/auth")
	if err != nil {
		t.Fatalf("oauthConfig: %v", err)
	}
	if cfg != nil {
		t.Fatalf("cfg = %+v, want nil (OAuth disabled) when no provider is configured", cfg)
	}
}

func TestOAuthConfigGoogleDefaults(t *testing.T) {
	clearOAuthEnv(t)
	t.Setenv("GOOGLE_CLIENT_ID", "google-id")
	t.Setenv("GOOGLE_CLIENT_SECRET", "google-secret")
	t.Setenv("SIGNET_OAUTH_STATE_KEY", testStateKey)

	cfg, err := oauthConfig("https://api.example.com", "/auth")
	if err != nil {
		t.Fatalf("oauthConfig: %v", err)
	}
	if cfg.RedirectBaseURL != "https://api.example.com/auth" {
		t.Errorf("RedirectBaseURL = %q, want https://api.example.com/auth (origin + PathPrefix)", cfg.RedirectBaseURL)
	}
	if len(cfg.AllowedRedirects) != 1 || cfg.AllowedRedirects[0] != "https://api.example.com/auth/callback" {
		t.Errorf("AllowedRedirects = %v, want [https://api.example.com/auth/callback]", cfg.AllowedRedirects)
	}
	if len(cfg.StateKey) != 32 {
		t.Errorf("StateKey length = %d, want 32", len(cfg.StateKey))
	}
	names := providerNames(t, cfg.Providers)
	if len(names) != 1 || names[0] != "google" {
		t.Errorf("providers = %v, want [google]", names)
	}
}

func TestOAuthConfigBothProvidersFrontendRedirect(t *testing.T) {
	clearOAuthEnv(t)
	t.Setenv("GOOGLE_CLIENT_ID", "google-id")
	t.Setenv("GOOGLE_CLIENT_SECRET", "google-secret")
	t.Setenv("GITHUB_CLIENT_ID", "github-id")
	t.Setenv("GITHUB_CLIENT_SECRET", "github-secret")
	t.Setenv("SIGNET_OAUTH_STATE_KEY", testStateKey)
	// External frontend project on its own origin (trailing slash tolerated).
	t.Setenv("SIGNET_FRONTEND_URL", "https://app.example.com/")

	cfg, err := oauthConfig("https://api.example.com", "/auth")
	if err != nil {
		t.Fatalf("oauthConfig: %v", err)
	}
	if len(cfg.AllowedRedirects) != 1 || cfg.AllowedRedirects[0] != "https://app.example.com/auth/callback" {
		t.Errorf("AllowedRedirects = %v, want [https://app.example.com/auth/callback]", cfg.AllowedRedirects)
	}
	names := providerNames(t, cfg.Providers)
	if len(names) != 2 || names[0] != "google" || names[1] != "github" {
		t.Errorf("providers = %v, want [google github]", names)
	}
}

func TestOAuthConfigExplicitOverrides(t *testing.T) {
	clearOAuthEnv(t)
	t.Setenv("GITHUB_CLIENT_ID", "github-id")
	t.Setenv("GITHUB_CLIENT_SECRET", "github-secret")
	t.Setenv("SIGNET_OAUTH_STATE_KEY", testStateKey)
	t.Setenv("SIGNET_OAUTH_REDIRECT_BASE_URL", "https://api.example.com/auth/")
	t.Setenv("SIGNET_OAUTH_ALLOWED_REDIRECTS", "https://a.example/cb, https://b.example/cb")

	cfg, err := oauthConfig("https://api.example.com", "/auth")
	if err != nil {
		t.Fatalf("oauthConfig: %v", err)
	}
	if cfg.RedirectBaseURL != "https://api.example.com/auth" {
		t.Errorf("RedirectBaseURL = %q, want trailing slash trimmed", cfg.RedirectBaseURL)
	}
	if len(cfg.AllowedRedirects) != 2 || cfg.AllowedRedirects[0] != "https://a.example/cb" || cfg.AllowedRedirects[1] != "https://b.example/cb" {
		t.Errorf("AllowedRedirects = %v, want the explicit list", cfg.AllowedRedirects)
	}
}

func TestOAuthConfigPartialProviderFails(t *testing.T) {
	clearOAuthEnv(t)
	t.Setenv("SIGNET_OAUTH_STATE_KEY", testStateKey)
	t.Setenv("GOOGLE_CLIENT_ID", "google-id") // secret missing

	if _, err := oauthConfig("https://api.example.com", "/auth"); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLIENT_SECRET") {
		t.Fatalf("error = %v, want mention of GOOGLE_CLIENT_SECRET", err)
	}
}

func TestOAuthConfigRequiresValidStateKey(t *testing.T) {
	clearOAuthEnv(t)
	t.Setenv("GOOGLE_CLIENT_ID", "google-id")
	t.Setenv("GOOGLE_CLIENT_SECRET", "google-secret")

	if _, err := oauthConfig("https://api.example.com", "/auth"); err == nil || !strings.Contains(err.Error(), "SIGNET_OAUTH_STATE_KEY") {
		t.Fatalf("missing key error = %v, want SIGNET_OAUTH_STATE_KEY mention", err)
	}
	t.Setenv("SIGNET_OAUTH_STATE_KEY", "aGVsbG8=") // "hello": valid base64, wrong length
	if _, err := oauthConfig("https://api.example.com", "/auth"); err == nil {
		t.Fatal("short key: error = nil, want failure")
	}
	t.Setenv("SIGNET_OAUTH_STATE_KEY", "not base64!!")
	if _, err := oauthConfig("https://api.example.com", "/auth"); err == nil {
		t.Fatal("non-base64 key: error = nil, want failure")
	}
}

func TestCORSPreflightAndPassThrough(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	handler := corsMiddleware([]string{"https://app.example.com"}, next)

	// Allowed preflight: answered by the middleware, next not called.
	called = false
	req := httptest.NewRequest(http.MethodOptions, "/auth/oauth/start", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || called {
		t.Fatalf("preflight: status = %d called = %v, want 204/false", rec.Code, called)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("Allow-Origin = %q, want the exact allowed origin", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Allow-Credentials = %q, want true", got)
	}

	// Disallowed origin: passes through with no CORS headers.
	called = false
	req = httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !called || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed: called = %v Allow-Origin = %q, want true/\"\"", called, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// Empty allowlist: handler returned unchanged.
	if corsMiddleware(nil, next) == nil {
		t.Fatal("corsMiddleware(nil) = nil handler")
	}
}

func TestCORSOriginsParsing(t *testing.T) {
	clearOAuthEnv(t)
	if origins := corsOrigins(); origins != nil {
		t.Fatalf("corsOrigins with no env = %v, want nil", origins)
	}
	t.Setenv("SIGNET_CORS_ORIGINS", "https://app.example.com, http://localhost:3000 ,")
	origins := corsOrigins()
	if len(origins) != 2 || origins[0] != "https://app.example.com" || origins[1] != "http://localhost:3000" {
		t.Fatalf("corsOrigins = %v, want the two trimmed origins", origins)
	}
}
