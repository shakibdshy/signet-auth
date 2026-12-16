package main

// Google and GitHub sign-in wiring for the demo, driven entirely by
// environment variables so credentials never reach source control:
//
//	GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET   enable the Google provider
//	GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET   enable the GitHub provider
//	SIGNET_OAUTH_STATE_KEY                    base64, exactly 32 bytes;
//	                                          required when a provider is on
//	SIGNET_OAUTH_REDIRECT_BASE_URL            optional override (see below)
//	SIGNET_OAUTH_ALLOWED_REDIRECTS            optional comma-separated exact
//	                                          post-login URLs (see below)
//	SIGNET_FRONTEND_URL                       origin of an external frontend;
//	                                          sets the default allowed redirect
//	SIGNET_CORS_ORIGINS                       comma-separated browser origins
//	                                          allowed by corsMiddleware
//
// A provider is enabled only when both its ID and secret are set; setting
// exactly one is a startup error rather than a silently broken sign-in.
// With neither provider configured the returned config is nil and the OAuth
// endpoints answer 404, exactly as before this wiring existed.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/oauth/github"
	"github.com/shakibdshy/signet-auth/oauth/google"
)

// oauthConfig builds the OAuth configuration from the environment. appURL is
// cfg.AppURL and pathPrefix is cfg.PathPrefix ("/auth" in this example).
//
// RedirectBaseURL is the URL Signet hands to the provider as redirect_uri:
// the library appends "/oauth/callback" itself, so the base must already
// include the mount prefix — "<APP_URL>/auth" here, NOT the bare origin.
// Provider consoles must register exactly RedirectBaseURL+"/oauth/callback".
func oauthConfig(appURL, pathPrefix string) (*signet.OAuthConfig, error) {
	providers, err := oauthProviders()
	if err != nil {
		return nil, err
	}
	if len(providers) == 0 {
		return nil, nil
	}
	stateKey, err := oauthStateKey()
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(os.Getenv("SIGNET_OAUTH_REDIRECT_BASE_URL"), "/")
	if base == "" {
		base = strings.TrimRight(appURL, "/") + pathPrefix
	}
	return &signet.OAuthConfig{
		Providers:        providers,
		RedirectBaseURL:  base,
		AllowedRedirects: oauthAllowedRedirects(appURL),
		StateKey:         stateKey,
	}, nil
}

// oauthProviders enables Google and/or GitHub from their credential pairs.
func oauthProviders() ([]signet.OAuthProvider, error) {
	var providers []signet.OAuthProvider
	if id, secret := os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET"); id != "" || secret != "" {
		if id == "" || secret == "" {
			return nil, fmt.Errorf("oauth: GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must both be set (or neither)")
		}
		providers = append(providers, google.Provider{ClientID: id, ClientSecret: secret})
	}
	if id, secret := os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET"); id != "" || secret != "" {
		if id == "" || secret == "" {
			return nil, fmt.Errorf("oauth: GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET must both be set (or neither)")
		}
		providers = append(providers, github.Provider{ClientID: id, ClientSecret: secret})
	}
	return providers, nil
}

// oauthStateKey decodes SIGNET_OAUTH_STATE_KEY. The key seals OAuth state
// with AES-GCM, one flow lasts ten minutes, and every replica must share the
// same value — generate once with `openssl rand -base64 32` and keep it
// stable in the deployment's secret store.
func oauthStateKey() ([]byte, error) {
	value := os.Getenv("SIGNET_OAUTH_STATE_KEY")
	if value == "" {
		return nil, fmt.Errorf("oauth: SIGNET_OAUTH_STATE_KEY is required when a provider is configured (openssl rand -base64 32)")
	}
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("oauth: SIGNET_OAUTH_STATE_KEY must be base64 and decode to exactly 32 bytes")
	}
	return key, nil
}

// oauthAllowedRedirects resolves the exact post-login URLs the frontend may
// be redirected to after the callback. Signet compares the redirect the
// frontend sends to /auth/oauth/start against this list byte-for-byte, so
// the frontend team must use one of these strings verbatim. The default is
// "<frontend origin>/auth/callback", where the frontend origin is
// SIGNET_FRONTEND_URL when set (an external frontend project) and APP_URL
// otherwise (same-origin deployments).
func oauthAllowedRedirects(appURL string) []string {
	if value := os.Getenv("SIGNET_OAUTH_ALLOWED_REDIRECTS"); value != "" {
		redirects := make([]string, 0)
		for _, redirect := range strings.Split(value, ",") {
			if trimmed := strings.TrimSpace(redirect); trimmed != "" {
				redirects = append(redirects, trimmed)
			}
		}
		if len(redirects) > 0 {
			return redirects
		}
	}
	frontend := strings.TrimRight(os.Getenv("SIGNET_FRONTEND_URL"), "/")
	if frontend == "" {
		frontend = strings.TrimRight(appURL, "/")
	}
	return []string{frontend + "/auth/callback"}
}

// corsOrigins parses SIGNET_CORS_ORIGINS (comma-separated exact browser
// origins, e.g. "https://app.example.com,http://localhost:3000"). Empty
// means no CORS headers at all — the library default and the right choice
// for same-origin deployments.
func corsOrigins() []string {
	value := os.Getenv("SIGNET_CORS_ORIGINS")
	if value == "" {
		return nil
	}
	origins := make([]string, 0)
	for _, origin := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(origin); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	return origins
}

// corsMiddleware is example-only CORS for talking to this demo from a
// separate frontend origin: it answers preflight requests and stamps an
// exact allowlist origin (never "*") plus credentials on responses Signet
// would otherwise block the browser from reading.
//
// Scope of the help, honestly: CORS lets an external frontend *reach* the
// anonymous endpoints such as POST /auth/oauth/start. It does not make
// cookie sessions cross-origin — Signet issues SameSite=Lax cookies and its
// CSRF guard rejects cross-origin state-changing requests carrying a
// session (see docs-site status page). A production split deployment still
// needs the frontend served from the API origin or behind a same-origin
// reverse proxy; see the README's frontend section.
func corsMiddleware(allowed []string, next http.Handler) http.Handler {
	if len(allowed) == 0 {
		return next
	}
	allow := make(map[string]bool, len(allowed))
	for _, origin := range allowed {
		allow[origin] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !allow[origin] {
			next.ServeHTTP(w, r)
			return
		}
		header := w.Header()
		header.Set("Access-Control-Allow-Origin", origin)
		header.Set("Access-Control-Allow-Credentials", "true")
		header.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		header.Set("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token")
		header.Set("Access-Control-Max-Age", "600")
		header.Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
