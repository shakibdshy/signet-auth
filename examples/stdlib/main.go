// Command stdlib demonstrates Signet with the standard library router and a
// local PostgreSQL database.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/mailer/console"
	"github.com/shakibdshy/signet-auth/store/postgres"
)

const defaultDSN = "postgres://signet:signet@localhost:5432/signet?sslmode=disable"

type memoryLimiter struct {
	mu   sync.Mutex
	hits map[string]memoryLimiterWindow
}

type memoryLimiterWindow struct {
	count int
	reset time.Time
}

const (
	memoryLimiterLimit          = 10
	memoryLimiterWindowDuration = time.Minute
)

// Allow is a fixed-window limiter: at most memoryLimiterLimit requests per
// key per memoryLimiterWindowDuration. (The previous cumulative counter never reset,
// so a key was locked out forever after 10 hits until the process restarted.)
func (l *memoryLimiter) Allow(_ context.Context, key string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	window, ok := l.hits[key]
	if !ok || now.After(window.reset) {
		window = memoryLimiterWindow{reset: now.Add(memoryLimiterWindowDuration)}
	}
	window.count++
	l.hits[key] = window
	return window.count <= memoryLimiterLimit, nil
}

func databaseURL() string {
	if value := os.Getenv("SIGNET_DATABASE_URL"); value != "" {
		return value
	}
	return defaultDSN
}

// listenPort returns the port to serve on. Hosts like Render inject PORT;
// local development defaults to 8080.
func listenPort() string {
	if value := os.Getenv("PORT"); value != "" {
		return value
	}
	return "8080"
}

// appURL returns the public origin used in verification and reset links.
// Set APP_URL to the deployed origin; local development defaults to localhost.
func appURL(port string) string {
	if value := os.Getenv("APP_URL"); value != "" {
		return value
	}
	return "http://localhost:" + port
}

// csrfKey returns the 32-byte CSRF key. Set CSRF_KEY to a persistent base64
// key (`openssl rand -base64 32`) in production; regenerating it invalidates
// outstanding CSRF tokens. Without it a random key is generated per boot,
// which is fine for development only.
func csrfKey() []byte {
	if value := os.Getenv("CSRF_KEY"); value != "" {
		key, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(key) != 32 {
			log.Fatal("CSRF_KEY must be base64 and decode to exactly 32 bytes")
		}
		return key
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	return key
}

// totpKey returns the 32-byte key that encrypts TOTP secrets before they
// reach the store. Set TOTP_KEY to a persistent base64 key
// (`openssl rand -base64 32`) — this key MUST stay stable in any real
// deployment, because stored enrollments can only be decrypted with the key
// that encrypted them; a regenerated key makes every existing enrollment
// undecryptable. Without it a random key is generated per boot, which keeps
// Second factor working within a single development run only.
func totpKey() []byte {
	if value := os.Getenv("TOTP_KEY"); value != "" {
		key, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(key) != 32 {
			log.Fatal("TOTP_KEY must be base64 and decode to exactly 32 bytes")
		}
		return key
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	return key
}

// passkeyRPID returns the WebAuthn Relying party ID: SIGNET_PASSKEY_RPID when
// set, otherwise the APP_URL host so same-origin ceremonies work by default.
func passkeyRPID(appURL string) string {
	if value := os.Getenv("SIGNET_PASSKEY_RPID"); value != "" {
		return value
	}
	if parsed, err := url.Parse(appURL); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return "localhost"
}

// passkeyOrigins returns the allowed ceremony origins: SIGNET_PASSKEY_ORIGINS
// (comma-separated) when set, otherwise APP_URL.
func passkeyOrigins(appURL string) []string {
	if value := os.Getenv("SIGNET_PASSKEY_ORIGINS"); value != "" {
		origins := make([]string, 0)
		for _, origin := range strings.Split(value, ",") {
			if trimmed := strings.TrimSpace(origin); trimmed != "" {
				origins = append(origins, trimmed)
			}
		}
		if len(origins) > 0 {
			return origins
		}
	}
	return []string{appURL}
}

func main() {
	// Local development: pick up a .env file when one is present (see
	// envfile.go and .env.example). Deployed hosts inject real environment
	// variables and ship no file, and variables already in the process
	// environment always win over the file, so this is a no-op there. It
	// must run before the first os.Getenv call below.
	if err := loadDotEnv(".env"); err != nil {
		log.Printf("warning: load .env: %v", err)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL())
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("connect to PostgreSQL: %v", err)
	}
	store := postgres.New(pool)
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	orgStore := newOrgStore(pool)
	if err := orgStore.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	adminStore := newAdminUserStore(pool)
	passkeyStore := newPasskeyStore(pool)
	if err := passkeyStore.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	totpStore := newTOTPStore(pool)
	if err := totpStore.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	port := listenPort()
	cfg := signet.DefaultConfig()
	// Development convenience: skip email verification entirely.
	// Leave these unset (or true) in production.
	no := false
	cfg.RequireVerifiedEmail = &no
	cfg.SendVerificationOnSignUp = &no
	cfg.Store = store
	// DEMO_MODE=true swaps the console mailer for an in-memory demo inbox and
	// exposes GET /auth/demo/inbox so visitors can complete email-driven
	// flows without a mail provider. Never set DEMO_MODE in production.
	var inbox *DemoMemoryMailer
	if demoMode() {
		inbox = NewDemoMemoryMailer()
		cfg.Mailer = inbox
	} else {
		cfg.Mailer = console.New(os.Stdout) // development only: prints links
	}
	cfg.RateLimiter = &memoryLimiter{hits: make(map[string]memoryLimiterWindow)}
	cfg.CSRFKey = csrfKey()
	cfg.AppURL = appURL(port)
	cfg.PathPrefix = "/auth"
	// Expose GET /auth/last-sign-in-method so frontends can show how the
	// current browser last signed in. Consent-gated via BeforeStore if needed.
	cfg.LastSignInMethod = &signet.LastSignInMethodConfig{}
	// Self-serve organizations: ordinary users may create an organization and
	// become its owner; owners/admins manage membership. All other permissions
	// stay ungranted, so admin/system routes remain deny-by-default.
	cfg.OrganizationStore = orgStore
	// Admin management: the one-method AdminUserStore enables user listing,
	// and SIGNET_ADMIN_EMAIL — when set — grants the admin role to that
	// User, unlocking the guarded admin-users and impersonation endpoints
	// for them. Leave it unset and the endpoints stay 403 for everyone.
	demoAdminEmail := os.Getenv("SIGNET_ADMIN_EMAIL")
	cfg.AdminUserStore = adminStore
	cfg.Authorizer = newAuthorizer(demoAdminEmail, store)
	cfg.AuthorizeIn = newAuthorizeIn(orgStore)
	// Passkeys: signed-in users may register, list and delete their own
	// credentials. The library gates these endpoints by enabled config, a
	// fresh Session and session-matches-user — there are no permission
	// checks — so the Authorizer below plays no role here. The Relying
	// party ID must be a registrable-domain suffix of the origin the
	// browser runs the ceremony in, and every ceremony origin must be
	// allowlisted. Set SIGNET_PASSKEY_RPID and SIGNET_PASSKEY_ORIGINS
	// (comma-separated) when the frontend runs on another origin, for
	// example local frontend development:
	//
	//	SIGNET_PASSKEY_RPID=localhost
	//	SIGNET_PASSKEY_ORIGINS=http://localhost:3001
	//
	// Without them the Relying party derives from APP_URL, so same-origin
	// ceremonies work out of the box. One RPID cannot serve frontends on
	// different registrable domains.
	cfg.Passkeys = &signet.PasskeysConfig{
		RPID:          passkeyRPID(appURL(port)),
		RPDisplayName: "Signet demo",
		RPOrigins:     passkeyOrigins(appURL(port)),
		Store:         passkeyStore,
	}
	// Second factor: TOTP enrolment with backup codes. Setting TOTPStore and
	// the 32-byte TOTPKey enables the enable/verify/disable and backup-code
	// endpoints; sign-in then issues a Two-factor challenge when the User has
	// a Verified enrollment. The store never sees plaintext secrets — they
	// arrive encrypted with TOTPKey — so keep TOTP_KEY stable across boots.
	cfg.TOTPStore = totpStore
	cfg.TOTPKey = totpKey()
	// OAuth sign-in with Google and/or GitHub, enabled per provider by its
	// GOOGLE_* / GITHUB_* credential pair (see oauth.go for the full env
	// list). Unset credentials leave cfg.OAuth nil and the endpoints answer
	// 404; a half-set pair or a missing/short SIGNET_OAUTH_STATE_KEY fails
	// startup instead of failing the first sign-in. The callback URL
	// registered with each provider is <APP_URL>/auth/oauth/callback:
	// Signet appends /oauth/callback to RedirectBaseURL, which oauthConfig
	// therefore derives as APP_URL + PathPrefix.
	oauthCfg, err := oauthConfig(cfg.AppURL, cfg.PathPrefix)
	if err != nil {
		log.Fatal(err)
	}
	cfg.OAuth = oauthCfg
	if oauthCfg != nil {
		names := make([]string, 0, len(oauthCfg.Providers))
		for _, provider := range oauthCfg.Providers {
			names = append(names, provider.Name())
		}
		log.Printf("oauth providers enabled: %s", strings.Join(names, ", "))
	}
	auth, err := signet.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", landingHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/auth/", auth.Handler())
	if inbox != nil {
		// More specific than "/auth/", so this route wins regardless of
		// registration order. Registered only in demo mode.
		mux.Handle("GET /auth/demo/inbox", inbox.Handler())
	}
	mux.Handle("/private", auth.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := signet.UserFromContext(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "hello %s\n", user.Email)
	})))
	log.Println("listening on :" + port)
	server := &http.Server{
		Addr: ":" + port,
		// SIGNET_CORS_ORIGINS opts into CORS for a frontend served from
		// another origin (the external frontend project); unset, requests
		// pass through with no CORS headers, the library default.
		Handler:           corsMiddleware(corsOrigins(), mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
