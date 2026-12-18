# Standard library example

A runnable Signet app with no framework at all: Go's `http.ServeMux` routes, Signet's
handler mounted at `/auth`, and one protected route. Use this example to see the smallest
possible Signet integration; the chi, echo, gin and fiber examples show the same app on
popular routers.

## Run it

Start PostgreSQL (or point `SIGNET_DATABASE_URL` at a database you already have):

```sh
docker run -d --name signet-postgres \
  -e POSTGRES_USER=signet -e POSTGRES_PASSWORD=signet -e POSTGRES_DB=signet \
  -p 5432:5432 postgres:16-alpine
```

Then:

```sh
go run .
```

Migrations are applied at startup with `store.Migrate(ctx)` and `orgStore.Migrate(ctx)`;
the latter creates the example's organization and membership tables.

### Environment

| Variable | Purpose | Default |
| --- | --- | --- |
| `SIGNET_DATABASE_URL` | PostgreSQL connection string | local DSN on `localhost:5432` |
| `PORT` | listen port (hosts like Render inject it) | `8080` |
| `APP_URL` | public origin used in verification and reset links | `http://localhost:PORT` |
| `CSRF_KEY` | persistent base64 CSRF key, `openssl rand -base64 32` | random per boot (development only) |
| `DEMO_MODE` | `true` captures email in a demo inbox instead of a mail provider | off (console mailer) |
| `SIGNET_ADMIN_EMAIL` | email of the User who receives the demo `admin` role, unlocking the admin-management endpoints | unset (admin routes 403 for everyone) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Google OAuth credentials; both set enables Google sign-in | unset (Google disabled) |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth credentials; both set enables GitHub sign-in | unset (GitHub disabled) |
| `SIGNET_OAUTH_STATE_KEY` | base64 key sealing OAuth state, exactly 32 bytes (`openssl rand -base64 32`) | required when a provider is enabled |
| `SIGNET_OAUTH_REDIRECT_BASE_URL` | override for the provider callback base | `APP_URL` + `/auth` |
| `SIGNET_OAUTH_ALLOWED_REDIRECTS` | comma-separated exact post-login URLs for the frontend | `<SIGNET_FRONTEND_URL>/auth/callback` |
| `SIGNET_FRONTEND_URL` | origin of an external frontend project (sets the default allowed redirect) | `APP_URL` |
| `SIGNET_CORS_ORIGINS` | comma-separated browser origins allowed by the demo's CORS middleware | unset (no CORS headers) |

### Local `.env` file

Go itself reads only the process environment (`os.Getenv`) — there is no
built-in `.env` loading as in Node. For local development this example
ships a tiny stdlib loader (`envfile.go`): copy the template and fill it in,
then `go run .` as usual.

```sh
cp .env.example .env   # .env is gitignored; never commit real secrets
```

A variable already set in your shell or by the host always wins over the
file, and a missing `.env` is fine. On a deployed host (Render and friends)
there is no `.env` file at all: set the same names in the host's
**Environment** settings (dashboard or IaC `envVars`), which is where
production secrets belong — the loader is a no-op there.

### Demo inbox

With `DEMO_MODE=true` the server wires an in-memory ring buffer as the active
mailer (the last 50 emails, never delivered) and exposes

```sh
curl 'http://localhost:8080/auth/demo/inbox?email=ada@example.com'
```

```json
{
  "messages": [
    {
      "id": "9f2c…",
      "to": "ada@example.com",
      "subject": "Verify your email",
      "body": "Hello Ada, …",
      "url": "http://localhost:8080/auth/verify?token=…",
      "token": "…",
      "code": "123456",
      "created_at": "2026-11-28T01:45:00Z"
    }
  ]
}
```

`?email=` is required and matched case-insensitively, so a visitor only ever
sees their own messages. `url`/`token` are parsed out of link emails and
`code` out of the six-digit OTP mail, so verification, magic-link, OTP and
password-reset flows can be completed entirely in a browser or with curl.
This is demo-only plumbing in this example binary — it does not exist in the
library and must never be enabled in production.

## Walk the full flow

With the app running, follow along with curl (needs [jq](https://jqlang.github.io/jq/)).
Step 3 matters: sign-in rotates the CSRF token, and every later state-changing call must
use the one from the sign-in response — that is also what the typed TypeScript client does
for you.

```sh
# 1. Get a CSRF token; the call also sets a cookie into jar.txt.
TOKEN=$(curl -s -c jar.txt http://localhost:8080/auth/csrf-token | jq -r .token)

# 2. Sign up. name is required.
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple","name":"Ada"}' \
  http://localhost:8080/auth/signup
# → 201 and the User as JSON

# 3. Sign in; the Session cookie lands in jar.txt, and the response
#    carries the fresh csrf_token used by the next steps.
RESP=$(curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple"}' \
  http://localhost:8080/auth/signin)
TOKEN=$(echo "$RESP" | jq -r .csrf_token)

# 4. Call the protected route with the Session cookie.
curl -s -b jar.txt http://localhost:8080/private
# → hello ada@example.com

# 5. Sign out (204, empty body) — with the fresh token, not the original one.
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' -d '{}' \
  -o /dev/null -w '%{http_code}\n' http://localhost:8080/auth/signout
# → 204

# 6. The Session is revoked.
curl -s -o /dev/null -w '%{http_code}\n' -b jar.txt http://localhost:8080/private
# → 401
```

Sign-up again after step 2 with the same email? Use a new address, or expect `email_exists`.

## Username management

`POST /auth/set-username` adds a Username when the User has none, or replaces the
current one. It is served by `auth.Handler()` like every other endpoint, so
deploying this example is all that is needed — no extra environment variable,
table or migration. The request needs the Session cookie and the CSRF token from
sign-in, and the Session must be younger than `Accounts.FreshWindow` (five
minutes here). The body is `{"username":"..."}` and the response carries the
stored, normalized value.

After signing in with steps 1–3 above:

```sh
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"username":"Ada.Lovelace"}' \
  http://localhost:8080/auth/set-username
# → 200 {"username":"ada.lovelace"}
```

Names are normalized and validated by `Config.Username`; the example keeps the
defaults (lowercase, 3–30 characters, `[a-z0-9_.]`, no reserved names). Sending
the current Username is an idempotent no-op. A name owned by another User returns
`400 username_taken`, a malformed or reserved name returns `400 invalid_input`,
and a stale Session returns `403 session_not_fresh` — sign in again and retry.
A successful replacement makes the old Username stop resolving and the new one
start resolving, while leaving exactly one Username Account on the User. Username
sign-in also requires a password credential Account, so adding or replacing a
Username does not enable password sign-in for an OAuth-only User.

The typed frontend client adds the CSRF header for you. Point it at the deployed
backend plus the `/auth` mount prefix, using the same-origin proxy described
below:

```ts
const { username } = await auth.setUsername({ username: 'Ada.Lovelace' });
// username === 'ada.lovelace'
```

## Self-serve organizations

Any authenticated user can create an organization and manage its members. The
walkthrough above ends with a sign-out, so start a fresh session first:

```sh
TOKEN=$(curl -s -c jar.txt http://localhost:8080/auth/csrf-token | jq -r .token)
RESP=$(curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple"}' \
  http://localhost:8080/auth/signin)
TOKEN=$(echo "$RESP" | jq -r .csrf_token)

# Create an organization — the creator is stored as its owner.
ORG=$(curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"Acme"}' \
  http://localhost:8080/auth/organizations)
ORG_ID=$(echo "$ORG" | jq -r .organization.id)
curl -s -b jar.txt http://localhost:8080/auth/organizations

# Add, promote and remove a member (owner/admin only).
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"organization_id\":\"$ORG_ID\",\"user_id\":\"member-1\",\"role\":\"member\"}" \
  http://localhost:8080/auth/organization-members/add
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"organization_id\":\"$ORG_ID\",\"user_id\":\"member-1\",\"role\":\"admin\"}" \
  http://localhost:8080/auth/organization-members/role
curl -s -b jar.txt -c jar.txt -H "X-CSRF-Token: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"organization_id\":\"$ORG_ID\",\"user_id\":\"member-1\"}" \
  http://localhost:8080/auth/organization-members/remove
```

`add` also accepts `"email"` instead of `"user_id"` for an account that already
exists, for example `-d "{\"organization_id\":\"$ORG_ID\",\"email\":\"member@example.com\",\"role\":\"member\"}"`.
No invitation email is sent; the User must already have signed up.

This is example configuration, not a Signet default. The authorizer grants only
`organizations:create` (`signet.PermissionOrgsCreate`) to the ordinary `user` role, so
the admin/system routes stay disabled. Organization member management is governed by
`AuthorizeIn` — here Signet's built-in policy (`signet.NewOrgAuthorizeIn`), which
re-reads membership on every org-scoped check and allows `organizations:member-add`,
`member-remove` and `member-role` only for members whose organization role is `owner`
or `admin`; plain members and non-members get `403 forbidden`. Signet installs this
same policy automatically when you set `OrganizationStore` and leave `AuthorizeIn`
unset. Every mutation still needs a valid CSRF token and a session started within the
last five minutes (`Accounts.FreshWindow`): a stale session answers
`403 session_not_fresh` — sign in again and retry — and a missing `organization_id`
answers `400 invalid_input`.

## Passkeys

Signed-in users can register, list and delete their own passkeys through
`POST /auth/passkeys/register-begin`, `POST /auth/passkeys/register-finish`,
`GET /auth/passkeys` and `POST /auth/passkeys/delete`. The library gates these
endpoints by enabled configuration, a fresh session and session-matches-user —
there are **no permission checks**, so the authorizer plays no role. With
Passkeys unconfigured every endpoint answers `403` for everyone; the example
therefore wires a `PasskeyStore` (its own `signet_passkey_credentials` table,
the same bring-your-own-schema model as organizations).

WebAuthn ceremonies run in the browser, so the Relying party must match the
frontend origin: the **Relying party ID must be a registrable-domain suffix of
the host the browser sees**, and every ceremony origin must be allowlisted.
The example derives both from `APP_URL` so same-origin ceremonies work out of
the box; for a frontend on another origin set:

| Variable | Meaning |
| --- | --- |
| `SIGNET_PASSKEY_RPID` | The Relying party ID, e.g. `localhost` for local frontend development |
| `SIGNET_PASSKEY_ORIGINS` | Comma-separated ceremony origins, e.g. `http://localhost:3001` |

One RPID cannot serve frontends on different registrable domains — pick the
domain your frontend lives on. Registration requires a fresh session (sign in
within the last five minutes). Deleting a user removes their passkey
credentials with it (`ON DELETE CASCADE`).

## Second factor (TOTP)

Setting `TOTPStore` and the 32-byte `TOTPKey` enables the Second factor
endpoints. The flow: `POST /auth/enable-two-factor` (password-gated, fresh
session) answers a `totp_uri` for authenticator apps and ten backup codes;
the enrollment stays pending until the first successful code; after that,
sign-in returns a `two_factor_challenge` instead of a session, and
`POST /auth/verify-two-factor` completes it with a TOTP code or a backup
code. `POST /auth/disable-two-factor` removes the enrollment.

The store never sees usable credentials: secrets arrive already encrypted
with `TOTPKey`, and backup codes arrive as digests. The example persists
them in its own `signet_totp_states` table — one row per user, same
bring-your-own-schema model as the passkey store, `ON DELETE CASCADE` so
deleting a user removes their enrollment.

Because stored enrollments can only be decrypted with the key that
encrypted them, **`TOTP_KEY` must stay stable across boots** in any real
deployment (`openssl rand -base64 32`):

| Variable | Meaning |
| --- | --- |
| `TOTP_KEY` | Persistent base64 key encrypting TOTP secrets at rest; regenerating it makes existing enrollments undecryptable |

## Google and GitHub sign-in

Each provider is enabled by its credential pair alone; there is no code
switch. Set both `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` or both
`GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` (in the deployment's secret
store, never in git) plus `SIGNET_OAUTH_STATE_KEY`, and the boot log prints
`oauth providers enabled: google, github`. Setting exactly one half of a
pair, or a missing/short state key, fails startup with the variable name —
a half-configured provider must not fail silently at the first sign-in.
With no provider configured `/auth/oauth/start` answers 404, as before.

Register this exact callback URL with each provider — `<APP_URL>` is the
*deployed backend* origin, not the frontend:

```text
https://<deployed-backend-origin>/auth/oauth/callback
http://localhost:8080/auth/oauth/callback        (local development)
```

Signet appends `/oauth/callback` to `RedirectBaseURL` itself, so the
example derives that base as `APP_URL + /auth`; the registered URL above is
the result. Google allows several redirect URIs on one OAuth client, and
GitHub allows up to 10 callback URLs per OAuth app (**Add callback URL**),
so the localhost URL can be a second entry — no second app needed. Create
the credentials at the providers' own pages:
[Google Cloud Console → create OAuth client](https://console.cloud.google.com/apis/credentials/oauthclient)
· [GitHub → register a new OAuth application](https://github.com/settings/applications/new).
Full walkthroughs: [Google](https://go-signet-auth.vercel.app/docs/google) ·
[GitHub](https://go-signet-auth.vercel.app/docs/github).

### Contract for the frontend project

Signet owns `GET /auth/oauth/callback` — the frontend never implements it.
The frontend's whole job is start → redirect → land:

```ts
import { createSignetClient } from '@shakibdshy/signet-auth-client';

// baseURL MUST be the backend origin plus the /auth mount prefix.
const auth = createSignetClient({ baseURL: 'https://<backend-origin>/auth' });

// provider is "google" or "github" (whatever the backend enabled).
// redirect is sent through byte-for-byte: it must exactly equal an entry
// in SIGNET_OAUTH_ALLOWED_REDIRECTS, or the default
// <SIGNET_FRONTEND_URL>/auth/callback.
const { url } = await auth.oauthStart({
  provider: 'google',
  redirect: 'https://<frontend-origin>/auth/callback',
});
window.location.assign(url);
```

On the callback Signet verifies the identity, sets the session cookie and
302-redirects to that `redirect` URL. The landing page then reads the
session normally (`GET /auth/session`, or `useSession()` from
`@shakibdshy/signet-auth-react`). Two failure shapes to handle: errors
(expired state after 10 minutes, provider refusal, account conflict) come
back as a JSON error document at the callback URL instead of a redirect —
send the user back to start over; and when the provider email is
unverified the redirect carries `?link_token=…` instead of a session,
which the backend consumes via `LinkOAuthAccount` after the user signs in
by another method and confirms linking (see the
[OAuth guide](https://go-signet-auth.vercel.app/docs/oauth)).

### Frontend on another origin

Signet issues `SameSite=Lax` cookies, sends no CORS headers by default,
and its CSRF guard rejects cross-origin state-changing requests that carry
a session (`Origin` / `Sec-Fetch-Site` must be same-origin). The supported
topology is therefore **one origin in the browser**: serve the frontend
from the API origin or proxy `/auth` to this backend. For the external
frontend project, a dev-server proxy is the usual setup — Next.js:

```js
// next.config.js — frontend calls /auth/* same-origin; Next proxies it.
async rewrites() {
  return [{ source: '/auth/:path*', destination: 'https://<backend-origin>/auth/:path*' }];
}
```

…with `baseURL: '/auth'` in the client, and Vite's `server.proxy` likewise
for `/auth`. With the proxy, `SIGNET_FRONTEND_URL` is the public frontend
origin only so the default allowed redirect and email links point at it.

`SIGNET_CORS_ORIGINS` exists for narrower demo use (e.g. calling
`oauthStart` from `http://localhost:3000` without a proxy): the example
then answers preflight and stamps credentialed CORS headers for exactly
those origins. Be clear about its limit — CORS makes the *anonymous*
endpoints reachable cross-origin, but a `SameSite=Lax` session cookie is
still withheld on cross-site requests and cross-origin POSTs still fail
the CSRF guard, so it is not a substitute for the same-origin proxy in
production.

## Admin management

The guarded admin endpoints — user listing, ban/unban, role changes,
impersonation — stay `403 forbidden` for everyone until two things are
wired: the one-method `AdminUserStore` that lists the user population
(`GET /auth/admin-users`), and an `Authorizer` that grants the `users:*`
and `sessions:*` permissions to somebody. Signet never stores roles
itself; the example's authorizer resolves them on every check and adds
the `admin` role to the User whose email matches `SIGNET_ADMIN_EMAIL`.
Leave the variable unset and the endpoints stay deny-by-default.

Setting `SIGNET_ADMIN_EMAIL` also demonstrates the freshness gate: the
admin endpoints additionally require a session started within
`Accounts.FreshWindow` (five minutes here), answering
`403 session_not_fresh` otherwise. Granting `users:set-role` (the role
endpoint) additionally requires wiring `Config.RoleWriter`; the example
leaves it out on purpose.

## How Signet is wired in

```go
mux.HandleFunc("GET /{$}", landingHandler)
mux.Handle("/auth/", auth.Handler())
mux.Handle("/private", auth.RequireAuth(http.HandlerFunc(...)))
```

The root path serves a small landing page describing the service and its
endpoints, and `GET /healthz` is the uptime probe for platform health checks.

`auth.Handler()` serves the full `/auth/...` paths itself — **do not** wrap it in
`http.StripPrefix`; a stripped prefix makes every auth call return 404.
`auth.RequireAuth` is a plain `net/http` middleware: it loads the Session from the
request's cookie and puts the User into the request context, where
`signet.UserFromContext(r.Context())` reads it.

## Development-only settings

Two lines skip email verification so the flow above works without a mailbox:

```go
no := false
cfg.RequireVerifiedEmail = &no
cfg.SendVerificationOnSignUp = &no
```

Leave them unset (or true) in production. Without them, sign-in answers `email_not_verified`
until the User opens the verification link that the console mailer prints to stdout.

The console mailer and the in-memory rate limiter are for development only. This example
is its own Go module with a `replace` to the repository root, so the framework
dependencies stay out of the main module.
