# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.2] - 2026-12-18

### Added

- Users can now set or replace a Username after sign-up with
  `POST /set-username`: authenticated and CSRF-protected, requiring a Session
  fresh within `Accounts.FreshWindow`. The value is normalized, validated
  against `UsernameConfig` and stored as a `username` Account; an existing
  Username is replaced when a new one is set, and sending the current one is an
  idempotent no-op. A taken name returns `ErrUsernameTaken`, malformed or
  reserved names return `ErrInvalidUsername`, and a foreign, revoked or stale
  Session returns `ErrForbidden` or `ErrSessionNotFresh`. The new
  `username_set` audit event is
  recorded only when the value changes. Adds `Client.SetUsername` to the Go
  API, `setUsername` to the typed TypeScript client, the `POST /set-username`
  OpenAPI contract, and step-by-step Go, HTTP and frontend client guides.
  Username sign-in still requires a password credential Account.
- OAuth sign-in populates an empty User `name` and the new additive
  `avatar_url` from GitHub, Google and generic OIDC profiles as unverified
  display hints, including on explicit linking, backfilling only empty fields
  rather than overwriting existing values. Adds additive Postgres migration
  `0003` and a guarded SQLite column for `avatar_url`, and accepts `avatar_url` in
  `UpdateUser`.
- The stdlib example supports env-driven Google and GitHub sign-in, `.env`
  loading, opt-in CORS for an external frontend, and a documented
  set-username flow.

### Fixed

- `POST /signout` with an empty `session_token` — for example from browser
  clients that cannot read the HttpOnly Session cookie — now falls back to the
  Session cookie and revokes the server-side Session instead of silently
  no-oping.
- The stdlib example's in-memory rate limiter uses a fixed window instead of a
  cumulative counter that locked a key out permanently after ten requests.
- OAuth setup guides now build `RedirectBaseURL` with the configured
  `PathPrefix` (Signet appends `/oauth/callback`), link the provider consoles,
  and document callback troubleshooting.

## [1.0.0-rc.1] - 2026-12-01

### Added

- The stdlib example now wires the passkey feature end to end: a Postgres
  `PasskeyStore` implementing the reference schema from the Passkeys guide,
  and env-driven Relying party configuration — `SIGNET_PASSKEY_RPID` and
  `SIGNET_PASSKEY_ORIGINS` name the WebAuthn RPID and the allowed ceremony
  origins, falling back to the example's own URL.
- The stdlib example now wires the Second factor feature end to end: a
  Postgres `TOTPStore` implementing the reference schema from the Second
  factor guide, and a 32-byte `TOTPKey` from `TOTP_KEY`. Stored enrollments
  are only decryptable with the key that encrypted them, so the key must
  stay stable across boots.
- The generated OpenAPI contract (and the typed TypeScript client) now
  publishes the SCIM provisioning surface: `GET`/`POST /scim/Users` and
  `GET`/`POST /scim/Groups` under the `scimBearer` security scheme, with
  SCIM resource schemas for what Signet's User and Group projections
  carry. The per-resource operations on `/scim/Users/{id}` and
  `/scim/Groups/{id}` remain documented in the SCIM guide only.
- A new Versioning and stability page states what the v1 line guarantees
  (the root Go API, the snake_case wire contract, the generated artifacts,
  the store contracts, configuration fields), what it does not, and how
  deprecations are announced. See the docs site's Reference section.
- The Google and GitHub guides are now end-to-end setup guides: creating
  the OAuth client in the provider console, backend configuration with a
  StateKey recipe, the browser flow from start through callback to session
  detection, and the link-token path for unverified emails.

### Changed

- **Breaking (Store contract):** the `UserStore` contract gains `UsersByIDs`,
  a single-read batch lookup returning Users keyed by ID — absent IDs are
  omitted, an empty slice yields an empty map, and store failures propagate.
  Custom `Store` implementations must add the method; the bundled SQLite and
  Postgres adapters already do, the conformance suite pins the best-effort
  semantics, and `ListOrganizationMembers` now resolves member identity in
  one round-trip instead of one Store call per member. This is the final
  extension of the Store contract before the v1 freeze.
- The bundled SQLite adapter's engine dependency `modernc.org/sqlite` moved
  from 1.62.0 to 1.64.0.

### Fixed

- The admin ban input accepted an optional `Reason` on the wire and in the
  Go API but silently dropped it. The reason now travels in the `user_banned`
  audit event metadata (omitted when empty); it is still not stored on the
  User.
- Organization SSO connection management ignored `Config.OrganizationRoles`:
  its guard hard-coded the owner and admin roles even when an application
  renamed its manager roles. Connection management now follows the same role
  vocabulary as the built-in organization policy; an empty configuration
  keeps the owner and admin default.

## [1.0.0-beta.4] - 2026-11-29

### Changed

- **Breaking (wire key casing):** every organization and admin response now
  uses snake_case keys, finishing the conversion `POST /passkeys/signin-finish`
  and `GET /admin-user-sessions` started. `POST /organizations` returns
  `organization` (with `id`, `owner_id`, `name`, `created_at`),
  `GET /organizations` returns `organizations`, `GET /organization-members`
  returns `members` with `user_id`, `role`, `name` and `email`,
  `GET /active-organization` returns `id`, `GET /admin-users` returns `users`,
  and `POST /impersonate` returns `token` and `admin_id` — all previously
  Go-cased. `POST /set-active-organization` now takes `organization_id` (was
  `org_id`), matching the member endpoints, and a request without it returns
  `400 invalid_input` like every other organization endpoint instead of a
  permission-flavored `403 forbidden`. Clients reading the Go-cased keys
  or sending `org_id` must switch to the lowercase forms.

### Added

- `GET /organization-members` (and `ListOrganizationMembers`) returns each
  Member's `Name` and `Email` alongside the existing `UserID` and `Role`,
  resolved from the application Store at read time — so frontends can render
  who a member is instead of their raw ID. The fields are best-effort: a
  membership referencing a User the Store no longer has renders with empty
  identity fields, and any other Store read failure fails the request. The
  endpoint keeps its existing wire keys and its `organizations:member-add`
  gate, so only owners and admins see member emails.
- `store/conformance` gains `RunOrganizations` and `RunAdminUsers`: the same
  shared-suite pattern as `Run`, applied to the optional `OrganizationStore`
  and `AdminUserStore` contracts. They pin the semantics the organization and
  admin features depend on — `List` is scoped to the User's Memberships,
  `MemberRole` misses answer `ErrNotFound`, removing a missing Membership is
  idempotent — so an application-owned store can verify itself the way a
  bundled `Store` adapter can.
- The built-in organization policy no longer hard-codes the `owner` and `admin`
  role names. `Config.OrganizationRoles` (and the variadic
  `signet.NewOrgAuthorizeIn(store, roles...)`) name the membership roles that
  manage members; empty keeps the default owner/admin vocabulary. An
  application whose Store assigns different membership roles can now use the
  zero-config policy without silent denials or a full `AuthorizeIn` override.

### Fixed

- The generated OpenAPI and TypeScript schema for the organization-member and
  admin request bodies now match what the handlers actually decode. The
  member endpoints advertise `organization_id` (the handler never accepted the
  documented `org_id`), and `admin-users/role`, `admin-users/ban`,
  `admin-users/unban`, `admin-user-sessions/revoke` and `impersonate` advertise
  the snake_case `user_id`, `roles`, `reason` and `session_id` keys the handlers
  decode, instead of the Go-cased keys a schema without tags produced.
  Handlers and the wire are unchanged — only the generated contract and the
  typed client schema moved to describe it truthfully.

## [1.0.0-beta.3] - 2026-11-28

### Added

- `POST /auth/organization-members/add` accepts `email` as an alternative to
  `user_id`, resolving an existing User through the application Store with the
  same normalization as sign-up. Exactly one identifier is required; both or
  neither return `400 invalid_input`, and an unknown email returns `404
  user_not_found`. No invitation email is sent — someone without an account
  must sign up first.
- Guarded organization and admin endpoints now answer a resolvable but stale
  Session (older than `Accounts.FreshWindow`) with `403 session_not_fresh`
  instead of the generic `403 forbidden`, so clients can re-authenticate and
  retry rather than mistaking the freshness window for a role denial. This
  also gives `ErrSessionNotFresh` a wire mapping at all: the account and
  two-factor endpoints that return it answered `500 internal_error` before.
  A missing `organization_id` returns `400 invalid_input` (sentinel
  `signet.ErrMissingOrgID`) instead of the generic `403 forbidden` a wrong id
  used to produce.
- A built-in organization policy is installed when `OrganizationStore` is set
  and `AuthorizeIn` is not: `organizations:member-add`, `member-remove` and
  `member-role` go to the organization's `owner` and `admin` members, with
  membership re-read on every check (`signet.NewOrgAuthorizeIn` returns the
  same policy for explicit wiring). Previously the fallback was the global
  `Authorizer`, whose seam has no organization context and could never see
  org roles.

### Changed

- **Breaking (wire key casing):** `POST /passkeys/signin-finish` now returns
  `user` and `session_token` (were `User` and `SessionToken`), and
  `GET /admin-user-sessions` now returns `sessions` (was `Sessions`) — the same
  snake_case keys every other endpoint uses. Clients reading the Go-cased keys
  must switch to the lowercase forms.

## [1.0.0-beta.2] - 2026-11-27

### Added

- Sessions record the sign-in client: the `User-Agent` header of the request
  that created a Session is stored on the Session (truncated to 512
  characters, empty when absent) and returned as `user_agent` by
  `GET /sessions`. Bundled adapters gain a replay-safe `0002` migration; run
  `Migrate` again on upgrade.
- `GET /me` returns the full profile: `email_verified`, `username` (empty
  when the User has none), `created_at` and `updated_at` alongside the
  existing fields.
- Every session-establishing response carries `last_sign_in_method`:
  `POST /signin`, `POST /verify-two-factor`, `POST /verify-otp`,
  `GET /verify-magic-link`, `POST /signup` and `POST /verify-email` (exactly
  when `session_token` is present), `POST /passkeys/signin-finish`,
  `GET /sso/callback`, `POST /saml/acs` and `POST /token`. The stdlib example
  enables the Last sign-in method cookie.
- Credential sign-in responses (`POST /signin`, `POST /verify-two-factor`,
  `POST /token`) carry `last_sign_in_method` in the body, independent of the
  optional Last sign-in method cookie.

### Changed

- Sign-in method values are canonical, defined once and documented as
  exactly: `password`, `magic_link`, `otp`, `passkey`, `oauth`, `sso`,
  `saml`. A Username credential now reports `password` (was `username`);
  magic-link sign-in reports `magic_link` (was `magic-link`); Email OTP
  reports `otp` (was `email-otp`); OAuth sign-in reports `oauth` (was the
  provider name); automatic sign-in after sign-up reports `password` and
  after email verification `magic_link` (was `email`).
- The Two-factor challenge response no longer writes the Last sign-in method
  cookie; it is written when the second factor completes and a Session is
  created.

## [1.0.0-beta] - 2026-11-25

The first public release of Signet: a secure-by-default, embeddable
authentication library for Go. Signet is imported into your application, not
deployed beside it. It is built on `net/http`, works with any router, and never
owns your database schema. The Go module ships together with the first
publication of the typed TypeScript and React clients.

- Go: `go get github.com/shakibdshy/signet-auth@v1.0.0-beta`
- npm: [`@shakibdshy/signet-auth-client`](https://www.npmjs.com/package/@shakibdshy/signet-auth-client)
  and [`@shakibdshy/signet-auth-react`](https://www.npmjs.com/package/@shakibdshy/signet-auth-react)
  at `1.0.0-beta`; installing the React package installs the typed client
  automatically.

### Added

#### Authentication

- Email/password auth with Argon2id hashing, transparent rehash and an optional
  bcrypt adapter.
- Passwordless first factors: magic links, email OTP and usernames.
- Passkeys (WebAuthn) as a first factor, with an application-owned credential
  store and single-use ceremony proofs.
- TOTP second factor with backup codes.
- OAuth sign-in with Google, GitHub and generic OIDC: PKCE with encrypted
  expiring state, a redirect allowlist and verified-only account linking.
- Automatic sign-in after sign-up or verification, with a combined
  verify-and-sign-in method.
- Email verification, verified email change, password reset and verified
  account deletion, all via single-use hashed proofs.

#### Sessions, tokens and request security

- Cookie sessions with idle and absolute timeouts, auth middleware, session
  listing and revocation.
- Optional JWT access tokens with rotating hashed refresh tokens, replay
  containment, key rings and JWKS.
- Signed double-submit CSRF with same-origin checks.
- Trusted proxies, a window-aware rate limiter, breach checks and captcha
  checks.

#### Authorization

- Application-managed roles and permissions.
- Digest-only API keys with atomic verification and an opt-in per-route
  middleware.
- Organizations with memberships and an active-organization cookie.
- Guarded admin management with impersonation: fresh-session confirmation,
  queryable audits and self-action blocks.
- Account controls: `UpdateUser`, `SetPassword`, `VerifyPassword`.

#### Federation and provisioning (opt-in)

- Authorization server: authorization code with PKCE, refresh token rotation,
  exact scopes, audiences, consent callback and device authorization.
- Per-organization OIDC SSO and SAML 2.0 web SSO.
- SCIM 2.0 user and group provisioning with group-to-role projection.

#### TypeScript and React clients

- The typed client covers every frontend-reachable endpoint of the HTTP
  contract: second factor management (`enableTwoFactor`, `verifyTwoFactor`,
  `disableTwoFactor`, `regenerateBackupCodes`), verified email change
  (`changeEmail`, `verifyChangeEmail`), linked account listing and unlinking
  (`listAccounts`, `unlinkAccount`) and account deletion
  (`requestAccountDeletion`, `confirmAccountDeletion`).
- React package with `SignetProvider`, `useSession()` and `sessionGuard`.
- Framework-neutral `GET /me` endpoint for non-React frontends.

#### Storage, tooling and examples

- Bring-your-own-schema storage with PostgreSQL and SQLite adapters and
  explicit migrations.
- Optional `signet.DocsHandler()` serving the generated OpenAPI document and a
  Scalar reference page.
- Examples for the standard library, chi, echo, gin and Fiber, backed by the
  PostgreSQL adapter against a local database configured with
  `SIGNET_DATABASE_URL`.
- Fuzz targets for Argon2 verifier parsing, session tokens, JSON request
  bodies, OAuth state and CSRF tokens, with a `make fuzz` target.

> **Status:** pre-1.0 beta. The planned feature set is implemented; the
> API-stability commitment arrives with `v1.0.0`.

## [0.1.0] - 2026-11-20

### Added

- Initial project structure, documentation, tooling, and CI configuration.
- Phase 0 foundation: root-package configuration with secure defaults,
  composed Store, Mailer, PasswordHasher, RateLimiter and Clock contracts,
  default User, Account, Session and Token model, sentinel errors, and a
  router-agnostic HTTP surface with placeholder endpoints.
- Domain glossary and decision records for the Go version floor and the
  root-package API boundary.
- Phase 1 email and password authentication: programmatic and HTTP sign-up,
  sign-in and sign-out, Argon2id verifiers with OWASP parameters, a bcrypt
  adapter, transparent rehash, anti-enumeration timing, rate limiting,
  Sessions with hashed tokens, redacted hooks and structured events.
  `golang.org/x/crypto` is the only third-party dependency, used for Argon2id
  and bcrypt. Other dependencies appear in later phases.
- Phase 2 session and token support: secure session cookies with derived
  __Host- prefix, RequireAuth and OptionalAuth with idle and absolute timeout
  enforcement, a same-origin CSRF guard, session listing and revocation,
  optional JWT mode with rotating hashed Refresh tokens and replay containment,
  and the /token endpoint.
- Phase 3 verification and reset: email templates with HTML and plain-text
  defaults, console and SMTP mailer adapters, single-use hashed verification
  and reset Tokens, anti-enumeration, the verified-email sign-in gate, session
  revocation and password-changed notifications.
- Phase 4 OAuth sign-in: root OAuthProvider contract, Google and GitHub
  adapters, PKCE with encrypted expiring state, redirect allowlist,
  verified-only auto-linking, one-time explicit link tokens and session
  creation on callback.
- Original Phase 5 (pre-message-numbering) storage: PostgreSQL and SQLite Store adapters with embedded explicit
  migrations, a public shared Store conformance suite, a custom-schema guide,
  and ADR 0003.
- Original Phase 6 (pre-message-numbering) release hardening: signed double-submit CSRF tokens, four runnable
  router examples in separate modules, a rewritten README with a five-minute
  quickstart and comparison, ADR 0004, and the v0.1.0 tag.
