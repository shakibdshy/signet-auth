package signet

import (
	"context"
	"time"

	"github.com/shakibdshy/signet-auth/internal/auth"
	"github.com/shakibdshy/signet-auth/internal/authorization"
	"github.com/shakibdshy/signet-auth/internal/core"
	"github.com/shakibdshy/signet-auth/internal/mail"
)

// RateLimitRule overrides the limiter and key prefix for one endpoint.
type RateLimitRule = core.RateLimitRule

// NewMemoryAuthorizer returns an in-memory Authorizer from role statements
// and a callback that supplies a User's roles.
func NewMemoryAuthorizer(statements RoleStatements, roles func(context.Context, string) []string) Authorizer {
	converted := make(map[string][]string, len(statements))
	for role, permissions := range statements {
		for _, permission := range permissions {
			converted[role] = append(converted[role], string(permission))
		}
	}
	return authorization.NewMemoryAuthorizer(authorization.MemoryConfig{
		Statements: converted, Roles: roles,
	})
}

// NewOrgAuthorizeIn returns the built-in organization policy: it grants
// member-add, member-remove and member-role to members whose organization
// role is one of the named managerRoles — the organization's owner and admin
// roles when none are named — re-reading membership on every check. Signet
// installs it automatically when OrganizationStore is set and AuthorizeIn is
// not; wire it explicitly to override or restrict that policy.
func NewOrgAuthorizeIn(store OrganizationStore, managerRoles ...string) AuthorizeIn {
	return authorization.NewOrgAuthorizeIn(store, managerRoles...)
}

// Version is the current Signet version. It changes with every release tag.
const Version = "1.0.0-rc.2"

// Clock supplies the current time so time-dependent behaviour can be tested
// without waiting.
type Clock = core.Clock

// SystemClock is the production Clock, backed by time.Now.
type SystemClock struct{}

// Now returns the current local time.
func (SystemClock) Now() time.Time { return time.Now() }

// Message is the email Signet asks a Mailer to deliver.
type Message = core.Message

// Mailer delivers transactional email such as verification and password
// reset messages.
type Mailer = core.Mailer

// RateLimiter decides whether an action identified by a key may proceed.
type RateLimiter = core.RateLimiter

// Store is the complete persistence contract Signet requires. It composes the
// four narrow contracts so an adapter can be written and tested one concern
// at a time. Lookup misses return ErrNotFound.
type Store = core.Store

// UserStore persists Users.
type UserStore = core.UserStore

// AccountStore persists Accounts.
type AccountStore = core.AccountStore

// SessionStore persists Sessions.
type SessionStore = core.SessionStore

// TokenStore persists Tokens.
type TokenStore = core.TokenStore

// AutoSignInConfig opts into issuing a Session at Sign-up or verification.
type AutoSignInConfig = core.AutoSignInConfig

// VerifyEmailAndSignInResult carries the User and Session from verification.
type VerifyEmailAndSignInResult = core.VerifyEmailAndSignInResult

// User is the person whose identity Signet manages. A User is the stable
// subject that Accounts and Sessions belong to.
type User = core.User

// Account is a named way a User authenticates: either a credential or a link
// to an external identity provider. A User has one credential Account and may
// have several provider Accounts.
type Account = core.Account

// SystemOwnerID scopes API keys with no owning User.
const SystemOwnerID = core.SystemOwnerID

// RoleStatements maps role names to their granted permissions.
type RoleStatements = core.RoleStatements

// Permission is an exact resource:action authorization string.
type Permission = core.Permission

// Published permission strings used by guarded operations.
const (
	PermissionUsersBan         = core.PermissionUsersBan
	PermissionUsersSetRole     = core.PermissionUsersSetRole
	PermissionUsersImpersonate = core.PermissionUsersImpersonate
	PermissionSessionsRevoke   = core.PermissionSessionsRevoke
	PermissionAPIKeysCreate    = core.PermissionAPIKeysCreate
	PermissionAPIKeysRevoke    = core.PermissionAPIKeysRevoke
	PermissionOrgsCreate       = core.PermissionOrgsCreate
	PermissionOrgsMemberAdd    = core.PermissionOrgsMemberAdd
	PermissionOrgsMemberRemove = core.PermissionOrgsMemberRemove
	PermissionOrgsMemberRole   = core.PermissionOrgsMemberRole
)

// TokenPasskeyRegistration proves a WebAuthn registration ceremony.
const TokenPasskeyRegistration = core.TokenPasskeyRegistration

// TokenPasskeyAuthentication proves a WebAuthn authentication ceremony.
const TokenPasskeyAuthentication = core.TokenPasskeyAuthentication

// TokenKind identifies the sensitive flow a Token proves.
type TokenKind = core.TokenKind

const (
	// TokenVerifyEmail proves a request to verify an email address.
	TokenVerifyEmail = core.TokenVerifyEmail
	// TokenDeleteUser proves a request to delete an Account.
	TokenDeleteUser = core.TokenDeleteUser
	// TokenChangeEmail proves a request to change a User's email address.
	TokenChangeEmail = core.TokenChangeEmail
	// TokenResetPassword proves a request to reset a password.
	TokenResetPassword = core.TokenResetPassword
	// TokenOAuthLink proves a request to link an external provider Account.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenOAuthLink = core.TokenOAuthLink
	// TokenRefresh is a rotating credential used to obtain a new Access token.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenRefresh = core.TokenRefresh
	// TokenOAuthState is an OAuth round trip's state, consumed on callback.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenOAuthState = core.TokenOAuthState
	// TokenMagicLink proves a passwordless magic-link sign-in.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenMagicLink = core.TokenMagicLink
	// TokenEmailOTP proves a passwordless six-digit email sign-in.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenEmailOTP = core.TokenEmailOTP
	// TokenTwoFactor proves a first factor awaiting a Second factor.
	//nolint:gosec // G101: a kind discriminator, not a credential.
	TokenTwoFactor = core.TokenTwoFactor
)

// Token is a single-use proof for one sensitive flow. Hash holds the stored
// form of the proof; the raw value is never persisted.
type Token = core.Token

// OAuthIdentity is the information a provider reports about a User.
type OAuthIdentity = core.OAuthIdentity

// OAuthProvider is the contract an external identity provider implements.
type OAuthProvider = core.OAuthProvider

// AuthURLWithNonce is implemented by Providers that bind an OIDC nonce.
type AuthURLWithNonce = core.AuthURLWithNonce

// ExchangeWithNonce is implemented by Providers that verify an OIDC nonce.
type ExchangeWithNonce = core.ExchangeWithNonce

// OAuthConfig enables external sign-in providers.
type OAuthConfig = core.OAuthConfig

// TemplateData is the information available to an email template.
type TemplateData = core.TemplateData

// EmailTemplates renders the transactional email Signet sends.
type EmailTemplates = core.EmailTemplates

// MagicLinkTemplates optionally renders the passwordless magic-link email.
type MagicLinkTemplates = core.MagicLinkTemplates

// EmailOTPTemplates optionally renders the passwordless OTP email.
type EmailOTPTemplates = core.EmailOTPTemplates

// DefaultTemplates is the built-in email template set.
var DefaultTemplates = mail.DefaultTemplates

// PasswordHasher stores and verifies password verifiers. The encoded value
// returned by Hash carries its algorithm and parameters so it can be upgraded.
type PasswordHasher = core.PasswordHasher

// Argon2idHasher stores password verifiers as Argon2id PHC strings. Its zero
// value uses the OWASP-recommended parameters.
type Argon2idHasher = auth.Argon2idHasher

// Session is one authenticated visit by a User.
type Session = core.Session

// APIKey is a digest-only credential for a non-human client.
type APIKey = core.APIKey

// Principal is the identity attached to a verified API key.
type Principal = core.Principal

// CreateAPIKeyInput describes a new API key.
type CreateAPIKeyInput = core.CreateAPIKeyInput

// CreateAPIKeyResult carries the raw key once and its stored record.
type CreateAPIKeyResult = core.CreateAPIKeyResult

// ListAPIKeysInput selects the keys owned by a User.
type ListAPIKeysInput = core.ListAPIKeysInput

// ListAPIKeysResult contains a User's API keys.
type ListAPIKeysResult = core.ListAPIKeysResult

// RevokeAPIKeyInput identifies a key to revoke.
type RevokeAPIKeyInput = core.RevokeAPIKeyInput

// Organization is a group of Users sharing membership and roles.
type Organization = core.Organization

// OrganizationStore persists Organizations and Memberships.
type OrganizationStore = core.OrganizationStore

// AdminUserStore lists Users for administrative management.
type AdminUserStore = core.AdminUserStore

// CreateOrganizationInput describes a new Organization.
type CreateOrganizationInput = core.CreateOrganizationInput

// CreateOrganizationResult carries the created Organization.
type CreateOrganizationResult = core.CreateOrganizationResult

// ListOrganizationsInput selects a User's Organizations.
type ListOrganizationsInput = core.ListOrganizationsInput

// ListOrganizationsResult contains a User's Organizations.
type ListOrganizationsResult = core.ListOrganizationsResult

// AddOrganizationMemberInput adds a Member to an Organization.
type AddOrganizationMemberInput = core.AddOrganizationMemberInput

// ListOrganizationMembersInput selects an Organization's Members.
type ListOrganizationMembersInput = core.ListOrganizationMembersInput

// MemberInfo is a safe representation of a Membership.
type MemberInfo = core.MemberInfo

// ListOrganizationMembersResult contains an Organization's Members.
type ListOrganizationMembersResult = core.ListOrganizationMembersResult

// SetActiveOrganizationInput selects an Active organization.
type SetActiveOrganizationInput = core.SetActiveOrganizationInput

// ActiveOrganization is the currently selected Organization.
type ActiveOrganization = core.ActiveOrganization

// UserInfo is a safe representation of a User.
type UserInfo = core.UserInfo

// AdminListUsersInput selects the User list for an administrator.
type AdminListUsersInput = core.AdminListUsersInput

// AdminListUsersResult contains safe User fields.
type AdminListUsersResult = core.AdminListUsersResult

// BanUserInput describes an administrative ban.
type BanUserInput = core.BanUserInput

// UnbanUserInput identifies a User to unban.
type UnbanUserInput = core.UnbanUserInput

// AdminSetUserRoleInput assigns global roles to a User.
type AdminSetUserRoleInput = core.AdminSetUserRoleInput

// ImpersonateUserInput starts an impersonation Session.
type ImpersonateUserInput = core.ImpersonateUserInput

// ImpersonationResult carries the temporary credentials.
type ImpersonationResult = core.ImpersonationResult

// StopImpersonatingInput identifies an impersonation to stop.
type StopImpersonatingInput = core.StopImpersonatingInput

// PasskeysConfig configures passkeys as a first factor.
type PasskeysConfig = core.PasskeysConfig

// PasskeyStore persists WebAuthn credentials.
type PasskeyStore = core.PasskeyStore

// PasskeyProtocol verifies WebAuthn ceremonies.
type PasskeyProtocol = core.PasskeyProtocol

// WebAuthnCredential is the stored public-key record backing a Passkey.
type WebAuthnCredential = core.WebAuthnCredential

// PasskeyInfo is the safe public view of a WebAuthn credential.
type PasskeyInfo = core.PasskeyInfo

// PasskeyRegistrationInput starts an enrollment ceremony.
type PasskeyRegistrationInput = core.PasskeyRegistrationInput

// PasskeyCeremonyResult carries browser options and a ceremony token.
type PasskeyCeremonyResult = core.PasskeyCeremonyResult

// PasskeyFinishInput completes a registration ceremony.
type PasskeyFinishInput = core.PasskeyFinishInput

// PasskeySignInInput starts a discoverable sign-in ceremony.
type PasskeySignInInput = core.PasskeySignInInput

// PasskeyFinishSignInInput completes a sign-in ceremony.
type PasskeyFinishSignInInput = core.PasskeyFinishSignInInput

// PasskeyListInput selects a User's Passkeys.
type PasskeyListInput = core.PasskeyListInput

// PasskeyListResult contains safe Passkey fields.
type PasskeyListResult = core.PasskeyListResult

// PasskeyDeleteInput identifies a Passkey to revoke.
type PasskeyDeleteInput = core.PasskeyDeleteInput

// OAuthScope is an exact permission requested by an OAuth client.
type OAuthScope = core.OAuthScope

// Published OAuth scopes; there is no wildcard expansion.
const (
	OAuthScopeOpenID  = core.OAuthScopeOpenID
	OAuthScopeProfile = core.OAuthScopeProfile
	OAuthScopeEmail   = core.OAuthScopeEmail
	OAuthScopeOffline = core.OAuthScopeOffline
)

// OAuthClient is a registered application allowed to obtain tokens.
type OAuthClient = core.OAuthClient

// OAuthClientStore persists OAuth clients.
type OAuthClientStore = core.OAuthClientStore

// DeviceAuthorization is a pending or approved device authorization.
type DeviceAuthorization = core.DeviceAuthorization

// DeviceStore persists device authorizations.
type DeviceStore = core.DeviceStore

// AuthorizationServerConfig enables Signet as an Authorization server.
type AuthorizationServerConfig = core.AuthorizationServerConfig

// OAuthAuthorizeInput starts an authorization code flow.
type OAuthAuthorizeInput = core.OAuthAuthorizeInput

// OAuthAuthorizeResult carries an authorization code.
type OAuthAuthorizeResult = core.OAuthAuthorizeResult

// OAuthTokenInput exchanges a grant for tokens.
type OAuthTokenInput = core.OAuthTokenInput

// OAuthTokenResult is the OAuth-standard token response.
type OAuthTokenResult = core.OAuthTokenResult

// DeviceAuthorizeInput starts a Device authorization.
type DeviceAuthorizeInput = core.DeviceAuthorizeInput

// DeviceAuthorizeResult carries the User code and verification URL.
type DeviceAuthorizeResult = core.DeviceAuthorizeResult

// DeviceApproveInput approves a User code.
type DeviceApproveInput = core.DeviceApproveInput

// SSOConfig enables per-organization OIDC SSO.
type SSOConfig = core.SSOConfig

// SSOConnection is an Organization's OIDC provider configuration.
type SSOConnection = core.SSOConnection

// SSOConnectionStore persists SSO connections.
type SSOConnectionStore = core.SSOConnectionStore

// SSOConnectionInfo is the safe public view of an SSO connection.
type SSOConnectionInfo = core.SSOConnectionInfo

// SSOStartInput starts an SSO sign-in.
type SSOStartInput = core.SSOStartInput

// SSOStartResult carries the provider URL and state Token.
type SSOStartResult = core.SSOStartResult

// SSOCallbackInput completes an SSO sign-in.
type SSOCallbackInput = core.SSOCallbackInput

// SSOCallbackResult carries the Session and Organization.
type SSOCallbackResult = core.SSOCallbackResult

// SAMLStartInput starts an SP-initiated SAML ceremony.
type SAMLStartInput = core.SAMLStartInput

// SAMLStartResult carries the IdP URL and state Token.
type SAMLStartResult = core.SAMLStartResult

// SAMLACSResult carries the Session after assertion validation.
type SAMLACSResult = core.SAMLACSResult

// CreateSSOConnectionInput describes a new SSO connection.
type CreateSSOConnectionInput = core.CreateSSOConnectionInput

// DeleteSSOConnectionInput identifies a connection to delete.
type DeleteSSOConnectionInput = core.DeleteSSOConnectionInput

// SCIMConfig enables SCIM 2.0 provisioning.
type SCIMConfig = core.SCIMConfig

// SCIMStore persists external identities and directory groups.
type SCIMStore = core.SCIMStore

// SCIMGroup is a directory group mapped to a local identifier.
type SCIMGroup = core.SCIMGroup

// SCIMGroupProjector projects a directory group to application roles.
type SCIMGroupProjector = core.SCIMGroupProjector

// WindowLimiter is an optional window-aware rate-limit backend.
type WindowLimiter = core.WindowLimiter

// AuditQueryInput filters a query over Audit events.
type AuditQueryInput = core.AuditQueryInput

// AuditQueryStore records and queries Audit events.
type AuditQueryStore = core.AuditQueryStore

// UpdateUserInput carries safe profile changes.
type UpdateUserInput = core.UpdateUserInput

// SetPasswordInput sets an initial password for a User without one.
type SetPasswordInput = core.SetPasswordInput

// VerifyPasswordInput checks a password without creating a Session.
type VerifyPasswordInput = core.VerifyPasswordInput

// AccountInfo is the safe representation of an Account.
type AccountInfo = core.AccountInfo

// ListAccountsInput selects the User whose Accounts should be listed.
type ListAccountsInput = core.ListAccountsInput

// ListAccountsResult contains the safe fields of a User's Accounts.
type ListAccountsResult = core.ListAccountsResult

// UnlinkAccountInput identifies one Account to unlink.
type UnlinkAccountInput = core.UnlinkAccountInput

// SetUsernameInput sets or replaces a User's Username.
type SetUsernameInput = core.SetUsernameInput

// SetUsernameResult carries the stored, normalized Username.
type SetUsernameResult = core.SetUsernameResult

// SessionInfo is the safe representation of a Session.
type SessionInfo = core.SessionInfo

// SessionUser is the safe profile of the User behind the current Session, as
// returned by GET /me.
type SessionUser = core.SessionUser

// ListSessionsInput selects the User whose Sessions should be listed.
type ListSessionsInput = core.ListSessionsInput

// ListSessionsResult contains the safe fields of a User's Sessions.
type ListSessionsResult = core.ListSessionsResult

// RevokeSessionInput identifies one Session to revoke.
type RevokeSessionInput = core.RevokeSessionInput

// RevokeAllSessionsInput identifies the User whose Sessions should be revoked.
type RevokeAllSessionsInput = core.RevokeAllSessionsInput

// SignUpInput is the input to a sign-up.
type SignUpInput = core.SignUpInput

// SignUpResult is the outcome of a successful sign-up.
type SignUpResult = core.SignUpResult

// SignInInput is the input to a sign-in.
type SignInInput = core.SignInInput

// SignInResult is the outcome of a successful sign-in.
type SignInResult = core.SignInResult

// EnableTwoFactorInput enables Second factor enrollment.
type EnableTwoFactorInput = core.EnableTwoFactorInput

// EnableTwoFactorResult carries a provisioning URI and Backup codes.
type EnableTwoFactorResult = core.EnableTwoFactorResult

// VerifyTwoFactorInput exchanges a Two-factor challenge for a Session.
type VerifyTwoFactorInput = core.VerifyTwoFactorInput

// DisableTwoFactorInput removes a Second factor enrollment.
type DisableTwoFactorInput = core.DisableTwoFactorInput

// RegenerateBackupCodesInput replaces all Backup codes.
type RegenerateBackupCodesInput = core.RegenerateBackupCodesInput

// RegenerateBackupCodesResult carries fresh Backup codes.
type RegenerateBackupCodesResult = core.RegenerateBackupCodesResult

// SendMagicLinkInput requests a magic-link sign-in email.
type SendMagicLinkInput = core.SendMagicLinkInput

// VerifyMagicLinkInput carries a magic-link proof and, optionally, a callback URL.
type VerifyMagicLinkInput = core.VerifyMagicLinkInput

// SendEmailOTPInput requests a six-digit sign-in code by email.
type SendEmailOTPInput = core.SendEmailOTPInput

// VerifyEmailOTPInput carries a sign-in code and its email address.
type VerifyEmailOTPInput = core.VerifyEmailOTPInput

// SignOutInput is the input to a sign-out.
type SignOutInput = core.SignOutInput

// RequestDeleteUserInput identifies the User requesting account deletion.
type RequestDeleteUserInput = core.RequestDeleteUserInput

// ConfirmDeleteUserInput carries the proof from a deletion email.
type ConfirmDeleteUserInput = core.ConfirmDeleteUserInput

// ChangeEmailInput carries the new address and current password for an authenticated User.
type ChangeEmailInput = core.ChangeEmailInput

// VerifyEmailChangeInput carries the proof from an email-change message.
type VerifyEmailChangeInput = core.VerifyEmailChangeInput

// ChangePasswordInput carries the current and new password for an authenticated User.
type ChangePasswordInput = core.ChangePasswordInput

// SendVerificationInput requests a verification email for an email address.
type SendVerificationInput = core.SendVerificationInput

// VerifyEmailInput carries a verification Token.
type VerifyEmailInput = core.VerifyEmailInput

// SendPasswordResetInput requests a password reset email.
type SendPasswordResetInput = core.SendPasswordResetInput

// ResetPasswordInput carries a reset Token and the replacement password.
type ResetPasswordInput = core.ResetPasswordInput

// JWTConfig enables optional bearer-token mode. A nil Config.JWT keeps cookie
// sessions only.
type JWTConfig = core.JWTConfig

// TokenInput selects an exchange: supply email and password, or a Refresh token.
type TokenInput = core.TokenInput

// TokenPair is the result of a token exchange or refresh.
type TokenPair = core.TokenPair

// OAuthStartInput selects a provider and redirect target.
type OAuthStartInput = core.OAuthStartInput

// OAuthStartResult carries the provider authorization URL.
type OAuthStartResult = core.OAuthStartResult

// OAuthCallbackInput carries the provider code and state.
type OAuthCallbackInput = core.OAuthCallbackInput

// OAuthCallbackResult carries a User or a one-time link token.
type OAuthCallbackResult = core.OAuthCallbackResult

// LinkOAuthAccountInput carries the link token and authenticated User ID.
type LinkOAuthAccountInput = core.LinkOAuthAccountInput
