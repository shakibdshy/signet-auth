package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shakibdshy/signet-auth"
	"github.com/shakibdshy/signet-auth/internal/testutil"
)

// The endpoints that serialise result structs whole once emitted Go-cased
// JSON keys (User, SessionToken, Sessions, Organization, Organizations,
// Members, Users, Token, AdminID); the wire is snake_case everywhere, like
// every other endpoint, and set-active-organization takes organization_id
// like the member endpoints.

func TestPasskeyFinishWireKeysAreSnakeCase(t *testing.T) {
	protocol := &fakePasskeyProtocol{}
	cfg := testutil.NewConfig()
	cfg.Store = testutil.NewStore()
	cfg.Mailer = testutil.NewMailer()
	cfg.RateLimiter = &testutil.Limiter{Allowed: true}
	cfg.Passkeys = &signet.PasskeysConfig{
		RPID: "example.com", RPOrigins: []string{"https://example.com"},
		Store: newFakePasskeyStore(), Protocol: protocol,
	}
	client, err := signet.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	userID, _ := passkeyUser(t, client)
	protocol.userID = userID
	ctx := context.Background()
	begin, err := client.BeginPasskeySignIn(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/passkeys/signin-finish",
		strings.NewReader(`{"token":"`+begin.Token+`","response":{}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if _, ok := body["user"]; !ok {
		t.Fatalf("passkey finish must return the lowercase user key: %s", rec.Body.String())
	}
	if _, ok := body["session_token"]; !ok {
		t.Fatalf("passkey finish must return the lowercase session_token key: %s", rec.Body.String())
	}
	for _, goCased := range []string{"User", "SessionToken"} {
		if _, ok := body[goCased]; ok {
			t.Fatalf("passkey finish still returns the Go-cased %q key: %s", goCased, rec.Body.String())
		}
	}
}

func TestAdminUserSessionsWireKeysAreSnakeCase(t *testing.T) {
	authorizer := &fakeAuthorizer{allowed: map[string]bool{"sessions:revoke": true}}
	client, _ := adminClient(t, authorizer, 1, nil)
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "admin@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp admin: %v", err)
	}
	adminSignIn, err := client.SignIn(ctx, signet.SignInInput{Email: "admin@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn admin: %v", err)
	}
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "target@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}
	target, err := client.SignIn(ctx, signet.SignInInput{Email: "target@example.com", Password: "correct horse"})
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin-user-sessions?user_id="+target.User.ID, nil)
	req.AddCookie(&http.Cookie{Name: "__Host-signet_session", Value: adminSignIn.SessionToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	rec := httptest.NewRecorder()
	client.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if _, ok := body["sessions"]; !ok {
		t.Fatalf("admin session list must return the lowercase sessions key: %s", rec.Body.String())
	}
	if _, ok := body["Sessions"]; ok {
		t.Fatalf("admin session list still returns the Go-cased Sessions key: %s", rec.Body.String())
	}
}

// assertWireKeys decodes a JSON object and requires the lowercase keys to be
// present and the Go-cased keys absent.
func assertWireKeys(t *testing.T, body []byte, want, banned []string) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("body = %s", body)
	}
	for _, key := range want {
		if _, ok := m[key]; !ok {
			t.Fatalf("response must return the lowercase %q key: %s", key, body)
		}
	}
	for _, key := range banned {
		if _, ok := m[key]; ok {
			t.Fatalf("response still returns the Go-cased %q key: %s", key, body)
		}
	}
}

func TestOrganizationWireKeysAreSnakeCase(t *testing.T) {
	client, _, _, cookies, csrf := selfServeClient(t, newFakeOrganizationStore())
	ctx := context.Background()
	if _, err := client.SignUp(ctx, signet.SignUpInput{Email: "member@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("SignUp: %v", err)
	}

	created := postSelfServe(t, client, "/organizations", `{"name":"Acme"}`, cookies, csrf)
	if created.Code != http.StatusCreated {
		t.Fatalf("create org status = %d, body = %s", created.Code, created.Body.String())
	}
	assertWireKeys(t, created.Body.Bytes(), []string{"organization"}, []string{"Organization"})
	var createdOrg struct {
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdOrg); err != nil || createdOrg.Organization.ID == "" {
		t.Fatalf("organization.id missing: %s", created.Body.String())
	}
	org := createdOrg.Organization

	if listed := getSelfServe(t, client, "/organizations", cookies); listed.Code != http.StatusOK {
		t.Fatalf("list orgs status = %d, body = %s", listed.Code, listed.Body.String())
	} else {
		assertWireKeys(t, listed.Body.Bytes(), []string{"organizations"}, []string{"Organizations"})
	}

	added := postSelfServe(t, client, "/organization-members/add",
		`{"organization_id":"`+org.ID+`","email":"member@example.com","role":"member"}`, cookies, csrf)
	if added.Code != http.StatusOK {
		t.Fatalf("member add status = %d, body = %s", added.Code, added.Body.String())
	}
	listed := getSelfServe(t, client, "/organization-members?organization_id="+org.ID, cookies)
	if listed.Code != http.StatusOK {
		t.Fatalf("member list status = %d, body = %s", listed.Code, listed.Body.String())
	}
	assertWireKeys(t, listed.Body.Bytes(), []string{"members"}, []string{"Members"})
	var members struct {
		Members []map[string]any `json:"members"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &members); err != nil || len(members.Members) == 0 {
		t.Fatalf("members body = %s", listed.Body.String())
	}
	for _, key := range []string{"user_id", "role", "name", "email"} {
		if _, ok := members.Members[0][key]; !ok {
			t.Fatalf("member entry must return the lowercase %q key: %s", key, listed.Body.String())
		}
	}
	for _, key := range []string{"UserID", "Role", "Name", "Email"} {
		if _, ok := members.Members[0][key]; ok {
			t.Fatalf("member entry still returns the Go-cased %q key: %s", key, listed.Body.String())
		}
	}

	if active := postSelfServe(t, client, "/set-active-organization", `{"organization_id":"`+org.ID+`"}`, cookies, csrf); active.Code != http.StatusOK {
		t.Fatalf("set active with organization_id status = %d, body = %s", active.Code, active.Body.String())
	}
	if stale := postSelfServe(t, client, "/set-active-organization", `{"org_id":"`+org.ID+`"}`, cookies, csrf); stale.Code != http.StatusBadRequest {
		t.Fatalf("set active with the removed org_id key status = %d, body = %s; want 400 invalid_input", stale.Code, stale.Body.String())
	}
	if read := getSelfServe(t, client, "/active-organization", cookies); read.Code != http.StatusOK {
		t.Fatalf("active org status = %d", read.Code)
	} else {
		assertWireKeys(t, read.Body.Bytes(), []string{"id"}, []string{"ID"})
	}

	adminClient, adminStore, _, adminToken := adminFixture(t, nil)
	target := adminStore.UsersByEmail["target@example.com"]
	adminCookies := &http.Cookie{Name: "__Host-signet_session", Value: adminToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	adminCSRFToken, adminCSRFCookie := issueCSRFToken(t, adminClient)
	adminPost := func(path, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.AddCookie(adminCookies)
		req.AddCookie(adminCSRFCookie)
		req.Header.Set("X-CSRF-Token", adminCSRFToken)
		adminClient.Handler().ServeHTTP(rr, req)
		return rr
	}
	adminGet := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(adminCookies)
		adminClient.Handler().ServeHTTP(rr, req)
		return rr
	}
	imp := adminPost("/impersonate", `{"user_id":"`+target.ID+`"}`)
	if imp.Code != http.StatusOK {
		t.Fatalf("impersonate status = %d, body = %s", imp.Code, imp.Body.String())
	}
	assertWireKeys(t, imp.Body.Bytes(), []string{"token", "admin_id"}, []string{"Token", "AdminID"})
	users := adminGet("/admin-users")
	if users.Code != http.StatusOK {
		t.Fatalf("admin users status = %d, body = %s", users.Code, users.Body.String())
	}
	assertWireKeys(t, users.Body.Bytes(), []string{"users"}, []string{"Users"})
}
