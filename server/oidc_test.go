package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const oidcTestBase = "https://salt.example.test"

type oidcTestIdentity struct {
	subject, email string
	verified       bool
}

func TestOIDCSignIn(t *testing.T) {
	s := testServer(t)
	adminID, _ := signedIn(t, s, "admin@example.com")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuerPath = "/realm/demo"
	var issuer string
	var nonce, challenge string
	var override func(map[string]any)
	var corruptSignature bool
	var identity oidcTestIdentity
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case issuerPath + "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                issuer,
				"authorization_endpoint":                issuer + "/authorize",
				"token_endpoint":                        issuer + "/token",
				"jwks_uri":                              issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
			})
		case issuerPath + "/token":
			id, secret, ok := r.BasicAuth()
			if !ok || id != "salt-client" || secret != "test-secret" || r.ParseForm() != nil ||
				r.Form.Get("redirect_uri") != oidcTestBase+oidcRoute+"callback" ||
				sha256Sum(r.Form.Get("code_verifier")) != challenge || r.Form.Get("code") != "callback-code" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			claims := map[string]any{
				"iss": issuer, "aud": "salt-client", "sub": identity.subject,
				"email": identity.email, "email_verified": identity.verified, "name": "OIDC Test",
				"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": nonce,
			}
			if override != nil {
				override(claims)
			}
			body, _ := json.Marshal(claims)
			header := b64url([]byte(`{"alg":"RS256","kid":"test-key"}`))
			data := header + "." + b64url(body)
			sum := sha256.Sum256([]byte(data))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
			if err != nil {
				http.Error(w, "signing failed", http.StatusInternalServerError)
				return
			}
			if corruptSignature {
				signature[0] ^= 1
			}
			writeJSON(w, map[string]string{"access_token": "test-access", "token_type": "Bearer", "id_token": data + "." + b64url(signature)})
		case issuerPath + "/keys":
			writeJSON(w, map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "use": "sig", "kid": "test-key", "alg": "RS256",
				"n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	issuer = idp.URL + issuerPath
	s.oidcHTTP = idp.Client()
	s.setSetting("public_base_url", "https://SALT.EXAMPLE.TEST:443/")
	cfg := oidcSettings{Name: "OIDC Test", Issuer: issuer, ClientID: "salt-client", Secret: "test-secret", LinkByEmail: true}
	if err := s.saveOIDCSettings(cfg); err != nil {
		t.Fatal(err)
	}

	get := func(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, oidcTestBase+path, nil)
		req.Host = "SaLt.Example.Test:443"
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", len(cookies)+1)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	login := func(sub, email string, verified bool) (rec *httptest.ResponseRecorder, callback string, cookie *http.Cookie) {
		t.Helper()
		identity = oidcTestIdentity{sub, email, verified}
		start := get(oidcRoute + "start?next=%2Fdesktop%2Flogin")
		redirect, err := start.Result().Location()
		cookies := start.Result().Cookies()
		if err != nil || redirect.Host != strings.TrimPrefix(idp.URL, "https://") || len(cookies) != 1 {
			t.Fatalf("bad start: %d %v %s", start.Code, redirect, start.Body.String())
		}
		q := redirect.Query()
		nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
		if nonce == "" || challenge == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatal("missing nonce or S256 challenge")
		}
		callback = oidcRoute + "callback?code=callback-code&state=" + url.QueryEscape(q.Get("state"))
		withoutCookie := get(callback)
		if !strings.Contains(withoutCookie.Header().Get("Location"), "oauth_bad_state") {
			t.Fatal("accepted callback without browser cookie")
		}
		return get(callback, cookies[0]), callback, cookies[0]
	}
	assertError := func(rec *httptest.ResponseRecorder, code string) {
		t.Helper()
		redirect, err := rec.Result().Location()
		if err != nil || redirect.Query().Get("oauthError") != code || hasSession(rec) {
			t.Fatalf("expected %s, got status=%d redirect=%v", code, rec.Code, redirect)
		}
	}

	first, cb, cookie := login("admin-subject", "admin@example.com", true)
	if !hasSession(first) || first.Header().Get("Location") != "/desktop/login" {
		t.Fatalf("admin was not linked on first login: %s", first.Header().Get("Location"))
	}
	var linked string
	if err := s.db.QueryRow(`SELECT user_id FROM oidc_identities WHERE issuer = ? AND subject = ?`,
		issuer, "admin-subject").Scan(&linked); err != nil || linked != adminID {
		t.Fatalf("linked wrong account: %q %v", linked, err)
	}
	assertError(get(cb, cookie), "oauth_bad_state")

	again, _, _ := login("admin-subject", "changed@example.com", true)
	if !hasSession(again) {
		t.Fatal("known subject failed after email change")
	}
	collision, _, _ := login("different-subject", "admin@example.com", true)
	assertError(collision, "oidc_account_unavailable")
	unverified, _, _ := login("another-subject", "new@example.com", false)
	assertError(unverified, "oidc_email_required")
	inviteOnly, _, _ := login("new-subject", "new@example.com", true)
	assertError(inviteOnly, "oidc_signup_blocked")

	s.setSetting("signup_mode", "domain")
	s.setSetting("allowed_domains", "example.com")
	newAccount, _, _ := login("new-subject", "new@example.com", true)
	if !hasSession(newAccount) {
		t.Fatalf("allowed domain could not sign in: %s", newAccount.Header().Get("Location"))
	}
	var admin, verified int
	if err := s.db.QueryRow(`SELECT is_admin, email_verified FROM users WHERE email = 'new@example.com'`).Scan(&admin, &verified); err != nil || admin != 0 || verified != 1 {
		t.Fatalf("unexpected new account: admin=%d, email_verified=%d, err=%v", admin, verified, err)
	}
	s.db.Exec(`UPDATE users SET disabled = 1 WHERE email = 'new@example.com'`)
	disabled, _, _ := login("new-subject", "new@example.com", true)
	assertError(disabled, "oidc_account_unavailable")

	for _, test := range []struct {
		field string
		value any
	}{
		{"nonce", "wrong"}, {"iss", "https://other.example.test"}, {"aud", "different-client"},
		{"exp", time.Now().Add(-time.Hour).Unix()},
	} {
		override = func(claims map[string]any) { claims[test.field] = test.value }
		// Each callback gets a new per-IP allowance.
		s.oidcRate = newRateLimiter(30, 10)
		rec, _, _ := login("admin-subject", "admin@example.com", true)
		assertError(rec, "oauth_failed")
	}
	override = func(claims map[string]any) {
		claims["aud"] = []string{"salt-client", "untrusted-client"}
		claims["azp"] = "salt-client"
	}
	additionalAudience, _, _ := login("admin-subject", "admin@example.com", true)
	assertError(additionalAudience, "oauth_failed")

	override = nil
	corruptSignature = true
	rec, _, _ := login("admin-subject", "admin@example.com", true)
	assertError(rec, "oauth_failed")

	corruptSignature = false
	if err := RebindOIDCIdentity(s.dataDir, issuer, "admin@example.com", "new-subject"); err == nil {
		t.Fatal("rebound the admin to another user's subject")
	}
	if err := RebindOIDCIdentity(s.dataDir, issuer, "admin@example.com", "replacement-subject"); err != nil {
		t.Fatal(err)
	}
	var sessions int
	if err := s.db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = ?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("expected no sessions after rebind, got %d: %v", sessions, err)
	}
	replaced, _, _ := login("admin-subject", "admin@example.com", true)
	assertError(replaced, "oidc_account_unavailable")
	migrated, _, _ := login("replacement-subject", "", false)
	if !hasSession(migrated) {
		t.Fatalf("replacement subject could not sign in: %s", migrated.Header().Get("Location"))
	}
}

func TestOIDCStartsDoNotSpendPasswordBudget(t *testing.T) {
	s := testServer(t)
	start := func() int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://alternate.example.test"+oidcRoute+"start", nil)
		req.RemoteAddr = "192.0.2.2:1234"
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	for range 12 {
		if got := start(); got != http.StatusFound {
			t.Fatalf("unconfigured OIDC returned %d, want a settings redirect", got)
		}
	}
	s.setSetting("public_base_url", oidcTestBase)
	if err := s.saveOIDCSettings(oidcSettings{Name: "Provider", Issuer: "https://id.example.test", ClientID: "client", Secret: "secret"}); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if got := start(); got != http.StatusFound {
			t.Fatalf("configured OIDC returned %d before using its budget", got)
		}
	}
	if got := start(); got != http.StatusTooManyRequests {
		t.Fatalf("configured OIDC returned %d after using its budget", got)
	}
	if !s.loginRate.allow("192.0.2.2") {
		t.Fatal("OIDC starts used the password budget")
	}
}

func TestOIDCSettingsHideSecretAndRequireNewCredentialsOnIssuerChange(t *testing.T) {
	s := testServer(t)
	_, admin := signedIn(t, s, "admin@example.com")
	saved := putSettings(t, s, admin, `{"oidc":{"name":"Pocket ID","issuer":"https://id.example.test","clientId":"test","clientSecret":"test-secret","linkByEmail":true}}`)
	if saved.Code != http.StatusOK || strings.Contains(saved.Body.String(), "test-secret") || !strings.Contains(saved.Body.String(), `"secretSet":true`) {
		t.Fatalf("unexpected settings response: %d %s", saved.Code, saved.Body.String())
	}
	edited := putSettings(t, s, admin, `{"oidc":{"name":"Other","issuer":"https://other.example.test","clientId":"test","clientSecret":""}}`)
	if edited.Code != http.StatusBadRequest || s.oidcSettings().Issuer != "https://id.example.test" {
		t.Fatalf("issuer replaced without a new secret: %d %s", edited.Code, edited.Body.String())
	}
}

func TestOIDCAppliesToExistingSQLiteDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), DBFile)
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE oidc_identities;
		INSERT INTO users (id, email, name, password_hash, is_admin, created_at)
		VALUES ('owner', 'owner@example.com', 'Owner', 'test-hash', 1, '2026-01-01')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO oidc_identities (issuer, subject, user_id)
		VALUES ('https://id.example.com', 'owner-subject', 'owner')`); err != nil {
		t.Fatal(err)
	}
	var admin int
	if err := db.QueryRow(`SELECT is_admin FROM users WHERE id = 'owner'`).Scan(&admin); err != nil || admin != 1 {
		t.Fatalf("upgrade changed the existing owner: %d %v", admin, err)
	}
}
