package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcSetting      = "oidc_login"
	oidcRoute        = "/api/oauth/oidc/"
	oidcFlowLifetime = 10 * time.Minute
)

type oidcSettings struct {
	Name        string `json:"name"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"clientId"`
	Secret      string `json:"clientSecret"`
	LinkByEmail bool   `json:"linkByEmail"`
}

func (c oidcSettings) enabled() bool {
	return c.Name != "" && c.Issuer != "" && c.ClientID != "" && c.Secret != ""
}

func (s *Server) oidcSettings() oidcSettings {
	var cfg oidcSettings
	_ = json.Unmarshal([]byte(s.setting(oidcSetting, "{}")), &cfg)
	return cfg
}

func oidcHTTPSURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func oidcPublicOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !oidcHTTPSURL(u) || u.RawQuery != "" || u.ForceQuery || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return ""
	}
	authority := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != "443" {
		authority = net.JoinHostPort(authority, port)
	} else if strings.Contains(authority, ":") {
		authority = "[" + authority + "]"
	}
	return "https://" + authority
}

func (s *Server) saveOIDCSettings(cfg oidcSettings) error {
	old := s.oidcSettings()
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if cfg.Issuer == "" && cfg.ClientID == "" && cfg.Secret == "" {
		cfg = oidcSettings{}
	} else {
		if cfg.Secret == "" && cfg.Issuer == old.Issuer && cfg.ClientID == old.ClientID {
			cfg.Secret = old.Secret
		}
		issuer, err := url.Parse(cfg.Issuer)
		if err != nil || !oidcHTTPSURL(issuer) || issuer.RawQuery != "" || issuer.ForceQuery ||
			!cfg.enabled() || len(cfg.Name) > 120 || len(cfg.Issuer) > 2048 ||
			len(cfg.ClientID) > 512 || len(cfg.Secret) > 4096 || strings.IndexFunc(cfg.Name, unicode.IsControl) >= 0 {
			return errOIDCSettings
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO app_settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, oidcSetting, string(raw))
	return err
}

var errOIDCSettings = errors.New("invalid OIDC settings")

type oidcTransport struct{ http.RoundTripper }

func (t oidcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !oidcHTTPSURL(r.URL) {
		return nil, errors.New("OIDC requires HTTPS")
	}
	res, err := t.RoundTripper.RoundTrip(r)
	if err == nil {
		res.Body = http.MaxBytesReader(nil, res.Body, 1<<20)
	}
	return res, err
}

var oidcSharedNetwork = netip.MustParsePrefix("100.64.0.0/10")

func newOIDCHTTPClient() *http.Client {
	allowed := strings.Split(Env("OIDC_PRIVATE_HOSTS"), ",")
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialChecked(ctx, network, addr, func(host string, ip net.IP) error {
			permitPrivate := slices.ContainsFunc(allowed, func(entry string) bool {
				return strings.EqualFold(strings.TrimSpace(entry), host)
			})
			parsed, ok := netip.AddrFromSlice(ip)
			if !ok || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
				(!permitPrivate && (!ip.IsGlobalUnicast() || ip.IsPrivate() || oidcSharedNetwork.Contains(parsed.Unmap()))) {
				return errors.New("OIDC endpoint resolves to a restricted address")
			}
			return nil
		})
	}}
	return &http.Client{
		Transport:     oidcTransport{transport},
		Timeout:       12 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type oidcFlow struct {
	settings                       oidcSettings
	provider                       *oidc.Provider
	config                         oauth2.Config
	browser, verifier, nonce, next string
	expiry                         time.Time
}

func (s *Server) rememberOIDCFlow(state string, flow oidcFlow) bool {
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	now := time.Now()
	for key, queued := range s.oidcFlows {
		if !queued.expiry.After(now) {
			delete(s.oidcFlows, key)
		}
	}
	if len(s.oidcFlows) >= 1024 {
		return false
	}
	s.oidcFlows[state] = flow
	return true
}

func (s *Server) consumeOIDCFlow(state, browser string) (oidcFlow, bool) {
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	flow, ok := s.oidcFlows[state]
	if !ok || subtle.ConstantTimeCompare([]byte(flow.browser), []byte(browser)) != 1 {
		return oidcFlow{}, false
	}
	delete(s.oidcFlows, state)
	return flow, flow.expiry.After(time.Now())
}

func oidcReturnPath(next string) string {
	next = safeNext(next)
	u, err := url.Parse(next)
	if err != nil || u.Host != "" || strings.HasPrefix(u.Path, "//") ||
		strings.Contains(u.Path, "\\") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return ""
	}
	return next
}

func (s *Server) startOIDC(w http.ResponseWriter, r *http.Request) {
	cfg := s.oidcSettings()
	base := oidcPublicOrigin(s.setting("public_base_url", ""))
	if !cfg.enabled() || base == "" {
		loginErrorRedirect(w, r, "oauth_not_configured", "This sign-in method is not configured.")
		return
	}
	if !s.oidcRate.allow(s.clientIP(r)) {
		httpError(w, http.StatusTooManyRequests, "too many login attempts, please wait")
		return
	}
	next := oidcReturnPath(r.URL.Query().Get("next"))
	if base != oidcPublicOrigin("https://"+r.Host) || !isHTTPS(r) {
		query := url.Values{}
		query.Set("next", next)
		http.Redirect(w, r, base+oidcRoute+"start?"+query.Encode(), http.StatusFound)
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.oidcHTTP)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		return
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		JWKS        string   `json:"jwks_uri"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if provider.Claims(&metadata) != nil {
		loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		return
	}
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKS} {
		u, err := url.Parse(raw)
		if err != nil || !oidcHTTPSURL(u) {
			loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
			return
		}
	}
	switch {
	case metadata.AuthMethods == nil || slices.Contains(metadata.AuthMethods, "client_secret_basic"):
		endpoint.AuthStyle = oauth2.AuthStyleInHeader
	case slices.Contains(metadata.AuthMethods, "client_secret_post"):
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	default:
		loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		return
	}
	config := oauth2.Config{
		ClientID: cfg.ClientID, ClientSecret: cfg.Secret, Endpoint: endpoint,
		RedirectURL: base + oidcRoute + "callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
	}
	state := randB64(24)
	flow := oidcFlow{
		settings: cfg, provider: provider, config: config, browser: randB64(24),
		verifier: oauth2.GenerateVerifier(), nonce: randB64(24), next: next,
		expiry: time.Now().Add(oidcFlowLifetime),
	}
	if !s.rememberOIDCFlow(state, flow) {
		loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name: "salt_oidc_" + state, Value: flow.browser, Path: oidcRoute + "callback",
		MaxAge: int(oidcFlowLifetime.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, config.AuthCodeURL(state, oauth2.S256ChallengeOption(flow.verifier), oidc.Nonce(flow.nonce)), http.StatusFound)
}

func (s *Server) finishOIDC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state := r.URL.Query().Get("state")
	if len(state) != 32 {
		loginErrorRedirect(w, r, "oauth_bad_state", "Sign-in could not be verified. Please try again.")
		return
	}
	cookieName := "salt_oidc_" + state
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		loginErrorRedirect(w, r, "oauth_bad_state", "Sign-in could not be verified. Please try again.")
		return
	}
	flow, ok := s.consumeOIDCFlow(state, cookie.Value)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: oidcRoute + "callback", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	base := oidcPublicOrigin(s.setting("public_base_url", ""))
	if !ok || flow.settings != s.oidcSettings() || !isHTTPS(r) ||
		base != oidcPublicOrigin("https://"+r.Host) || base+oidcRoute+"callback" != flow.config.RedirectURL {
		loginErrorRedirect(w, r, "oauth_bad_state", "Sign-in could not be verified. Please try again.")
		return
	}
	if r.URL.Query().Get("error") != "" {
		loginErrorRedirect(w, r, "oauth_cancelled", "Sign-in was cancelled.")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		loginErrorRedirect(w, r, "oauth_no_code", "No authorization code received.")
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), s.oidcHTTP), 25*time.Second)
	defer cancel()
	token, err := flow.config.Exchange(ctx, code, oauth2.VerifierOption(flow.verifier))
	if err != nil {
		loginErrorRedirect(w, r, "oauth_token_exchange", "Token exchange failed.")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := flow.provider.Verifier(&oidc.Config{ClientID: flow.config.ClientID}).Verify(ctx, raw)
	var claims struct {
		AuthorizedParty string `json:"azp"`
		Email           string `json:"email"`
		EmailVerified   bool   `json:"email_verified"`
		Name            string `json:"name"`
	}
	if err != nil || id.Subject == "" || id.Nonce != flow.nonce || id.Claims(&claims) != nil ||
		len(id.Audience) != 1 || (claims.AuthorizedParty != "" && claims.AuthorizedParty != flow.config.ClientID) {
		loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		return
	}
	uid, err := s.resolveOIDCAccount(flow.settings, id.Subject, claims.Email, claims.EmailVerified, claims.Name)
	if err != nil {
		switch {
		case errors.Is(err, errOIDCEmail):
			loginErrorRedirect(w, r, "oidc_email_required", "The provider must send a verified email address.")
		case errors.Is(err, errOIDCAccount):
			loginErrorRedirect(w, r, "oidc_account_unavailable", "This account cannot sign in with OpenID Connect. Sign in locally or contact an administrator.")
		case errors.Is(err, errOIDCSignup):
			loginErrorRedirect(w, r, "oidc_signup_blocked", "This instance does not allow you to create an account with OpenID Connect.")
		default:
			loginErrorRedirect(w, r, "oauth_failed", "Sign-in failed.")
		}
		return
	}
	session, err := s.createSession(uid)
	if err != nil {
		loginErrorRedirect(w, r, "oauth_session_failed", "The session could not be created.")
		return
	}
	setSessionCookie(w, r, session, s.sessionDays()*24*3600)
	dest := flow.next
	if dest == "" {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

var (
	errOIDCEmail   = errors.New("verified email required")
	errOIDCAccount = errors.New("account unavailable")
	errOIDCSignup  = errors.New("signup blocked")
)

func (s *Server) resolveOIDCAccount(cfg oidcSettings, subject, email string, verified bool, name string) (string, error) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	email = strings.ToLower(strings.TrimSpace(email))
	// Read policy and choose a color before the transaction, since SQLite uses a single connection.
	signupAllowed := s.oauthSignupAllowed(email) == nil
	color := s.nextColor()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var current string
	if err := tx.QueryRow(`SELECT value FROM app_settings WHERE key = ?`, oidcSetting).Scan(&current); err != nil {
		return "", err
	}
	var configured oidcSettings
	if json.Unmarshal([]byte(current), &configured) != nil || configured != cfg {
		return "", errOIDCAccount
	}
	var uid string
	var disabled bool
	err = tx.QueryRow(`SELECT u.id, u.disabled FROM oidc_identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = ? AND i.subject = ?`, cfg.Issuer, subject).Scan(&uid, &disabled)
	if err == nil {
		if disabled {
			return "", errOIDCAccount
		}
		return uid, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	address, err := mail.ParseAddress(email)
	if !verified || len(email) > 254 || err != nil || address.Address != email {
		return "", errOIDCEmail
	}
	var confirmed bool
	var created bool
	err = tx.QueryRow(`SELECT id, disabled, email_verified FROM users WHERE email = ?`, email).Scan(&uid, &disabled, &confirmed)
	switch {
	case err == nil:
		if !cfg.LinkByEmail || disabled || !confirmed {
			return "", errOIDCAccount
		}
	case errors.Is(err, sql.ErrNoRows):
		if !signupAllowed {
			return "", errOIDCSignup
		}
		uid, name, created = newID(), oauthUserName(email, name), true
		_, err = tx.Exec(`INSERT INTO users (id, email, name, color, password_hash, is_admin, created_at, email_verified)
			VALUES (?, ?, ?, ?, '!', 0, ?, 1)`, uid, email, name, color, now())
		if err != nil {
			return "", err
		}
	default:
		return "", err
	}
	result, err := tx.Exec(`INSERT INTO oidc_identities (issuer, subject, user_id) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
		cfg.Issuer, subject, uid)
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return "", errOIDCAccount
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit OIDC identity: %w", err)
	}
	if created {
		s.addOrgMember(uid, false)
		s.onboardUser(uid, name)
	}
	return uid, nil
}
