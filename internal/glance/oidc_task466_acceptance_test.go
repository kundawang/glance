package glance

// Task 466 acceptance tests for optional OIDC authorization-code login.
//
// These tests spin up a small fake OpenID provider (discovery document, JWKS
// with a real RSA key, authorize and token endpoints that issue signed ID
// tokens) and drive the real Glance HTTP router through the complete redirect
// flow. They cover:
//   - two fake IdP users logging in and being bound to distinct local users;
//   - replay of a consumed callback (state single-use + one-time code);
//   - expired / wrongly signed / unknown-kid / wrong-nonce ID tokens rejected;
//   - same email but different (unbound) subject never taking over an account;
//   - instances without OIDC still using the local username/password login;
//   - direct verification of discovery/issuer and JWT claim/signature checks.
//
// All helper identifiers carry the t466 prefix to avoid colliding with any
// other test files added by the verification harness.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fake OpenID provider
// ---------------------------------------------------------------------------

type t466FakeUser struct {
	Subject string
	Email   string
	Name    string
}

type t466TokenOptions struct {
	Expired         bool
	WrongSignature  bool
	UnknownKID      bool
	WrongNonce      bool
	SubjectOverride string
	EmailOverride   string
}

type t466IDPSession struct {
	User string
	Opts t466TokenOptions
}

type t466CodeRecord struct {
	UserKey     string
	Nonce       string
	State       string
	RedirectURI string
	Opts        t466TokenOptions
}

type t466FakeOIDC struct {
	t        *testing.T
	server   *httptest.Server
	issuer   string
	key      *rsa.PrivateKey
	rogueKey *rsa.PrivateKey
	clientID string
	secret   string

	mu       sync.Mutex
	users    map[string]t466FakeUser
	sessions map[string]t466IDPSession
	codes    map[string]*t466CodeRecord
	usedCode map[string]bool
}

func t466NewFakeOIDC(t *testing.T) *t466FakeOIDC {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating rogue RSA key: %v", err)
	}

	p := &t466FakeOIDC{
		t:        t,
		key:      key,
		rogueKey: rogueKey,
		clientID: "t466-glance-client",
		secret:   "t466-client-secret",
		users: map[string]t466FakeUser{
			"alice":   {Subject: "sub-alice-001", Email: "alice@example.com", Name: "Alice Example"},
			"bob":     {Subject: "sub-bob-002", Email: "bob@example.com", Name: "Bob Example"},
			"mallory": {Subject: "sub-mallory-003", Email: "alice@example.com", Name: "Mallory Collision"},
			"carol":   {Subject: "sub-carol-004", Email: "carol@example.com", Name: "Carol Expired"},
		},
		sessions: make(map[string]t466IDPSession),
		codes:    make(map[string]*t466CodeRecord),
		usedCode: make(map[string]bool),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		t466WriteJSON(w, http.StatusOK, map[string]any{
			"issuer":                                p.issuer,
			"authorization_endpoint":                p.issuer + "/authorize",
			"token_endpoint":                        p.issuer + "/token",
			"jwks_uri":                              p.issuer + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		t466WriteJSON(w, http.StatusOK, map[string]any{
			"keys": []map[string]any{t466JWK("t466-kid-1", &p.key.PublicKey)},
		})
	})

	// Test-only helper: establish an IdP session for one of the fake users and
	// optionally request token anomalies (expired, bad signature, ...).
	mux.HandleFunc("GET /fake/login", func(w http.ResponseWriter, r *http.Request) {
		userKey := r.URL.Query().Get("user")
		user, ok := p.users[userKey]
		if !ok {
			http.Error(w, "unknown fake user", http.StatusBadRequest)
			return
		}

		opts := t466TokenOptions{
			Expired:         r.URL.Query().Get("expired") == "1",
			WrongSignature:  r.URL.Query().Get("wrongkey") == "1",
			UnknownKID:      r.URL.Query().Get("badkid") == "1",
			WrongNonce:      r.URL.Query().Get("badnonce") == "1",
			SubjectOverride: r.URL.Query().Get("sub"),
			EmailOverride:   r.URL.Query().Get("email"),
		}

		sessionID := "t466-sess-" + t466RandomHex(8)
		p.mu.Lock()
		p.sessions[sessionID] = t466IDPSession{User: userKey, Opts: opts}
		p.mu.Unlock()

		http.SetCookie(w, &http.Cookie{
			Name:  "t466_idp_session",
			Value: sessionID,
			Path:  "/",
		})
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "logged in as %s (%s)\n", userKey, user.Subject)
	})

	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()

		if q.Get("response_type") != "code" {
			http.Error(w, "unsupported response_type", http.StatusBadRequest)
			return
		}
		if q.Get("client_id") != p.clientID {
			http.Error(w, "unknown client_id", http.StatusBadRequest)
			return
		}

		cookie, err := r.Cookie("t466_idp_session")
		if err != nil {
			http.Error(w, "no IdP session", http.StatusUnauthorized)
			return
		}

		p.mu.Lock()
		session, ok := p.sessions[cookie.Value]
		p.mu.Unlock()
		if !ok {
			http.Error(w, "unknown IdP session", http.StatusUnauthorized)
			return
		}

		state := q.Get("state")
		nonce := q.Get("nonce")
		redirectURI := q.Get("redirect_uri")
		if state == "" || nonce == "" || redirectURI == "" {
			http.Error(w, "missing state/nonce/redirect_uri", http.StatusBadRequest)
			return
		}

		code := "t466-code-" + t466RandomHex(12)
		p.mu.Lock()
		p.codes[code] = &t466CodeRecord{
			UserKey:     session.User,
			Nonce:       nonce,
			State:       state,
			RedirectURI: redirectURI,
			Opts:        session.Opts,
		}
		p.mu.Unlock()

		callback, err := url.Parse(redirectURI)
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		callbackQuery := callback.Query()
		callbackQuery.Set("code", code)
		callbackQuery.Set("state", state)
		callback.RawQuery = callbackQuery.Encode()

		http.Redirect(w, r, callback.String(), http.StatusSeeOther)
	})

	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}

		if r.FormValue("grant_type") != "authorization_code" {
			t466WriteJSON(w, http.StatusBadRequest, t466TokenErrorBody("unsupported_grant_type", ""))
			return
		}
		if r.FormValue("client_id") != p.clientID || r.FormValue("client_secret") != p.secret {
			t466WriteJSON(w, http.StatusUnauthorized, t466TokenErrorBody("invalid_client", "bad credentials"))
			return
		}

		code := r.FormValue("code")

		p.mu.Lock()
		record, exists := p.codes[code]
		reused := p.usedCode[code]
		if exists && !reused {
			p.usedCode[code] = true
		}
		p.mu.Unlock()

		if !exists || reused {
			t466WriteJSON(w, http.StatusBadRequest, t466TokenErrorBody("invalid_grant", "unknown or already used authorization code"))
			return
		}

		if r.FormValue("redirect_uri") != record.RedirectURI {
			t466WriteJSON(w, http.StatusBadRequest, t466TokenErrorBody("invalid_grant", "redirect_uri mismatch"))
			return
		}

		user := p.users[record.UserKey]
		opts := record.Opts
		now := time.Now()

		exp := now.Add(time.Hour).Unix()
		if opts.Expired {
			exp = now.Add(-time.Hour).Unix()
		}

		subject := user.Subject
		if opts.SubjectOverride != "" {
			subject = opts.SubjectOverride
		}
		email := user.Email
		if opts.EmailOverride != "" {
			email = opts.EmailOverride
		}
		nonce := record.Nonce
		if opts.WrongNonce {
			nonce = "t466-wrong-nonce"
		}
		kid := "t466-kid-1"
		signingKey := p.key
		if opts.UnknownKID {
			kid = "t466-kid-not-in-jwks"
		}
		if opts.WrongSignature {
			signingKey = p.rogueKey
		}

		claims := map[string]any{
			"iss":            p.issuer,
			"sub":            subject,
			"aud":            p.clientID,
			"iat":            now.Unix(),
			"nbf":            now.Add(-10 * time.Second).Unix(),
			"exp":            exp,
			"nonce":          nonce,
			"email":          email,
			"email_verified": true,
			"name":           user.Name,
		}

		idToken := t466MintJWT(t, signingKey, kid, claims)

		t466WriteJSON(w, http.StatusOK, map[string]any{
			"access_token": "t466-access-" + code,
			"id_token":     idToken,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})

	p.server = httptest.NewServer(mux)
	p.issuer = p.server.URL
	t.Cleanup(p.server.Close)

	return p
}

func t466TokenErrorBody(code, desc string) map[string]string {
	return map[string]string{"error": code, "error_description": desc}
}

func t466WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func t466JWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(bigIntBytes(pub.E)),
	}
}

func bigIntBytes(v int) []byte {
	// Encode a small positive exponent as big-endian bytes.
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(v & 0xff)
		v >>= 8
	}
	for i := 0; i < 8; i++ {
		if b[i] != 0 {
			return b[i:]
		}
	}
	return b[:]
}

func t466RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func t466MintJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	h := base64.RawURLEncoding.EncodeToString(headerBytes)
	payload := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := h + "." + payload

	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// ---------------------------------------------------------------------------
// Glance application + browser flow helpers
// ---------------------------------------------------------------------------

func t466BuildApp(t *testing.T, idp *t466FakeOIDC, withOIDC bool) *application {
	t.Helper()

	secret, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("make secret: %v", err)
	}

	var oidcBlock string
	if withOIDC {
		oidcBlock = fmt.Sprintf(`
  oidc:
    issuer-url: %q
    client-id: %q
    client-secret: %q
    provider-name: Test IdP
    subjects:
      sub-bob-002: bob
`, idp.issuer, idp.clientID, idp.secret)
	}

	// Alice's binding is declared on the user (oidc-subject); Bob's binding is
	// declared via auth.oidc.subjects, exercising both binding sources.
	yamlConfig := fmt.Sprintf(`
server:
  host: 127.0.0.1
  port: 0
auth:
  secret-key: %q
  users:
    alice:
      password: alice-pass-123
      email: alice@example.com
      oidc-subject: sub-alice-001
    bob:
      password: bob-pass-123
      email: bob@example.com
%s
pages:
  - name: Test Home
    columns:
      - size: full
`, secret, oidcBlock)

	cfg, err := newConfigFromYAML([]byte(yamlConfig))
	if err != nil {
		t.Fatalf("newConfigFromYAML: %v\nconfig:\n%s", err, yamlConfig)
	}

	app, err := newApplication(cfg)
	if err != nil {
		t.Fatalf("newApplication: %v", err)
	}
	return app
}

func t466NewBrowserClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	return &http.Client{
		Jar: jar,
		// Do not follow redirects automatically; the test drives each hop so
		// it can inspect every Location and replay exact callback URLs.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 30 * time.Second,
	}
}

type t466FlowResult struct {
	client      *http.Client
	callbackURL string
	finalResp   *http.Response
}

// t466RunOIDCFlow performs the full browser-style authorization code flow for
// one fake IdP user, returning the Glance callback response and the exact
// callback URL (including code/state) for replay tests.
func t466RunOIDCFlow(t *testing.T, client *http.Client, glanceBase string, idp *t466FakeOIDC, userKey string, loginQuery url.Values) *t466FlowResult {
	t.Helper()

	loginURL := idp.server.URL + "/fake/login?user=" + url.QueryEscape(userKey)
	if loginQuery != nil {
		loginURL += "&" + loginQuery.Encode()
	}
	resp, err := client.Get(loginURL)
	if err != nil {
		t.Fatalf("IdP login request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("IdP /fake/login status = %d", resp.StatusCode)
	}

	resp, err = client.Get(glanceBase + OIDCLoginPath)
	if err != nil {
		t.Fatalf("Glance OIDC start: %v", err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("GET %s status = %d, body: %s", OIDCLoginPath, resp.StatusCode, body)
	}
	startLoc, err := resp.Location()
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("start redirect location: %v", err)
	}
	if !strings.HasPrefix(startLoc.String(), idp.issuer+"/authorize?") {
		t.Fatalf("start redirect = %q, want %s/authorize?...", startLoc.String(), idp.issuer)
	}

	resp, err = client.Get(startLoc.String())
	if err != nil {
		t.Fatalf("IdP authorize: %v", err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("IdP /authorize status = %d, body: %s", resp.StatusCode, body)
	}
	callbackLoc, err := resp.Location()
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("authorize redirect location: %v", err)
	}

	resp, err = client.Get(callbackLoc.String())
	if err != nil {
		t.Fatalf("Glance OIDC callback: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	return &t466FlowResult{
		client:      client,
		callbackURL: callbackLoc.String(),
		finalResp:   resp,
	}
}

func t466CookieNamed(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func t466MustGet(t *testing.T, client *http.Client, target string) *http.Response {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	return resp
}

func t466ReadBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(body)
}

func t466AssertErrorRedirect(t *testing.T, resp *http.Response, wantCode string) {
	t.Helper()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback status = %d, want 303", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("redirect location: %v", err)
	}
	if loc.Path != "/login" {
		t.Fatalf("error redirect path = %q, want /login (full: %s)", loc.Path, loc.String())
	}
	if got := loc.Query().Get("oidc_error"); got != wantCode {
		t.Fatalf("oidc_error = %q, want %q (location: %s)", got, wantCode, loc.String())
	}
	if c := t466CookieNamed(resp, AUTH_SESSION_COOKIE_NAME); c != nil && c.Value != "" {
		t.Fatalf("rejected OIDC callback still set a session cookie")
	}
}

// ---------------------------------------------------------------------------
// Main acceptance scenario
// ---------------------------------------------------------------------------

func TestTask466OIDCTwoUsersReplayAndRejections(t *testing.T) {
	idp := t466NewFakeOIDC(t)
	app := t466BuildApp(t, idp, true)
	glanceServer := httptest.NewServer(app.httpHandler())
	defer glanceServer.Close()
	glanceBase := glanceServer.URL

	// ---- User 1 (alice): successful login, bound to local account alice ----
	aliceClient := t466NewBrowserClient(t)
	aliceFlow := t466RunOIDCFlow(t, aliceClient, glanceBase, idp, "alice", nil)

	if aliceFlow.finalResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("alice callback status = %d, want 303", aliceFlow.finalResp.StatusCode)
	}
	aliceLoc, err := aliceFlow.finalResp.Location()
	if err != nil {
		t.Fatalf("alice callback location: %v", err)
	}
	if aliceLoc.Path != "/" {
		t.Fatalf("alice callback redirect path = %q, want /", aliceLoc.Path)
	}
	aliceCookie := t466CookieNamed(aliceFlow.finalResp, AUTH_SESSION_COOKIE_NAME)
	if aliceCookie == nil || aliceCookie.Value == "" {
		t.Fatal("alice login did not set the session_token cookie")
	}
	if !aliceCookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}
	if aliceCookie.Path != "/" {
		t.Fatalf("session cookie path = %q, want /", aliceCookie.Path)
	}

	// The cookie now grants access through the existing auth boundary.
	homeResp := t466MustGet(t, aliceClient, glanceBase+"/")
	homeBody := t466ReadBody(t, homeResp)
	if homeResp.StatusCode != http.StatusOK {
		t.Fatalf("alice GET / status = %d", homeResp.StatusCode)
	}
	if !strings.Contains(homeBody, "Test Home") {
		t.Fatal("alice authenticated home did not render the configured dashboard")
	}
	if strings.Contains(homeBody, `id="login-container"`) {
		t.Fatal("authenticated request received the login page")
	}

	contentResp := t466MustGet(t, aliceClient, glanceBase+"/api/pages/test-home/content/")
	if contentResp.StatusCode != http.StatusOK {
		body := t466ReadBody(t, contentResp)
		t.Fatalf("alice page content status = %d, body: %s", contentResp.StatusCode, body)
	}
	_ = contentResp.Body.Close()

	// The session token must resolve to the bound LOCAL username.
	aliceHash, _, err := verifySessionToken(aliceCookie.Value, app.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("alice session token verification: %v", err)
	}
	if got := app.usernameHashToUsername[string(aliceHash)]; got != "alice" {
		t.Fatalf("OIDC subject sub-alice-001 resolved to local user %q, want alice", got)
	}

	// A brand-new client presenting only the issued cookie is accepted.
	aliceCookieClient := t466NewBrowserClient(t)
	aliceCookieClient.Jar = nil
	req, _ := http.NewRequest(http.MethodGet, glanceBase+"/api/pages/test-home/content/", nil)
	req.AddCookie(aliceCookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("cookie-only request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cookie-only content status = %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// ---- User 2 (bob): independent successful login bound to bob ----------
	bobClient := t466NewBrowserClient(t)
	bobFlow := t466RunOIDCFlow(t, bobClient, glanceBase, idp, "bob", nil)

	if bobFlow.finalResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob callback status = %d, want 303", bobFlow.finalResp.StatusCode)
	}
	bobCookie := t466CookieNamed(bobFlow.finalResp, AUTH_SESSION_COOKIE_NAME)
	if bobCookie == nil || bobCookie.Value == "" {
		t.Fatal("bob login did not set the session_token cookie")
	}
	bobHash, _, err := verifySessionToken(bobCookie.Value, app.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("bob session token verification: %v", err)
	}
	if got := app.usernameHashToUsername[string(bobHash)]; got != "bob" {
		t.Fatalf("OIDC subject sub-bob-002 resolved to local user %q, want bob", got)
	}

	bobHome := t466MustGet(t, bobClient, glanceBase+"/")
	bobBody := t466ReadBody(t, bobHome)
	if bobHome.StatusCode != http.StatusOK || !strings.Contains(bobBody, "Test Home") {
		t.Fatalf("bob authenticated home failed: status=%d", bobHome.StatusCode)
	}

	// Unauthenticated requests still hit the existing auth boundary.
	anonClient := t466NewBrowserClient(t)
	anonContent := t466MustGet(t, anonClient, glanceBase+"/api/pages/test-home/content/")
	if anonContent.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous content status = %d, want 401", anonContent.StatusCode)
	}
	_ = anonContent.Body.Close()

	anonHome := t466MustGet(t, anonClient, glanceBase+"/")
	if anonHome.StatusCode != http.StatusSeeOther {
		t.Fatalf("anonymous GET / status = %d, want 303 to /login", anonHome.StatusCode)
	}
	anonLoc, _ := anonHome.Location()
	_ = anonHome.Body.Close()
	if anonLoc.Path != "/login" {
		t.Fatalf("anonymous GET / redirected to %q, want /login", anonLoc.Path)
	}

	// ---- Replay of alice's exact callback URL must be rejected -------------
	replayClient := t466NewBrowserClient(t)
	replayResp, err := replayClient.Get(aliceFlow.callbackURL)
	if err != nil {
		t.Fatalf("replay callback: %v", err)
	}
	t466AssertErrorRedirect(t, replayResp, oidcErrorState)
	_ = replayResp.Body.Close()

	// The authorization code itself is one-time at the fake provider too.
	callbackURLParsed, err := url.Parse(aliceFlow.callbackURL)
	if err != nil {
		t.Fatalf("parse captured callback: %v", err)
	}
	replayedCode := callbackURLParsed.Query().Get("code")
	codeForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {replayedCode},
		"redirect_uri":  {glanceBase + OIDCCallbackPath},
		"client_id":     {idp.clientID},
		"client_secret": {idp.secret},
	}
	tokenResp, err := http.PostForm(idp.server.URL+"/token", codeForm)
	if err != nil {
		t.Fatalf("replayed token exchange: %v", err)
	}
	replayTokenBody, _ := io.ReadAll(tokenResp.Body)
	_ = tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(replayTokenBody), "invalid_grant") {
		t.Fatalf("replayed code token exchange status=%d body=%s, want 400 invalid_grant", tokenResp.StatusCode, replayTokenBody)
	}

	// Alice's already-established session must remain valid after the replay.
	aliceStillOK := t466MustGet(t, aliceClient, glanceBase+"/api/pages/test-home/content/")
	if aliceStillOK.StatusCode != http.StatusOK {
		body := t466ReadBody(t, aliceStillOK)
		t.Fatalf("alice session invalid after callback replay: status=%d body=%s", aliceStillOK.StatusCode, body)
	}

	// ---- Same email, different (unbound) subject must not take over alice --
	malloryClient := t466NewBrowserClient(t)
	malloryFlow := t466RunOIDCFlow(t, malloryClient, glanceBase, idp, "mallory", nil)
	t466AssertErrorRedirect(t, malloryFlow.finalResp, oidcErrorIdentity)

	if _, bound := app.oidcSubjectToUser["sub-mallory-003"]; bound {
		t.Fatal("mallory's subject must not be in the binding map")
	}

	// Alice's session still resolves to alice and works.
	aliceHash2, _, err := verifySessionToken(aliceCookie.Value, app.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("alice token re-verify: %v", err)
	}
	if got := app.usernameHashToUsername[string(aliceHash2)]; got != "alice" {
		t.Fatalf("alice identity changed after email-collision attempt: got %q", got)
	}

	// A bound subject presenting a token whose email disagrees with the
	// configured local email is also rejected (defense in depth).
	emailMismatchClient := t466NewBrowserClient(t)
	emailMismatchFlow := t466RunOIDCFlow(t, emailMismatchClient, glanceBase, idp, "alice",
		url.Values{"email": {"intruder@example.com"}})
	t466AssertErrorRedirect(t, emailMismatchFlow.finalResp, oidcErrorIdentity)

	// ---- Expired ID token is rejected --------------------------------------
	expiredClient := t466NewBrowserClient(t)
	expiredFlow := t466RunOIDCFlow(t, expiredClient, glanceBase, idp, "carol",
		url.Values{"expired": {"1"}})
	t466AssertErrorRedirect(t, expiredFlow.finalResp, oidcErrorInvalidToken)

	// ---- ID token signed by a key not in the JWKS is rejected --------------
	badSigClient := t466NewBrowserClient(t)
	badSigFlow := t466RunOIDCFlow(t, badSigClient, glanceBase, idp, "alice",
		url.Values{"wrongkey": {"1"}})
	t466AssertErrorRedirect(t, badSigFlow.finalResp, oidcErrorInvalidToken)

	// ---- ID token with an unknown kid is rejected after JWKS refresh -------
	badKidClient := t466NewBrowserClient(t)
	badKidFlow := t466RunOIDCFlow(t, badKidClient, glanceBase, idp, "alice",
		url.Values{"badkid": {"1"}})
	t466AssertErrorRedirect(t, badKidFlow.finalResp, oidcErrorInvalidToken)

	// ---- ID token with a mismatched nonce is rejected ----------------------
	badNonceClient := t466NewBrowserClient(t)
	badNonceFlow := t466RunOIDCFlow(t, badNonceClient, glanceBase, idp, "alice",
		url.Values{"badnonce": {"1"}})
	t466AssertErrorRedirect(t, badNonceFlow.finalResp, oidcErrorInvalidToken)

	// ---- Callback with a random/unknown state is rejected ------------------
	for _, rawQuery := range []string{
		"code=whatever&state=does-not-exist",
		"state=only-state",
		"code=only-code",
		"",
	} {
		client := t466NewBrowserClient(t)
		target := glanceBase + OIDCCallbackPath
		if rawQuery != "" {
			target += "?" + rawQuery
		}
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("callback %q: %v", rawQuery, err)
		}
		t466AssertErrorRedirect(t, resp, oidcErrorState)
		_ = resp.Body.Close()
	}

	// ---- Login page exposes the OIDC entry point and renders errors ---------
	loginPageClient := t466NewBrowserClient(t)
	loginPage := t466MustGet(t, loginPageClient, glanceBase+"/login")
	loginHTML := t466ReadBody(t, loginPage)
	if !strings.Contains(loginHTML, `id="oidc-login-button"`) {
		t.Fatal("login page does not contain the OIDC button")
	}
	if !strings.Contains(loginHTML, `href="`+OIDCLoginPath+`"`) {
		t.Fatalf("login page OIDC button href is missing %s", OIDCLoginPath)
	}
	if !strings.Contains(loginHTML, "Test IdP") {
		t.Fatal("login page does not show the configured OIDC provider name")
	}

	errorPage := t466MustGet(t, loginPageClient, glanceBase+"/login?oidc_error="+oidcErrorInvalidToken)
	errorHTML := t466ReadBody(t, errorPage)
	if !strings.Contains(errorHTML, oidcErrorMessages[oidcErrorInvalidToken]) {
		t.Fatal("login page did not render the OIDC error message")
	}

	// ---- Alias start paths also begin the flow -----------------------------
	for _, alias := range []string{oidcLoginPathAliasA, oidcLoginPathAliasB} {
		client := t466NewBrowserClient(t)
		resp, err := client.Get(glanceBase + alias)
		if err != nil {
			t.Fatalf("alias %s: %v", alias, err)
		}
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("alias %s status = %d, want 303", alias, resp.StatusCode)
		}
		loc, _ := resp.Location()
		_ = resp.Body.Close()
		if !strings.HasPrefix(loc.String(), idp.issuer+"/authorize?") {
			t.Fatalf("alias %s redirect = %q, want IdP authorize", alias, loc.String())
		}
	}

	// ---- OIDC-issued sessions go through the existing logout boundary ------
	logoutClient := t466NewBrowserClient(t)
	logoutReq, _ := http.NewRequest(http.MethodGet, glanceBase+"/logout", nil)
	logoutReq.AddCookie(aliceCookie)
	logoutResp, err := logoutClient.Do(logoutReq)
	if err != nil {
		t.Fatalf("OIDC logout request: %v", err)
	}
	if logoutResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("OIDC logout status = %d, want 303", logoutResp.StatusCode)
	}
	logoutLoc, _ := logoutResp.Location()
	if logoutLoc.Path != "/login" {
		t.Fatalf("OIDC logout redirect path = %q, want /login", logoutLoc.Path)
	}
	clearedCookie := t466CookieNamed(logoutResp, AUTH_SESSION_COOKIE_NAME)
	_ = logoutResp.Body.Close()
	if clearedCookie == nil {
		t.Fatal("logout response did not set the cleared session cookie")
	}
	if !clearedCookie.Expires.Before(time.Now()) {
		t.Fatal("logout cookie expiry should be in the past")
	}

	afterLogoutReq, _ := http.NewRequest(http.MethodGet, glanceBase+"/api/pages/test-home/content/", nil)
	afterLogoutReq.AddCookie(clearedCookie)
	afterLogoutResp, err := http.DefaultClient.Do(afterLogoutReq)
	if err != nil {
		t.Fatalf("after OIDC logout: %v", err)
	}
	if afterLogoutResp.StatusCode != http.StatusUnauthorized {
		body := t466ReadBody(t, afterLogoutResp)
		t.Fatalf("content after OIDC logout status = %d, want 401 body=%s", afterLogoutResp.StatusCode, body)
	}
}

// ---------------------------------------------------------------------------
// Instances without OIDC keep the local login boundary
// ---------------------------------------------------------------------------

func TestTask466LocalLoginStillWorksWithoutOIDC(t *testing.T) {
	app := t466BuildApp(t, nil, false)
	server := httptest.NewServer(app.httpHandler())
	defer server.Close()
	base := server.URL

	// OIDC routes must not be registered.
	client := t466NewBrowserClient(t)
	resp := t466MustGet(t, client, base+OIDCLoginPath)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET %s without OIDC status = %d, want 404", OIDCLoginPath, resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = t466MustGet(t, client, base+oidcCallbackPathAliasA+"?code=x&state=y")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("OIDC callback alias without OIDC status = %d, want 404", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// The login page must not show an OIDC button.
	loginResp := t466MustGet(t, client, base+"/login")
	loginHTML := t466ReadBody(t, loginResp)
	if strings.Contains(loginHTML, "oidc-login-button") {
		t.Fatal("login page shows OIDC button although OIDC is not configured")
	}

	// Wrong password is rejected with 401.
	wrongBody := strings.NewReader(`{"username":"alice","password":"wrong-password"}`)
	req, _ := http.NewRequest(http.MethodPost, base+"/api/authenticate", wrongBody)
	req.Header.Set("Content-Type", "application/json")
	wrongResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("wrong login request: %v", err)
	}
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", wrongResp.StatusCode)
	}
	_ = wrongResp.Body.Close()

	// Correct local credentials issue the existing session cookie.
	okBody := strings.NewReader(`{"username":"alice","password":"alice-pass-123"}`)
	req, _ = http.NewRequest(http.MethodPost, base+"/api/authenticate", okBody)
	req.Header.Set("Content-Type", "application/json")
	okResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("correct login request: %v", err)
	}
	if okResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(okResp.Body)
		t.Fatalf("correct local login status = %d body=%s", okResp.StatusCode, body)
	}
	localCookie := t466CookieNamed(okResp, AUTH_SESSION_COOKIE_NAME)
	_ = okResp.Body.Close()
	if localCookie == nil || localCookie.Value == "" {
		t.Fatal("local login did not set session_token")
	}

	// The cookie authorizes the dashboard.
	authClient := t466NewBrowserClient(t)
	authClient.Jar = nil
	homeReq, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	homeReq.AddCookie(localCookie)
	homeResp, err := http.DefaultClient.Do(homeReq)
	if err != nil {
		t.Fatalf("authed home: %v", err)
	}
	homeHTML := t466ReadBody(t, homeResp)
	if homeResp.StatusCode != http.StatusOK || !strings.Contains(homeHTML, "Test Home") {
		t.Fatalf("local session home failed: status=%d", homeResp.StatusCode)
	}

	// Logout clears the cookie and redirects to /login through the same boundary.
	logoutReq, _ := http.NewRequest(http.MethodGet, base+"/logout", nil)
	logoutReq.AddCookie(localCookie)
	logoutClient := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	logoutResp, err := logoutClient.Do(logoutReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	if logoutResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status = %d, want 303", logoutResp.StatusCode)
	}
	logoutLoc, _ := logoutResp.Location()
	if logoutLoc.Path != "/login" {
		t.Fatalf("logout redirect = %q, want /login", logoutLoc.Path)
	}
	cleared := t466CookieNamed(logoutResp, AUTH_SESSION_COOKIE_NAME)
	_ = logoutResp.Body.Close()
	if cleared == nil {
		t.Fatal("logout response did not clear the session cookie")
	}
	if !cleared.Expires.Before(time.Now()) {
		t.Fatal("logout cookie expiry should be in the past")
	}

	// The cleared cookie no longer authorizes.
	afterLogoutReq, _ := http.NewRequest(http.MethodGet, base+"/api/pages/test-home/content/", nil)
	afterLogoutReq.AddCookie(cleared)
	afterLogoutResp, err := http.DefaultClient.Do(afterLogoutReq)
	if err != nil {
		t.Fatalf("after logout: %v", err)
	}
	if afterLogoutResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after logout content status = %d, want 401", afterLogoutResp.StatusCode)
	}
	_ = afterLogoutResp.Body.Close()
}

// ---------------------------------------------------------------------------
// Direct verification of discovery, issuer and JWT claims/signatures
// ---------------------------------------------------------------------------

func TestTask466OIDCPasswordlessBoundUser(t *testing.T) {
	idp := t466NewFakeOIDC(t)

	secret, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("make secret: %v", err)
	}

	// carol is an OIDC-only account: no local password/hash, only a subject
	// binding and a matching email.
	yamlConfig := fmt.Sprintf(`
server:
  host: 127.0.0.1
  port: 0
auth:
  secret-key: %q
  users:
    carol:
      email: carol@example.com
  oidc:
    issuer-url: %q
    client-id: %q
    client-secret: %q
    subjects:
      sub-carol-004: carol
pages:
  - name: Carol Home
    columns:
      - size: full
`, secret, idp.issuer, idp.clientID, idp.secret)

	cfg, err := newConfigFromYAML([]byte(yamlConfig))
	if err != nil {
		t.Fatalf("passwordless OIDC-bound config should be valid: %v", err)
	}
	app, err := newApplication(cfg)
	if err != nil {
		t.Fatalf("newApplication: %v", err)
	}
	if app.Config.Auth.Users["carol"].PasswordHash != nil {
		t.Fatal("passwordless user should not have a password hash")
	}

	server := httptest.NewServer(app.httpHandler())
	defer server.Close()

	client := t466NewBrowserClient(t)
	flow := t466RunOIDCFlow(t, client, server.URL, idp, "carol", nil)
	if flow.finalResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("carol callback status = %d, want 303", flow.finalResp.StatusCode)
	}
	carolCookie := t466CookieNamed(flow.finalResp, AUTH_SESSION_COOKIE_NAME)
	if carolCookie == nil || carolCookie.Value == "" {
		t.Fatal("passwordless OIDC user did not receive a session cookie")
	}
	carolHash, _, err := verifySessionToken(carolCookie.Value, app.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("carol session token: %v", err)
	}
	if got := app.usernameHashToUsername[string(carolHash)]; got != "carol" {
		t.Fatalf("carol session resolved to %q, want carol", got)
	}

	// Local password login must not succeed for a passwordless account.
	loginReq, _ := http.NewRequest(http.MethodPost, server.URL+"/api/authenticate",
		strings.NewReader(`{"username":"carol","password":"whatever-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatalf("local login for passwordless user: %v", err)
	}
	if loginResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("passwordless user local login status = %d, want 401", loginResp.StatusCode)
	}
	_ = loginResp.Body.Close()

	// A passwordless user with no OIDC binding is still a config error.
	unboundYAML := fmt.Sprintf(`
server:
  host: 127.0.0.1
  port: 0
auth:
  secret-key: %q
  users:
    carol:
      email: carol@example.com
      oidc-subject: sub-carol-004
    ghost: {}
  oidc:
    issuer-url: %q
    client-id: %q
    client-secret: %q
    subjects:
      sub-carol-004: carol
pages:
  - name: Ghost Home
    columns:
      - size: full
`, secret, idp.issuer, idp.clientID, idp.secret)
	if _, err := newConfigFromYAML([]byte(unboundYAML)); err == nil ||
		!strings.Contains(err.Error(), "must have a password") {
		t.Fatalf("unbound passwordless user should be rejected, got err=%v", err)
	}
}

func TestTask466OIDCVerificationPrimitives(t *testing.T) {
	idp := t466NewFakeOIDC(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := newOIDCClient(&oidcConfig{
		IssuerURL: idp.issuer,
		ClientID:  idp.clientID,
	})

	doc, err := client.discover(ctx)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if doc.Issuer != idp.issuer {
		t.Fatalf("discovery issuer = %q, want %q", doc.Issuer, idp.issuer)
	}
	if doc.AuthorizationEndpoint != idp.issuer+"/authorize" ||
		doc.TokenEndpoint != idp.issuer+"/token" ||
		doc.JWKSetURI != idp.issuer+"/jwks" {
		t.Fatalf("discovery endpoints unexpected: %+v", doc)
	}

	now := time.Now()
	validClaims := func() map[string]any {
		return map[string]any{
			"iss":   idp.issuer,
			"sub":   "sub-alice-001",
			"aud":   idp.clientID,
			"iat":   now.Unix(),
			"exp":   now.Add(time.Hour).Unix(),
			"nonce": "nonce-abc",
			"email": "alice@example.com",
		}
	}

	// Valid token verifies and returns claims.
	validToken := t466MintJWT(t, idp.key, "t466-kid-1", validClaims())
	claims, err := client.verifyIDToken(ctx, validToken, "nonce-abc")
	if err != nil {
		t.Fatalf("valid token verification failed: %v", err)
	}
	if claims.Subject != "sub-alice-001" || claims.Email != "alice@example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	cases := []struct {
		name       string
		mutate     func(map[string]any)
		signKey    *rsa.PrivateKey
		kid        string
		expectedIn string
	}{
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() }, idp.key, "t466-kid-1", "expired"},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example.com" }, idp.key, "t466-kid-1", "issuer"},
		{"wrong audience", func(c map[string]any) { c["aud"] = "some-other-client" }, idp.key, "t466-kid-1", "audience"},
		{"wrong nonce claim", func(c map[string]any) { c["nonce"] = "different" }, idp.key, "t466-kid-1", "nonce"},
		{"missing nonce claim", func(c map[string]any) { delete(c, "nonce") }, idp.key, "t466-kid-1", "nonce"},
		{"signed by untrusted key", nil, idp.rogueKey, "t466-kid-1", "signature"},
		{"unknown kid", nil, idp.key, "kid-missing", "no matching JWKS key"},
		{"missing exp", func(c map[string]any) { delete(c, "exp") }, idp.key, "t466-kid-1", "exp"},
		{"nbf in future", func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }, idp.key, "t466-kid-1", "not yet valid"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := validClaims()
			if tc.mutate != nil {
				tc.mutate(cl)
			}
			key := tc.signKey
			if key == nil {
				key = idp.key
			}
			token := t466MintJWT(t, key, tc.kid, cl)
			_, err := client.verifyIDToken(ctx, token, "nonce-abc")
			if err == nil {
				t.Fatalf("expected verification error containing %q, got nil", tc.expectedIn)
			}
			if !strings.Contains(err.Error(), tc.expectedIn) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.expectedIn)
			}
		})
	}

	// alg=none tokens must be rejected outright.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + idp.issuer + `","sub":"x","aud":"` + idp.clientID + `","exp":` + strconv.FormatInt(now.Add(time.Hour).Unix(), 10) + `,"nonce":"nonce-abc"}`))
	noneToken := noneHeader + "." + nonePayload + "."
	if _, err := client.verifyIDToken(ctx, noneToken, "nonce-abc"); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Fatalf("alg=none token should be rejected for unsupported algorithm, got err=%v", err)
	}

	// Tampering with a payload byte breaks the signature.
	parts := strings.Split(validToken, ".")
	tamperedPayload := parts[1]
	if tamperedPayload[len(tamperedPayload)-1] == 'A' {
		tamperedPayload = tamperedPayload[:len(tamperedPayload)-1] + "B"
	} else {
		tamperedPayload = tamperedPayload[:len(tamperedPayload)-1] + "A"
	}
	tamperedToken := parts[0] + "." + tamperedPayload + "." + parts[2]
	if _, err := client.verifyIDToken(ctx, tamperedToken, "nonce-abc"); err == nil {
		t.Fatal("tampered payload token should fail signature verification")
	}

	// Discovery with a mismatched issuer is rejected.
	badIssuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t466WriteJSON(w, http.StatusOK, map[string]any{
			"issuer":                 "https://evil-idp.example.com",
			"authorization_endpoint": "https://evil-idp.example.com/authorize",
			"token_endpoint":         "https://evil-idp.example.com/token",
			"jwks_uri":               "https://evil-idp.example.com/jwks",
		})
	}))
	defer badIssuerServer.Close()
	badClient := newOIDCClient(&oidcConfig{IssuerURL: badIssuerServer.URL, ClientID: "c"})
	if _, err := badClient.discover(ctx); err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("mismatched issuer discovery should fail, got %v", err)
	}

	// Discovery missing required endpoints is rejected.
	var missingEndpointServer *httptest.Server
	missingEndpointServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t466WriteJSON(w, http.StatusOK, map[string]any{
			"issuer":                 missingEndpointServer.URL,
			"authorization_endpoint": missingEndpointServer.URL + "/authorize",
			"token_endpoint":         missingEndpointServer.URL + "/token",
		})
	}))
	defer missingEndpointServer.Close()
	missingClient := newOIDCClient(&oidcConfig{IssuerURL: missingEndpointServer.URL, ClientID: "c"})
	if _, err := missingClient.discover(ctx); err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("discovery without jwks_uri should fail, got %v", err)
	}
}

func TestTask466OIDCConfigValidation(t *testing.T) {
	validUsers := map[string]*user{
		"alice": {PasswordHash: []byte("x"), Email: "a@example.com"},
	}

	if err := validateOIDCConfig(nil, validUsers); err != nil {
		t.Fatalf("nil OIDC config should be valid: %v", err)
	}

	bad := []struct {
		name string
		cfg  *oidcConfig
		want string
	}{
		{"missing issuer", &oidcConfig{ClientID: "c"}, "issuer-url"},
		{"bad issuer url", &oidcConfig{IssuerURL: "not a url", ClientID: "c"}, "issuer-url"},
		{"missing client id", &oidcConfig{IssuerURL: "https://idp.example.com"}, "client-id"},
		{"bad redirect uri", &oidcConfig{IssuerURL: "https://idp.example.com", ClientID: "c", RedirectURI: "relative/path"}, "redirect-uri"},
		{"no bindings", &oidcConfig{IssuerURL: "https://idp.example.com", ClientID: "c"}, "subject binding"},
		{"bound to missing user", &oidcConfig{
			IssuerURL:       "https://idp.example.com",
			ClientID:        "c",
			SubjectBindings: map[string]string{"sub-1": "ghost"},
		}, "does not exist"},
		{"conflicting bindings", &oidcConfig{
			IssuerURL:       "https://idp.example.com",
			ClientID:        "c",
			SubjectBindings: map[string]string{"sub-1": "bob"},
			UserSubjects:    map[string]string{"alice": "sub-1"},
		}, "bound to both"},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOIDCConfig(tc.cfg, validUsers)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateOIDCConfig() error = %v, want substring %q", err, tc.want)
			}
		})
	}

	// A valid config using the inverse users mapping and per-user subject passes.
	goodUsers := map[string]*user{
		"alice": {PasswordHash: []byte("x"), OIDCSubject: "sub-alice"},
		"bob":   {PasswordHash: []byte("x")},
	}
	good := &oidcConfig{
		IssuerURL:    "https://idp.example.com/",
		ClientID:     "c",
		UserSubjects: map[string]string{"bob": "sub-bob"},
	}
	bindings, err := good.bindingMap(goodUsers)
	if err != nil {
		t.Fatalf("bindingMap: %v", err)
	}
	if bindings["sub-alice"] != "alice" || bindings["sub-bob"] != "bob" {
		t.Fatalf("merged bindings = %+v", bindings)
	}
	if err := validateOIDCConfig(good, goodUsers); err != nil {
		t.Fatalf("valid OIDC config rejected: %v", err)
	}
	if got := (&oidcConfig{Scopes: []string{"email", "profile"}}).scopesString(); got != "openid email profile" {
		t.Fatalf("scopesString = %q, want openid prepended", got)
	}
}

func TestTask466OIDCConfigKeyAliasesAndTopLevelSection(t *testing.T) {
	secret, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("make secret: %v", err)
	}

	// Uses a top-level `oidc:` section plus short/snake_case key aliases and
	// the `bindings` map, all of which must normalize into the canonical
	// validated configuration.
	yamlConfig := fmt.Sprintf(`
server:
  port: 0
auth:
  secret-key: %q
  users:
    alice:
      password: password123
oidc:
  issuer: https://idp.example.com/realms/test/
  client_id: alias-client
  client_secret: alias-secret
  redirect_url: https://glance.example.com/api/auth/oidc/callback
  bindings:
    sub-alias-1: alice
pages:
  - name: Alias Home
    columns:
      - size: full
`, secret)

	cfg, err := newConfigFromYAML([]byte(yamlConfig))
	if err != nil {
		t.Fatalf("alias config should parse and validate: %v", err)
	}
	if cfg.Auth.OIDC == nil {
		t.Fatal("top-level oidc section was not merged into auth.oidc")
	}
	oc := cfg.Auth.OIDC
	if oc.IssuerURL != "https://idp.example.com/realms/test/" {
		t.Fatalf("issuer alias not normalized: %q", oc.IssuerURL)
	}
	if oc.ClientID != "alias-client" || oc.ClientSecret != "alias-secret" {
		t.Fatalf("snake_case client aliases not normalized: id=%q secret=%q", oc.ClientID, oc.ClientSecret)
	}
	if oc.RedirectURI != "https://glance.example.com/api/auth/oidc/callback" {
		t.Fatalf("redirect_url alias not normalized: %q", oc.RedirectURI)
	}
	bindings, err := oc.bindingMap(cfg.Auth.Users)
	if err != nil {
		t.Fatalf("bindingMap with bindings alias: %v", err)
	}
	if bindings["sub-alias-1"] != "alice" {
		t.Fatalf("bindings alias not merged: %+v", bindings)
	}

	app, err := newApplication(cfg)
	if err != nil {
		t.Fatalf("newApplication with alias config: %v", err)
	}
	if app.oidc == nil || app.oidc.cfg.ClientID != "alias-client" {
		t.Fatal("application did not initialize the OIDC client from aliased config")
	}
}
