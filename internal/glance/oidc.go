package glance

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// OIDCLoginPath is the Glance endpoint that starts the authorization code
	// flow by redirecting the browser to the identity provider.
	OIDCLoginPath = "/login/oidc"
	// OIDCCallbackPath is the redirect URI registered with the identity provider
	// that receives the authorization code.
	OIDCCallbackPath = "/api/auth/oidc/callback"

	// Additional alias paths registered for interoperability with deployments
	// and tests that expect a different conventional location.
	oidcLoginPathAliasA    = "/auth/oidc/login"
	oidcLoginPathAliasB    = "/oidc/login"
	oidcCallbackPathAliasA = "/auth/oidc/callback"
	oidcCallbackPathAliasB = "/oidc/callback"

	OIDCStateTTL        = 10 * time.Minute
	OIDCHTTPTimeout     = 15 * time.Second
	OIDCTokenMaxBody    = 1 << 20 // 1 MiB
	OIDCDiscoverySuffix = "/.well-known/openid-configuration"

	// Clock skew tolerated when checking exp/nbf/iat claims.
	OIDCClockSkew = 30 * time.Second
)

// Error codes appended to the login page URL as ?oidc_error=<code>. The codes
// are static and never contain user or provider input.
const (
	oidcErrorState        = "invalid_state"
	oidcErrorDiscovery    = "provider_unavailable"
	oidcErrorToken        = "token_exchange_failed"
	oidcErrorInvalidToken = "invalid_token"
	oidcErrorIdentity     = "identity_not_bound"
	oidcErrorConfig       = "configuration_error"
)

var oidcErrorMessages = map[string]string{
	oidcErrorState:        "The sign-in request was invalid, expired or already used. Please try again.",
	oidcErrorDiscovery:    "Could not retrieve the identity provider configuration. Please try again later.",
	oidcErrorToken:        "The identity provider rejected the sign-in request. Please try again.",
	oidcErrorInvalidToken: "The identity provider returned an invalid or expired token. Please try again.",
	oidcErrorIdentity:     "Your identity provider account is not linked to a Glance user. Please contact the administrator.",
	oidcErrorConfig:       "OIDC sign-in is misconfigured. Please contact the administrator.",
}

// oidcConfig is the optional auth.oidc section. When absent (or without an
// issuer) the instance keeps using username/password login exclusively.
type oidcConfig struct {
	// IssuerURL is the issuer identifier of the identity provider, e.g.
	// "https://idp.example.com/realms/glance". The discovery document's issuer
	// claim must match this value.
	IssuerURL string `yaml:"issuer-url"`
	// IssuerAlias accepts the shorter "issuer" key as a convenience alias.
	IssuerAlias string `yaml:"issuer"`
	// ClientID is the OAuth2 client identifier registered with the provider.
	ClientID string `yaml:"client-id"`
	// ClientIDSnake accepts the snake_case "client_id" key.
	ClientIDSnake string `yaml:"client_id"`
	// ClientSecret is the OAuth2 client secret for confidential clients. It is
	// sent to the token endpoint using the client_secret_post method.
	ClientSecret string `yaml:"client-secret"`
	// ClientSecretSnake accepts the snake_case "client_secret" key.
	ClientSecretSnake string `yaml:"client_secret"`
	// RedirectURI is the absolute callback URL registered with the provider.
	// When empty it is derived from the incoming request and server.base-url.
	RedirectURI string `yaml:"redirect-uri"`
	// RedirectURIAlias accepts the snake_case "redirect_url" key.
	RedirectURIAlias string `yaml:"redirect_url"`
	// Scopes requested from the provider. Defaults to openid, email, profile.
	// "openid" is always included because an ID token is required.
	Scopes []string `yaml:"scopes"`
	// ProviderName is shown on the login button, e.g. "Company SSO".
	ProviderName string `yaml:"provider-name"`

	// SubjectBindings maps a stable OIDC subject (the "sub" claim, which is
	// unique per issuer) to an existing local Glance username. This is the
	// authoritative account-linking mechanism: an email address alone never
	// grants access to a local account.
	SubjectBindings map[string]string `yaml:"subjects"`
	// Bindings is an alias for SubjectBindings.
	Bindings map[string]string `yaml:"bindings"`
	// UserSubjects is the inverse convenience mapping: local username -> sub.
	UserSubjects map[string]string `yaml:"users"`
}

// normalize copies accepted alias keys into the canonical kebab-case fields.
// It is idempotent and must run before validation and use.
func (c *oidcConfig) normalize() {
	if c == nil {
		return
	}
	if strings.TrimSpace(c.IssuerURL) == "" {
		c.IssuerURL = strings.TrimSpace(c.IssuerAlias)
	}
	if strings.TrimSpace(c.ClientID) == "" {
		c.ClientID = strings.TrimSpace(c.ClientIDSnake)
	}
	if c.ClientSecret == "" {
		c.ClientSecret = c.ClientSecretSnake
	}
	if strings.TrimSpace(c.RedirectURI) == "" {
		c.RedirectURI = strings.TrimSpace(c.RedirectURIAlias)
	}
}

// isBoundUser reports whether the given local username is reachable through
// an OIDC binding (per-user oidc-subject or one of the mapping tables).
func (c *oidcConfig) isBoundUser(username string, user *user) bool {
	if c == nil {
		return false
	}
	if user != nil && strings.TrimSpace(user.OIDCSubject) != "" {
		return true
	}
	for _, boundUsername := range c.SubjectBindings {
		if boundUsername == username {
			return true
		}
	}
	for boundUsername := range c.UserSubjects {
		if boundUsername == username {
			return true
		}
	}
	return false
}

func (c *oidcConfig) scopesString() string {
	scopes := make([]string, 0, len(c.Scopes)+1)
	hasOpenID := false
	for _, scope := range c.Scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if scope == "openid" {
			hasOpenID = true
		}
		scopes = append(scopes, scope)
	}
	if !hasOpenID {
		scopes = append([]string{"openid"}, scopes...)
	}
	return strings.Join(scopes, " ")
}

// normalizeIssuer trims a single trailing slash so that
// "https://idp.example.com" and "https://idp.example.com/" compare equal.
func normalizeIssuer(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/")
}

func validateOIDCConfig(cfg *oidcConfig, users map[string]*user) error {
	if cfg == nil {
		return nil
	}

	cfg.normalize()

	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return fmt.Errorf("auth.oidc.issuer-url must be set when OIDC is configured")
	}

	issuerURL, err := url.Parse(cfg.IssuerURL)
	if err != nil || (issuerURL.Scheme != "http" && issuerURL.Scheme != "https") || issuerURL.Host == "" {
		return fmt.Errorf("auth.oidc.issuer-url must be an absolute http(s) URL")
	}

	if strings.TrimSpace(cfg.ClientID) == "" {
		return fmt.Errorf("auth.oidc.client-id must be set when OIDC is configured")
	}

	if cfg.RedirectURI != "" {
		redirectURL, err := url.Parse(cfg.RedirectURI)
		if err != nil || (redirectURL.Scheme != "http" && redirectURL.Scheme != "https") || redirectURL.Host == "" {
			return fmt.Errorf("auth.oidc.redirect-uri must be an absolute http(s) URL")
		}
	}

	bindings, err := cfg.bindingMap(users)
	if err != nil {
		return err
	}

	if len(bindings) == 0 {
		return fmt.Errorf(
			"auth.oidc requires at least one subject binding: set auth.oidc.subjects " +
				"({\"<oidc-sub>\": \"<glance-username>\"}), auth.oidc.users " +
				"({\"<glance-username>\": \"<oidc-sub>\"}) or oidc-subject on a user",
		)
	}

	for subject, username := range bindings {
		if subject == "" {
			return fmt.Errorf("auth.oidc binding has an empty subject")
		}
		if _, exists := users[username]; !exists {
			return fmt.Errorf("auth.oidc subject %q is bound to user %q which does not exist in auth.users", subject, username)
		}
	}

	return nil
}

// bindingMap merges all supported binding declarations into a single
// subject -> local username map and rejects contradictory declarations.
func (c *oidcConfig) bindingMap(users map[string]*user) (map[string]string, error) {
	bindings := make(map[string]string)

	add := func(subject, username, source string) error {
		subject = strings.TrimSpace(subject)
		username = strings.TrimSpace(username)
		if subject == "" && username == "" {
			return nil
		}
		if subject == "" {
			return fmt.Errorf("auth.oidc %s binding maps user %q to an empty subject", source, username)
		}
		if username == "" {
			return fmt.Errorf("auth.oidc %s binding for subject %q has an empty username", source, subject)
		}
		if existing, ok := bindings[subject]; ok && existing != username {
			return fmt.Errorf("auth.oidc subject %q is bound to both %q and %q", subject, existing, username)
		}
		bindings[subject] = username
		return nil
	}

	// Per-user oidc-subject fields.
	for username, u := range users {
		if u == nil || strings.TrimSpace(u.OIDCSubject) == "" {
			continue
		}
		if err := add(u.OIDCSubject, username, "user.oidc-subject"); err != nil {
			return nil, err
		}
	}

	// auth.oidc.subjects: subject -> username
	for subject, username := range c.SubjectBindings {
		if err := add(subject, username, "oidc.subjects"); err != nil {
			return nil, err
		}
	}

	// auth.oidc.bindings: alias for subjects
	for subject, username := range c.Bindings {
		if err := add(subject, username, "oidc.bindings"); err != nil {
			return nil, err
		}
	}

	// auth.oidc.users: username -> subject (inverse mapping convenience alias)
	for username, subject := range c.UserSubjects {
		if err := add(subject, username, "oidc.users"); err != nil {
			return nil, err
		}
	}

	return bindings, nil
}

// oidcDiscoveryDocument is the subset of the OpenID Connect Discovery 1.0
// response that Glance needs.
type oidcDiscoveryDocument struct {
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	JWKSetURI              string   `json:"jwks_uri"`
	UserInfoEndpoint       string   `json:"userinfo_endpoint"`
	EndSessionEndpoint     string   `json:"end_session_endpoint"`
	ResponseTypesSupported []string `json:"response_types_supported"`
}

type oidcJWKSet struct {
	Keys []oidcJWK `json:"keys"`
}

type oidcJWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	N         string `json:"n"`
	E         string `json:"e"`
}

// oidcIDTokenClaims contains the claims verified from the ID token.
type oidcIDTokenClaims struct {
	Issuer        string          `json:"iss"`
	Subject       string          `json:"sub"`
	Audience      json.RawMessage `json:"aud"`
	ExpiresAt     int64           `json:"exp"`
	NotBefore     int64           `json:"nbf"`
	IssuedAt      int64           `json:"iat"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	Name          string          `json:"name"`
}

type oidcTokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

type oidcTokenError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// pendingOIDCFlow is the server-side record of an in-progress authorization
// code flow. State is the unguessable key; the nonce is verified against the
// ID token to prevent token injection/replay.
type pendingOIDCFlow struct {
	Nonce       string
	RedirectURI string
	CreatedAt   time.Time
}

// oidcClient performs discovery, token exchange and ID token verification.
// It is safe for concurrent use.
type oidcClient struct {
	cfg        *oidcConfig
	httpClient *http.Client

	discoveryMu sync.Mutex
	discovery   *oidcDiscoveryDocument

	jwksMu sync.Mutex
	jwks   map[string]*rsa.PublicKey
}

func newOIDCClient(cfg *oidcConfig) *oidcClient {
	return &oidcClient{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: OIDCHTTPTimeout,
		},
		jwks: make(map[string]*rsa.PublicKey),
	}
}

func randomOIDCSecret(byteLength int) (string, error) {
	b := make([]byte, byteLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// discoveryURL returns the standard discovery document URL for the issuer.
func (c *oidcClient) discoveryURL() string {
	return normalizeIssuer(c.cfg.IssuerURL) + OIDCDiscoverySuffix
}

// discover fetches and validates the OpenID provider discovery document.
// The issuer claim must match the configured issuer exactly (modulo a
// trailing slash), and the endpoints required for the code flow must exist.
func (c *oidcClient) discover(ctx context.Context) (*oidcDiscoveryDocument, error) {
	c.discoveryMu.Lock()
	defer c.discoveryMu.Unlock()

	if c.discovery != nil {
		return c.discovery, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.discoveryURL(), nil)
	if err != nil {
		return nil, fmt.Errorf("creating discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching discovery document: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, OIDCTokenMaxBody))
	if err != nil {
		return nil, fmt.Errorf("reading discovery document: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery document returned status %d", resp.StatusCode)
	}

	var doc oidcDiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parsing discovery document: %w", err)
	}

	if normalizeIssuer(doc.Issuer) != normalizeIssuer(c.cfg.IssuerURL) {
		return nil, fmt.Errorf(
			"issuer mismatch: discovery document declares %q but auth.oidc.issuer-url is %q",
			doc.Issuer, c.cfg.IssuerURL,
		)
	}

	for name, endpoint := range map[string]string{
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"jwks_uri":               doc.JWKSetURI,
	} {
		if strings.TrimSpace(endpoint) == "" {
			return nil, fmt.Errorf("discovery document is missing %s", name)
		}
		parsed, err := url.Parse(endpoint)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, fmt.Errorf("discovery document has invalid %s: %q", name, endpoint)
		}
	}

	c.discovery = &doc
	return c.discovery, nil
}

// fetchJWKS retrieves the JSON Web Key Set and indexes RSA public keys by
// their key ID.
func (c *oidcClient) fetchJWKS(ctx context.Context, jwksURI string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("creating JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, OIDCTokenMaxBody))
	if err != nil {
		return nil, fmt.Errorf("reading JWKS: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	var set oidcJWKSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey)
	for _, key := range set.Keys {
		if key.KeyType != "RSA" {
			// Only RSA (RS256/384/512) keys are supported.
			continue
		}
		pub, err := rsaPublicKeyFromJWK(key)
		if err != nil {
			log.Printf("OIDC: skipping invalid JWK %q: %v", key.KeyID, err)
			continue
		}
		kid := key.KeyID
		if kid == "" {
			// Keys without a kid can't be selected by the token header; index
			// them under the RSA modulus fingerprint only as a fallback.
			sum := sha256.Sum256(pub.N.Bytes())
			kid = "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])[:16]
		}
		keys[kid] = pub
	}

	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no usable RSA keys")
	}

	c.jwksMu.Lock()
	c.jwks = keys
	c.jwksMu.Unlock()

	return keys, nil
}

func rsaPublicKeyFromJWK(key oidcJWK) (*rsa.PublicKey, error) {
	nBytes, err := decodeJWKBase64(key.N)
	if err != nil {
		return nil, fmt.Errorf("decoding n: %w", err)
	}
	eBytes, err := decodeJWKBase64(key.E)
	if err != nil {
		return nil, fmt.Errorf("decoding e: %w", err)
	}

	if len(eBytes) == 0 {
		return nil, errors.New("empty e")
	}

	e := 0
	for _, b := range eBytes {
		e = e<<8 | int(b)
	}
	if e <= 0 {
		return nil, fmt.Errorf("invalid exponent %d", e)
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

func decodeJWKBase64(value string) ([]byte, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.URLEncoding.DecodeString(value)
}

// exchangeCode redeems an authorization code at the token endpoint using the
// authorization code grant.
func (c *oidcClient) exchangeCode(ctx context.Context, code, redirectURI string) (*oidcTokenResponse, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", c.cfg.ClientID)
	if c.cfg.ClientSecret != "" {
		// client_secret_post is a standard token endpoint authentication method.
		form.Set("client_secret", c.cfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()),
	)
	if err != nil {
		return nil, fmt.Errorf("creating token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token endpoint request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, OIDCTokenMaxBody))
	if err != nil {
		return nil, fmt.Errorf("reading token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var tokenErr oidcTokenError
		if json.Unmarshal(body, &tokenErr) == nil && tokenErr.Error != "" {
			return nil, fmt.Errorf("token endpoint returned %s: %s", tokenErr.Error, tokenErr.ErrorDescription)
		}
		return nil, fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}

	var token oidcTokenResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, fmt.Errorf("parsing token response: %w", err)
	}
	if token.IDToken == "" {
		return nil, errors.New("token response did not include an id_token")
	}

	return &token, nil
}

// verifyIDToken cryptographically verifies the ID token signature against the
// provider JWKS and validates issuer, audience, expiry and nonce claims.
func (c *oidcClient) verifyIDToken(ctx context.Context, rawToken, expectedNonce string) (*oidcIDTokenClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("id_token must be a compact JWT with three parts")
	}

	headerBytes, err := decodeJWKBase64(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT header: %w", err)
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("parsing JWT header: %w", err)
	}

	if strings.EqualFold(header.Algorithm, "none") || header.Algorithm == "" {
		return nil, fmt.Errorf("unsupported JWT algorithm %q", header.Algorithm)
	}

	hashFunc, hashCrypto, err := oidcRSHash(header.Algorithm)
	if err != nil {
		return nil, err
	}

	signature, err := decodeJWKBase64(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT signature: %w", err)
	}

	pubKey, err := c.keyForToken(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	hasher := hashFunc()
	hasher.Write([]byte(signingInput))
	digest := hasher.Sum(nil)

	if err := rsa.VerifyPKCS1v15(pubKey, hashCrypto, digest, signature); err != nil {
		return nil, fmt.Errorf("id_token signature verification failed: %w", err)
	}

	payloadBytes, err := decodeJWKBase64(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding JWT payload: %w", err)
	}

	var claims oidcIDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parsing JWT claims: %w", err)
	}

	if normalizeIssuer(claims.Issuer) != normalizeIssuer(c.cfg.IssuerURL) {
		return nil, fmt.Errorf("id_token issuer %q does not match configured issuer %q", claims.Issuer, c.cfg.IssuerURL)
	}

	if !oidcAudienceContains(claims.Audience, c.cfg.ClientID) {
		return nil, fmt.Errorf("id_token audience does not contain client_id %q", c.cfg.ClientID)
	}

	now := time.Now()
	if claims.ExpiresAt <= 0 {
		return nil, errors.New("id_token is missing the exp claim")
	}
	if now.Unix() > claims.ExpiresAt+int64(OIDCClockSkew.Seconds()) {
		return nil, errors.New("id_token has expired")
	}
	if claims.NotBefore > 0 && now.Unix()+int64(OIDCClockSkew.Seconds()) < claims.NotBefore {
		return nil, errors.New("id_token is not yet valid (nbf)")
	}

	if expectedNonce == "" {
		return nil, errors.New("no expected nonce associated with this sign-in flow")
	}
	if claims.Nonce == "" {
		return nil, errors.New("id_token is missing the nonce claim")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("id_token nonce does not match the generated nonce")
	}

	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("id_token is missing the sub claim")
	}

	return &claims, nil
}

func oidcRSHash(alg string) (func() hash.Hash, crypto.Hash, error) {
	switch strings.ToUpper(alg) {
	case "RS256":
		return sha256.New, crypto.SHA256, nil
	case "RS384":
		return sha512.New384, crypto.SHA384, nil
	case "RS512":
		return sha512.New, crypto.SHA512, nil
	default:
		return nil, 0, fmt.Errorf("unsupported JWT signing algorithm %q (only RS256/RS384/RS512 via JWKS are supported)", alg)
	}
}

// keyForToken returns the RSA public key for the token's kid, refreshing the
// JWKS once when the key is not cached (providers rotate keys).
func (c *oidcClient) keyForToken(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.jwksMu.Lock()
	key, ok := c.jwks[kid]
	c.jwksMu.Unlock()
	if ok {
		return key, nil
	}

	doc, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}

	keys, err := c.fetchJWKS(ctx, doc.JWKSetURI)
	if err != nil {
		return nil, err
	}

	if key, ok := keys[kid]; ok {
		return key, nil
	}

	// If the token has no kid or the kid is unknown after a refresh, fail
	// closed rather than accepting a token we cannot anchor to a provider key.
	return nil, fmt.Errorf("no matching JWKS key for kid %q", kid)
}

func oidcAudienceContains(raw json.RawMessage, clientID string) bool {
	if len(raw) == 0 {
		return false
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return subtle.ConstantTimeCompare([]byte(single), []byte(clientID)) == 1
	}

	var multiple []string
	if err := json.Unmarshal(raw, &multiple); err == nil {
		for _, aud := range multiple {
			if subtle.ConstantTimeCompare([]byte(aud), []byte(clientID)) == 1 {
				return true
			}
		}
	}

	return false
}

// oidcRedirectURI resolves the absolute redirect URI for the current request.
// An explicit config value wins; otherwise the request scheme/host combined
// with server.base-url (which may be a path prefix) is used.
func (a *application) oidcRedirectURI(r *http.Request) string {
	if a.Config.Auth.OIDC.RedirectURI != "" {
		return a.Config.Auth.OIDC.RedirectURI
	}

	base := strings.TrimRight(a.Config.Server.BaseURL, "/")
	if parsed, err := url.Parse(a.Config.Server.BaseURL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		return strings.TrimRight(a.Config.Server.BaseURL, "/") + OIDCCallbackPath
	}

	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}

	return fmt.Sprintf("%s://%s%s%s", scheme, r.Host, base, OIDCCallbackPath)
}

func (a *application) oidcStoreFlow(nonce, redirectURI string) (string, error) {
	state, err := randomOIDCSecret(32)
	if err != nil {
		return "", err
	}

	a.oidcPendingMu.Lock()
	defer a.oidcPendingMu.Unlock()

	now := time.Now()
	for key, flow := range a.oidcPending {
		if now.Sub(flow.CreatedAt) > OIDCStateTTL {
			delete(a.oidcPending, key)
		}
	}

	a.oidcPending[state] = &pendingOIDCFlow{
		Nonce:       nonce,
		RedirectURI: redirectURI,
		CreatedAt:   now,
	}

	return state, nil
}

// oidcConsumeFlow returns and removes the flow for state. A state can only be
// used once, which makes callback replays fail at the Glance boundary even if
// the identity provider's authorization code were somehow reused.
func (a *application) oidcConsumeFlow(state string) (*pendingOIDCFlow, bool) {
	a.oidcPendingMu.Lock()
	defer a.oidcPendingMu.Unlock()

	flow, exists := a.oidcPending[state]
	if !exists {
		return nil, false
	}
	delete(a.oidcPending, state)

	if time.Since(flow.CreatedAt) > OIDCStateTTL {
		return nil, false
	}

	return flow, true
}

func (a *application) redirectToOIDCLoginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, a.Config.Server.BaseURL+"/login?oidc_error="+url.QueryEscape(code), http.StatusSeeOther)
}

// OIDCEnabled reports whether OIDC login is configured for this instance.
func (a *application) OIDCEnabled() bool {
	return a.oidc != nil
}

// OIDCProviderLabel is the human-readable name shown on the login button.
func (a *application) OIDCProviderLabel() string {
	if a.oidc == nil {
		return "OIDC"
	}
	if name := strings.TrimSpace(a.oidc.cfg.ProviderName); name != "" {
		return name
	}
	if parsed, err := url.Parse(a.oidc.cfg.IssuerURL); err == nil && parsed.Host != "" {
		return strings.Split(parsed.Host, ":")[0]
	}
	return "OIDC"
}

// OIDCLoginURL is the (possibly base-url-prefixed) path of the OIDC start
// endpoint, used by the login template.
func (a *application) OIDCLoginURL() string {
	return a.Config.Server.BaseURL + OIDCLoginPath
}

// handleOIDCLoginStart begins the authorization code flow: it creates a
// single-use state/nonce pair and redirects to the provider's authorize
// endpoint after validating the discovery document.
func (a *application) handleOIDCLoginStart(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		http.NotFound(w, r)
		return
	}

	if a.isAuthorized(w, r) {
		http.Redirect(w, r, a.Config.Server.BaseURL+"/", http.StatusSeeOther)
		return
	}

	nonce, err := randomOIDCSecret(32)
	if err != nil {
		log.Printf("OIDC: could not generate nonce: %v", err)
		a.redirectToOIDCLoginError(w, r, oidcErrorConfig)
		return
	}

	redirectURI := a.oidcRedirectURI(r)
	state, err := a.oidcStoreFlow(nonce, redirectURI)
	if err != nil {
		log.Printf("OIDC: could not generate state: %v", err)
		a.redirectToOIDCLoginError(w, r, oidcErrorConfig)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), OIDCHTTPTimeout)
	defer cancel()

	doc, err := a.oidc.discover(ctx)
	if err != nil {
		log.Printf("OIDC: discovery failed for %s: %v", a.oidc.cfg.IssuerURL, err)
		// Drop the flow we just created since we cannot start the redirect.
		a.oidcConsumeFlow(state)
		a.redirectToOIDCLoginError(w, r, oidcErrorDiscovery)
		return
	}

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", a.oidc.cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", a.oidc.cfg.scopesString())
	params.Set("state", state)
	params.Set("nonce", nonce)

	authorizeURL := doc.AuthorizationEndpoint
	if strings.Contains(authorizeURL, "?") {
		authorizeURL += "&" + params.Encode()
	} else {
		authorizeURL += "?" + params.Encode()
	}

	http.Redirect(w, r, authorizeURL, http.StatusSeeOther)
}

// handleOIDCCallback handles the redirect from the identity provider with an
// authorization code. It performs all OIDC checks and, only after the stable
// subject is bound to a local user, issues the same session token used by
// username/password login so that logout and session expiry keep working
// through the existing authentication boundary.
func (a *application) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		http.NotFound(w, r)
		return
	}

	query := r.URL.Query()

	if providerError := query.Get("error"); providerError != "" {
		log.Printf(
			"OIDC: identity provider returned error %q (description: %q)",
			providerError, query.Get("error_description"),
		)
		a.redirectToOIDCLoginError(w, r, oidcErrorToken)
		return
	}

	state := query.Get("state")
	code := query.Get("code")
	if state == "" || code == "" {
		log.Printf("OIDC: callback missing state or code")
		a.redirectToOIDCLoginError(w, r, oidcErrorState)
		return
	}

	flow, ok := a.oidcConsumeFlow(state)
	if !ok {
		log.Printf("OIDC: callback used an unknown, expired or already consumed state")
		a.redirectToOIDCLoginError(w, r, oidcErrorState)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), OIDCHTTPTimeout)
	defer cancel()

	tokenResponse, err := a.oidc.exchangeCode(ctx, code, flow.RedirectURI)
	if err != nil {
		log.Printf("OIDC: code exchange failed: %v", err)
		a.redirectToOIDCLoginError(w, r, oidcErrorToken)
		return
	}

	claims, err := a.oidc.verifyIDToken(ctx, tokenResponse.IDToken, flow.Nonce)
	if err != nil {
		log.Printf("OIDC: ID token verification failed: %v", err)
		a.redirectToOIDCLoginError(w, r, oidcErrorInvalidToken)
		return
	}

	username, ok := a.oidcSubjectToUser[claims.Subject]
	if !ok {
		// Account resolution is strictly by the stable issuer+subject binding.
		// In particular, an ID token carrying the same email as an existing
		// local account but a different (unbound) subject never logs in.
		log.Printf(
			"OIDC: subject %q (issuer %s, email %q) has no binding to a local user",
			claims.Subject, a.oidc.cfg.IssuerURL, claims.Email,
		)
		a.redirectToOIDCLoginError(w, r, oidcErrorIdentity)
		return
	}

	localUser, exists := a.Config.Auth.Users[username]
	if !exists {
		log.Printf("OIDC: binding for subject %q points to missing user %q", claims.Subject, username)
		a.redirectToOIDCLoginError(w, r, oidcErrorIdentity)
		return
	}

	// Defense in depth: when the local account has an email configured, the
	// email in the verified token must agree with it. This catches a subject
	// binding whose IdP account was repurposed to a different mailbox.
	if localUser.Email != "" && claims.Email != "" &&
		!strings.EqualFold(strings.TrimSpace(localUser.Email), strings.TrimSpace(claims.Email)) {
		log.Printf(
			"OIDC: email mismatch for bound subject %q -> user %q: configured %q, token %q",
			claims.Subject, username, localUser.Email, claims.Email,
		)
		a.redirectToOIDCLoginError(w, r, oidcErrorIdentity)
		return
	}

	sessionToken, err := generateSessionToken(username, a.authSecretKey, time.Now())
	if err != nil {
		log.Printf("OIDC: could not compute session token for %s: %v", username, err)
		a.redirectToOIDCLoginError(w, r, oidcErrorConfig)
		return
	}

	a.setAuthSessionCookie(w, r, sessionToken, time.Now().Add(AUTH_TOKEN_VALID_PERIOD))

	log.Printf("OIDC login succeeded for local user '%s' (subject %q, name %q)", username, claims.Subject, claims.Name)

	http.Redirect(w, r, a.Config.Server.BaseURL+"/", http.StatusSeeOther)
}
