package glance

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	testBasicUsername = "eink-device"
	testBasicPassword = "device-secret"
	testFormUsername  = "browser-user"
	testFormPassword  = "browser-secret"
)

func newTestApplicationWithBasicAuth(t *testing.T, includeFormUser bool) *application {
	t.Helper()

	secret, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	configYAML := strings.Builder{}
	configYAML.WriteString("pages:\n")
	configYAML.WriteString("  - name: Home\n")
	configYAML.WriteString("    columns:\n")
	configYAML.WriteString("      - size: full\n")
	configYAML.WriteString("        widgets:\n")
	configYAML.WriteString("          - type: clock\n")
	configYAML.WriteString("  - name: Second\n")
	configYAML.WriteString("    slug: second\n")
	configYAML.WriteString("    columns:\n")
	configYAML.WriteString("      - size: full\n")
	configYAML.WriteString("        widgets:\n")
	configYAML.WriteString("          - type: clock\n")
	configYAML.WriteString("server:\n")
	configYAML.WriteString("  proxied: true\n")
	configYAML.WriteString("auth:\n")
	configYAML.WriteString("  secret-key: " + secret + "\n")

	if includeFormUser {
		configYAML.WriteString("  users:\n")
		configYAML.WriteString("    " + testFormUsername + ":\n")
		configYAML.WriteString("      password: " + testFormPassword + "\n")
	}

	configYAML.WriteString("  basic-auth:\n")
	configYAML.WriteString("    " + testBasicUsername + ":\n")
	configYAML.WriteString("      password: " + testBasicPassword + "\n")

	config, err := newConfigFromYAML([]byte(configYAML.String()))
	if err != nil {
		t.Fatalf("Failed to build config: %v", err)
	}

	app, err := newApplication(config)
	if err != nil {
		t.Fatalf("Failed to create application: %v", err)
	}

	return app
}

func basicAuthHeader(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

// newBasicAuthRequest builds a request, optionally marking it as HTTPS as a
// correctly configured reverse proxy would.
func newBasicAuthRequest(t *testing.T, method, target, username, password string, secure bool) *http.Request {
	t.Helper()

	req := httptest.NewRequest(method, target, nil)
	if username != "" || password != "" {
		req.Header.Set("Authorization", basicAuthHeader(username, password))
	}

	if secure {
		req.Header.Set("X-Forwarded-Proto", "https")
	}

	return req
}

func doRequest(t *testing.T, app *application, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()

	w := httptest.NewRecorder()
	app.buildRouter().ServeHTTP(w, r)

	return w
}

func TestParseBasicAuthCredentials(t *testing.T) {
	tests := []struct {
		name             string
		header           string
		expectOK         bool
		expectedUser     string
		expectedPassword string
	}{
		{
			name:             "valid",
			header:           basicAuthHeader("device", "secret:with:colons"),
			expectOK:         true,
			expectedUser:     "device",
			expectedPassword: "secret:with:colons",
		},
		{
			name:     "case insensitive scheme",
			header:   "basic " + base64.StdEncoding.EncodeToString([]byte("device:secret")),
			expectOK: true, expectedUser: "device", expectedPassword: "secret",
		},
		{
			name:     "missing",
			header:   "",
			expectOK: false,
		},
		{
			name:     "different scheme",
			header:   "Bearer abc123",
			expectOK: false,
		},
		{
			name:     "invalid base64",
			header:   "Basic !not-base64!",
			expectOK: false,
		},
		{
			name:     "no colon separator",
			header:   "Basic " + base64.StdEncoding.EncodeToString([]byte("deviceonly")),
			expectOK: false,
		},
		{
			name:     "empty username",
			header:   "Basic " + base64.StdEncoding.EncodeToString([]byte(":secret")),
			expectOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			username, password, ok := parseBasicAuthCredentials(tt.header)
			if ok != tt.expectOK {
				t.Fatalf("Expected ok=%v, got %v", tt.expectOK, ok)
			}

			if ok && (username != tt.expectedUser || password != tt.expectedPassword) {
				t.Fatalf(
					"Expected credentials %q:%q, got %q:%q",
					tt.expectedUser, tt.expectedPassword, username, password,
				)
			}
		})
	}
}

func TestBasicAuthChannelGrantsReadOnlyAccessOverHTTPS(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	t.Run("valid credentials open the home page and its content", func(t *testing.T) {
		w := doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/", testBasicUsername, testBasicPassword, true))

		if w.Code != http.StatusOK {
			t.Fatalf("Expected 200 for home page, got %d", w.Code)
		}

		w = doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, true))

		if w.Code != http.StatusOK {
			t.Fatalf("Expected 200 for page content, got %d", w.Code)
		}
	})

	t.Run("credentials work across every configured page", func(t *testing.T) {
		for _, target := range []string{"/", "/second", "/api/pages/second/content/"} {
			w := doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, target, testBasicUsername, testBasicPassword, true))

			if w.Code != http.StatusOK {
				t.Fatalf("Expected 200 for %s, got %d", target, w.Code)
			}
		}
	})

	t.Run("unknown pages still return 404 even with valid credentials", func(t *testing.T) {
		w := doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/does-not-exist", testBasicUsername, testBasicPassword, true))

		if w.Code != http.StatusNotFound {
			t.Fatalf("Expected 404 for unknown page, got %d", w.Code)
		}
	})
}

func TestBasicAuthChannelRejectedOverPlainHTTP(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	// No X-Forwarded-Proto header: the connection is plain HTTP and the
	// channel must not exist, even with otherwise valid credentials.
	w := doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/", testBasicUsername, testBasicPassword, false))

	if w.Code != http.StatusSeeOther {
		t.Fatalf("Expected 303 redirect to login over HTTP, got %d", w.Code)
	}

	if location := w.Header().Get("Location"); location != "/login" {
		t.Fatalf("Expected redirect to /login, got %q", location)
	}

	w = doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, false))

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 for content API over HTTP, got %d", w.Code)
	}

	if w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("WWW-Authenticate must not be advertised on a plain HTTP connection")
	}

	// A spoofed header must be ignored when proxied mode is disabled.
	app.Config.Server.Proxied = false
	req := newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, true)
	w = doRequest(t, app, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 when proxied mode is off, got %d", w.Code)
	}
}

func TestBasicAuthUnauthorizedResponsesAreConsistent(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	// No credentials, wrong password, unknown username and an expired session
	// must all produce the exact same status, header set and body.
	expiredToken, err := generateSessionToken(
		testFormUsername,
		app.authSecretKey,
		time.Now().Add(-AUTH_TOKEN_VALID_PERIOD-24*time.Hour),
	)
	if err != nil {
		t.Fatalf("Failed to generate expired token: %v", err)
	}

	expiredRequest := httptest.NewRequest(http.MethodGet, "/api/pages/home/content/", nil)
	expiredRequest.AddCookie(&http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: expiredToken})
	expiredRequest.Header.Set("X-Forwarded-Proto", "https")

	requests := map[string]*http.Request{
		"no credentials":      newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", "", "", true),
		"wrong password":      newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, "wrong-password", true),
		"unknown username":    newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", "nobody", testBasicPassword, true),
		"form user via basic": newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testFormUsername, testFormPassword, true),
		"malformed header": func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/api/pages/home/content/", nil)
			req.Header.Set("Authorization", "Basic !not-base64!")
			req.Header.Set("X-Forwarded-Proto", "https")
			return req
		}(),
		"expired session": expiredRequest,
	}

	reference := doRequest(t, app, requests["no credentials"])

	for name, req := range requests {
		w := doRequest(t, app, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", name, w.Code)
		}

		if w.Header().Get("WWW-Authenticate") != reference.Header().Get("WWW-Authenticate") {
			t.Fatalf("%s: WWW-Authenticate header differs from the no-credential response", name)
		}

		if w.Body.String() != reference.Body.String() {
			t.Fatalf("%s: response body %q differs from the reference %q", name, w.Body.String(), reference.Body.String())
		}
	}

	if reference.Header().Get("WWW-Authenticate") != `Basic realm="Glance"` {
		t.Fatalf("Expected WWW-Authenticate challenge, got %q", reference.Header().Get("WWW-Authenticate"))
	}

	// The HTML page route keeps its existing login redirect for every failure.
	for name, req := range map[string]*http.Request{
		"no credentials": newBasicAuthRequest(t, http.MethodGet, "/", "", "", true),
		"wrong password": newBasicAuthRequest(t, http.MethodGet, "/", testBasicUsername, "wrong-password", true),
		"expired session": func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: expiredToken})
			req.Header.Set("X-Forwarded-Proto", "https")
			return req
		}(),
	} {
		w := doRequest(t, app, req)

		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Fatalf("%s: expected 303 redirect to /login, got %d -> %q", name, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestBasicAuthCredentialsCannotReachWriteOrLoginEndpoints(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	t.Run("theme change is rejected for the Basic channel", func(t *testing.T) {
		w := doRequest(t, app, newBasicAuthRequest(t, http.MethodPost, "/api/set-theme/default", testBasicUsername, testBasicPassword, true))

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("Expected 401 for set-theme via Basic auth, got %d", w.Code)
		}

		if cookies := w.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("Expected no cookies to be set, got %v", cookies)
		}
	})

	t.Run("the login endpoint never accepts Basic credentials", func(t *testing.T) {
		req := newBasicAuthRequest(t, http.MethodPost, "/api/authenticate", testBasicUsername, testBasicPassword, true)
		req.Header.Set("Content-Type", "application/json")
		w := doRequest(t, app, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("Expected 401 for login via Basic auth, got %d", w.Code)
		}
	})

	t.Run("regular form users cannot authenticate through the Basic channel", func(t *testing.T) {
		w := doRequest(t, app, newBasicAuthRequest(t, http.MethodGet, "/", testFormUsername, testFormPassword, true))

		if w.Code != http.StatusSeeOther {
			t.Fatalf("Expected form-user Basic attempt to be rejected with 303, got %d", w.Code)
		}
	})

	t.Run("a real session still reaches the theme endpoint", func(t *testing.T) {
		token, err := generateSessionToken(testFormUsername, app.authSecretKey, time.Now())
		if err != nil {
			t.Fatalf("Failed to generate session token: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/api/set-theme/default", nil)
		req.AddCookie(&http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: token})
		w := doRequest(t, app, req)

		if w.Code != http.StatusOK {
			t.Fatalf("Expected 200 for set-theme with a session, got %d", w.Code)
		}
	})
}

func TestBasicAuthCredentialRevocation(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	beforeRevocation := doRequest(
		t, app,
		newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, true),
	)
	if beforeRevocation.Code != http.StatusOK {
		t.Fatalf("Expected 200 before revocation, got %d", beforeRevocation.Code)
	}

	// Rebuild the application from a config without the credential, mirroring
	// what the config file watcher does on revocation.
	secret := base64.StdEncoding.EncodeToString(app.authSecretKey)
	configYAML := strings.Builder{}
	configYAML.WriteString("pages:\n")
	configYAML.WriteString("  - name: Home\n")
	configYAML.WriteString("    columns:\n")
	configYAML.WriteString("      - size: full\n")
	configYAML.WriteString("        widgets:\n")
	configYAML.WriteString("          - type: clock\n")
	configYAML.WriteString("server:\n")
	configYAML.WriteString("  proxied: true\n")
	configYAML.WriteString("auth:\n")
	configYAML.WriteString("  secret-key: " + secret + "\n")
	configYAML.WriteString("  users:\n")
	configYAML.WriteString("    " + testFormUsername + ":\n")
	configYAML.WriteString("      password: " + testFormPassword + "\n")

	config, err := newConfigFromYAML([]byte(configYAML.String()))
	if err != nil {
		t.Fatalf("Failed to build revoked config: %v", err)
	}

	rebuiltApp, err := newApplication(config)
	if err != nil {
		t.Fatalf("Failed to rebuild application: %v", err)
	}

	if rebuiltApp.basicAuthEnabled {
		t.Fatal("Basic auth should be disabled after the credential is removed")
	}

	w := doRequest(
		t, rebuiltApp,
		newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, true),
	)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 after revocation, got %d", w.Code)
	}

	if w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("The Basic challenge must disappear once the channel is disabled")
	}

	// Existing interactive sessions are unaffected by revoking a Basic credential.
	token, err := generateSessionToken(testFormUsername, rebuiltApp.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("Failed to generate session token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/pages/home/content/", nil)
	req.AddCookie(&http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: token})
	w = doRequest(t, rebuiltApp, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected the interactive session to keep working, got %d", w.Code)
	}
}

func TestBasicAuthWithTwoFakeDevicesAndRepeatedRequests(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, false)

	const requestsPerDevice = 12
	var wg sync.WaitGroup
	var mu sync.Mutex
	failures := make([]string, 0)

	for device := range 2 {
		wg.Add(1)

		go func(device int) {
			defer wg.Done()

			client := &http.Client{Timeout: 5 * time.Second}
			server := httptest.NewServer(app.buildRouter())
			defer server.Close()

			for i := range requestsPerDevice {
				req, err := http.NewRequest(http.MethodGet, server.URL+"/api/pages/home/content/", nil)
				if err != nil {
					mu.Lock()
					failures = append(failures, err.Error())
					mu.Unlock()
					return
				}

				req.SetBasicAuth(testBasicUsername, testBasicPassword)
				req.Header.Set("X-Forwarded-Proto", "https")

				res, err := client.Do(req)
				if err != nil {
					mu.Lock()
					failures = append(failures, err.Error())
					mu.Unlock()
					return
				}

				if res.StatusCode != http.StatusOK {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("device %d request %d: expected 200, got %d", device, i, res.StatusCode))
					mu.Unlock()
				}

				res.Body.Close()
			}
		}(device)
	}

	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("Fake device requests failed: %v", failures)
	}
}

func TestBasicAuthFailuresAreNotRateLimitedAndDoNotLeakIntoLogs(t *testing.T) {
	app := newTestApplicationWithBasicAuth(t, true)

	var logBuffer bytes.Buffer
	previousWriter := log.Writer()
	log.SetOutput(&logBuffer)
	defer log.SetOutput(previousWriter)

	// More attempts than the interactive login rate limit allows. The Basic
	// channel must answer every request with the same 401 instead of ever
	// producing a 429, because rate limiting here would let an attacker lock
	// out the e-ink device.
	for range AUTH_RATE_LIMIT_MAX_ATTEMPTS + 3 {
		w := doRequest(
			t, app,
			newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, "wrong-password", true),
		)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("Expected 401 for every failed attempt, got %d", w.Code)
		}

		if w.Header().Get("Retry-After") != "" {
			t.Fatal("Basic auth failures must not carry rate-limit headers")
		}
	}

	logged := logBuffer.String()
	for _, secret := range []string{testBasicPassword, testBasicUsername, "Authorization", "Basic"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("Logs contain sensitive auth data %q: %s", secret, logged)
		}
	}
}

func TestBasicAuthConfigValidation(t *testing.T) {
	secret, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	pages := strings.Join([]string{
		"pages:",
		"  - name: Home",
		"    columns:",
		"      - size: full",
		"        widgets:",
		"          - type: clock",
	}, "\n")

	t.Run("requires a secret key", func(t *testing.T) {
		config := pages + "\nauth:\n  basic-auth:\n    some-device:\n      password: device-secret\n"

		if _, err := newConfigFromYAML([]byte(config)); err == nil {
			t.Fatal("Expected validation to fail without a secret key")
		}
	})

	t.Run("rejects usernames that collide with regular users", func(t *testing.T) {
		config := strings.Join([]string{
			pages,
			"auth:",
			"  secret-key: " + secret,
			"  users:",
			"    shared-name:",
			"      password: form-secret",
			"  basic-auth:",
			"    shared-name:",
			"      password: device-secret",
		}, "\n")

		if _, err := newConfigFromYAML([]byte(config)); err == nil {
			t.Fatal("Expected validation to fail for colliding usernames")
		}
	})

	t.Run("requires a password", func(t *testing.T) {
		config := strings.Join([]string{
			pages,
			"auth:",
			"  secret-key: " + secret,
			"  basic-auth:",
			"    some-device: {}",
		}, "\n")

		if _, err := newConfigFromYAML([]byte(config)); err == nil {
			t.Fatal("Expected validation to fail without a password")
		}
	})

	t.Run("accepts hashed passwords", func(t *testing.T) {
		hashBytes, err := bcrypt.GenerateFromPassword([]byte(testBasicPassword), bcrypt.DefaultCost)
		if err != nil {
			t.Fatalf("Failed to hash password: %v", err)
		}
		hash := string(hashBytes)

		config := strings.Join([]string{
			pages,
			"server:",
			"  proxied: true",
			"auth:",
			"  secret-key: " + secret,
			"  basic-auth:",
			"    " + testBasicUsername + ":",
			"      password-hash: " + hash,
		}, "\n")

		parsed, err := newConfigFromYAML([]byte(config))
		if err != nil {
			t.Fatalf("Expected hashed credential to be valid: %v", err)
		}

		app, err := newApplication(parsed)
		if err != nil {
			t.Fatalf("Failed to create application: %v", err)
		}

		w := doRequest(
			t, app,
			newBasicAuthRequest(t, http.MethodGet, "/api/pages/home/content/", testBasicUsername, testBasicPassword, true),
		)

		if w.Code != http.StatusOK {
			t.Fatalf("Expected hashed credential to authenticate, got %d", w.Code)
		}
	})
}
