package glance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	configAPITestFeedToken    = "super-secret-feed-token"
	configAPITestBearerToken  = "super-secret-bearer-token"
	configAPITestGitHubToken  = "ghp_supersecrettoken123"
	configAPITestPassword     = "super-secret-basic-auth-password"
	configAPITestUserPassword = "super-secret-user-password"
)

func newConfigAPITestConfig(t *testing.T, secretKey string, configAPIEnabled bool) string {
	t.Helper()

	return fmt.Sprintf(`
server:
  config-api: %t
auth:
  secret-key: %s
  users:
    admin:
      password: %s
pages:
  - name: Home
    columns:
      - size: full
        widgets:
          - type: rss
            title: News
            limit: 10
            collapse-after: 3
            feeds:
              - url: https://example.com/feed.xml?token=%s
          - type: custom-api
            title: API
            url: https://api.example.com/data
            headers:
              Authorization: Bearer %s
            template: '{{ .JSON.String "value" }}'
          - type: bookmarks
            groups:
              - title: Dev
                color: 200 50 50
                links:
                  - title: GitHub
                    url: https://github.com
                    icon: si:github
  - name: Second
    slug: second
    columns:
      - size: small
        widgets:
          - type: releases
            token: %s
            repositories:
              - glanceapp/glance
          - type: monitor
            style: compact
            sites:
              - title: Example
                url: https://example.com
                basic-auth:
                  username: admin
                  password: %s
      - size: full
        widgets:
          - type: weather
            location: Berlin, Germany
            units: metric
            hour-format: 24h
`, configAPIEnabled, secretKey, configAPITestUserPassword,
		configAPITestFeedToken, configAPITestBearerToken,
		configAPITestGitHubToken, configAPITestPassword)
}

func newConfigAPITestApp(t *testing.T, configYAML string) *application {
	t.Helper()

	config, err := newConfigFromYAML([]byte(configYAML))
	if err != nil {
		t.Fatalf("Failed to parse config: %v", err)
	}

	app, err := newApplication(config)
	if err != nil {
		t.Fatalf("Failed to create application: %v", err)
	}

	return app
}

func configAPITestAuthCookie(t *testing.T, app *application) *http.Cookie {
	t.Helper()

	token, err := generateSessionToken("admin", app.authSecretKey, time.Now())
	if err != nil {
		t.Fatalf("Failed to generate session token: %v", err)
	}

	return &http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: token}
}

func TestConfigAPIUnauthorized(t *testing.T) {
	secretKey, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	app := newConfigAPITestApp(t, newConfigAPITestConfig(t, secretKey, true))

	request := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	response := httptest.NewRecorder()
	app.mux().ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("Expected status 401 without a session cookie, got %d", response.Code)
	}

	// An invalid session token must also be rejected
	request = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	request.AddCookie(&http.Cookie{Name: AUTH_SESSION_COOKIE_NAME, Value: "invalid-token"})
	response = httptest.NewRecorder()
	app.mux().ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("Expected status 401 with an invalid session cookie, got %d", response.Code)
	}
}

func TestConfigAPIDisabledByDefault(t *testing.T) {
	secretKey, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	app := newConfigAPITestApp(t, newConfigAPITestConfig(t, secretKey, false))

	request := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	request.AddCookie(configAPITestAuthCookie(t, app))
	response := httptest.NewRecorder()
	app.mux().ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("Expected status 404 when the config API is disabled, got %d", response.Code)
	}
}

func TestConfigAPIFieldWhitelist(t *testing.T) {
	secretKey, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	app := newConfigAPITestApp(t, newConfigAPITestConfig(t, secretKey, true))

	request := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	request.AddCookie(configAPITestAuthCookie(t, app))
	response := httptest.NewRecorder()
	app.mux().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", response.Code)
	}

	if contentType := response.Header().Get("Content-Type"); contentType != "application/json" {
		t.Errorf("Expected JSON content type, got %q", contentType)
	}

	if etag := response.Header().Get("ETag"); etag == "" {
		t.Error("Expected an ETag header to be set")
	}

	body := response.Body.String()

	// Pages, widget types and display fields must be present
	expectedFields := []string{
		`"title":"Home"`, `"title":"Second"`, `"slug":"second"`,
		`"type":"rss"`, `"title":"News"`, `"limit":10`, `"collapse-after":3`,
		`"type":"bookmarks"`, `"title":"GitHub"`, `"url":"https://github.com"`,
		`"type":"releases"`, `"type":"monitor"`, `"style":"compact"`,
		`"url":"https://example.com"`,
		`"type":"weather"`, `"location":"Berlin, Germany"`, `"units":"metric"`, `"hour-format":"24h"`,
		`"size":"small"`, `"size":"full"`, `"id":`,
	}

	for _, expected := range expectedFields {
		if !strings.Contains(body, expected) {
			t.Errorf("Expected response to contain %s", expected)
		}
	}

	// Credentials, templates and other sensitive values must never appear
	for _, secret := range []string{
		configAPITestFeedToken,
		configAPITestBearerToken,
		configAPITestGitHubToken,
		configAPITestPassword,
		configAPITestUserPassword,
		secretKey,
		`.JSON.String`, // custom-api template contents
		`"headers"`, `"template"`, `"token"`, `"password"`, `"feeds"`,
		`"basic-auth"`, `"repositories"`, `"parameters"`, `"url":"https://api.example.com`,
		`"url":"https://example.com/feed.xml`,
	} {
		if strings.Contains(body, secret) {
			t.Errorf("Expected response to NOT contain %q", secret)
		}
	}

	// The payload must be valid JSON with the expected page structure
	var parsed configAPIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("Response is not valid JSON: %v", err)
	}

	if len(parsed.Pages) != 2 {
		t.Fatalf("Expected 2 pages, got %d", len(parsed.Pages))
	}

	if parsed.Pages[0].Slug != "home" {
		t.Errorf("Expected the first page to have the slug %q, got %q", "home", parsed.Pages[0].Slug)
	}

	if len(parsed.Pages[1].Columns) != 2 {
		t.Fatalf("Expected 2 columns on the second page, got %d", len(parsed.Pages[1].Columns))
	}

	// Widget IDs must be present and unique
	seenIDs := map[float64]bool{}
	var walkWidgets func(widgets []configAPIWidget)
	walkWidgets = func(widgets []configAPIWidget) {
		for _, w := range widgets {
			id, ok := w["id"].(float64)
			if !ok {
				t.Errorf("Widget of type %v has no numeric id", w["type"])
				continue
			}

			if seenIDs[id] {
				t.Errorf("Duplicate widget id %v", id)
			}
			seenIDs[id] = true
		}
	}

	for _, page := range parsed.Pages {
		walkWidgets(page.HeadWidgets)
		for _, column := range page.Columns {
			walkWidgets(column.Widgets)
		}
	}
}

func TestConfigAPIConditionalRequest(t *testing.T) {
	secretKey, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	configYAML := newConfigAPITestConfig(t, secretKey, true)
	app := newConfigAPITestApp(t, configYAML)
	cookie := configAPITestAuthCookie(t, app)

	request := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	app.mux().ServeHTTP(response, request)

	etag := response.Header().Get("ETag")
	if etag == "" {
		t.Fatal("Expected an ETag header to be set")
	}

	// A conditional request with a matching ETag must return 304 and no body
	conditionalRequest := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	conditionalRequest.AddCookie(cookie)
	conditionalRequest.Header.Set("If-None-Match", etag)
	conditionalResponse := httptest.NewRecorder()
	app.mux().ServeHTTP(conditionalResponse, conditionalRequest)

	if conditionalResponse.Code != http.StatusNotModified {
		t.Fatalf("Expected status 304 for a matching If-None-Match, got %d", conditionalResponse.Code)
	}

	if conditionalResponse.Body.Len() != 0 {
		t.Error("Expected an empty body for a 304 response")
	}

	// A stale ETag must return the full payload again
	staleRequest := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	staleRequest.AddCookie(cookie)
	staleRequest.Header.Set("If-None-Match", `"stale-etag"`)
	staleResponse := httptest.NewRecorder()
	app.mux().ServeHTTP(staleResponse, staleRequest)

	if staleResponse.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for a stale If-None-Match, got %d", staleResponse.Code)
	}

	// The ETag and payload must be stable across requests against the same
	// application instance so that conditional requests work
	secondRequest := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	secondRequest.AddCookie(cookie)
	secondResponse := httptest.NewRecorder()
	app.mux().ServeHTTP(secondResponse, secondRequest)

	if secondResponse.Header().Get("ETag") != etag {
		t.Error("Expected the ETag to be stable across requests")
	}

	if secondResponse.Body.String() != response.Body.String() {
		t.Error("Expected the payload to be stable across requests")
	}

	// A config change (as happens on hot reload, which rebuilds the
	// application) must immediately change the ETag
	changedConfigYAML := strings.Replace(configYAML, "limit: 10", "limit: 20", 1)
	changedApp := newConfigAPITestApp(t, changedConfigYAML)

	if changedApp.configAPIETag == app.configAPIETag {
		t.Error("Expected the ETag to change after the config changed")
	}
}
