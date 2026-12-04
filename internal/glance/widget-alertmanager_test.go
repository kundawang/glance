package glance

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testAlertmanagerToken = "super-secret-bearer-token"

// newRecordingAlertmanagerServer serves the two recorded Alertmanager pages
// from testdata, paginating by the request's limit/offset query parameters.
// It records every request so tests can assert on headers and URLs.
func newRecordingAlertmanagerServer(t *testing.T) fixtureAlertmanagerServer {
	t.Helper()

	page1 := readAlertmanagerFixture(t, "page1.json")
	page2 := readAlertmanagerFixture(t, "page2.json")

	var page1Alerts, page2Alerts []alertmanagerAlertJson
	if err := json.Unmarshal(page1, &page1Alerts); err != nil {
		t.Fatalf("could not parse page1 fixture: %v", err)
	}
	if err := json.Unmarshal(page2, &page2Alerts); err != nil {
		t.Fatalf("could not parse page2 fixture: %v", err)
	}
	combined := append(page1Alerts, page2Alerts...)

	var requests []*http.Request

	failNext := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r)

		if r.URL.Path != "/api/v2/alerts" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		if failNext {
			failNext = false
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, "service unavailable")
			return
		}

		limit := queryIntOrDefault(r, "limit", alertmanagerDefaultPageLimit)
		offset := queryIntOrDefault(r, "offset", 0)

		// The combined recorded alerts are sliced the same way Alertmanager
		// paginates a real response.
		if offset >= len(combined) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "[]")
			return
		}

		end := offset + limit
		if end > len(combined) {
			end = len(combined)
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(combined[offset:end]); err != nil {
			t.Errorf("could not write page response: %v", err)
		}
	}))

	t.Cleanup(server.Close)

	return fixtureAlertmanagerServer{
		server:   server,
		requests: &requests,
		failNext: &failNext,
	}
}

type fixtureAlertmanagerServer struct {
	server   *httptest.Server
	requests *[]*http.Request
	failNext *bool
}

func (s fixtureAlertmanagerServer) URL() string {
	return s.server.URL
}

func (s fixtureAlertmanagerServer) FailNextRequest() {
	*s.failNext = true
}

func readAlertmanagerFixture(t *testing.T, name string) []byte {
	t.Helper()

	contents, err := os.ReadFile(filepath.Join("testdata", "alertmanager", name))
	if err != nil {
		t.Fatalf("could not read fixture %s: %v", name, err)
	}

	return contents
}

func queryIntOrDefault(r *http.Request, key string, fallback int) int {
	value := r.URL.Query().Get(key)
	if value == "" {
		return fallback
	}

	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}

	return parsed
}

// TestFetchAlertmanagerAlertsPaginationMergingAndFiltering drives the fetch
// function against the two recorded pages using a small page limit so both
// pages are actually requested. It verifies pagination parameters, firing
// only filtering, fingerprint-based merging and the stable output ordering.
func TestFetchAlertmanagerAlertsPaginationMergingAndFiltering(t *testing.T) {
	fixture := newRecordingAlertmanagerServer(t)

	alerts, err := fetchAlertmanagerAlertsPaged(
		context.Background(), fixture.URL(), testAlertmanagerToken, "severity!=none", http.DefaultClient, 3,
	)
	if err != nil {
		t.Fatalf("fetchAlertmanagerAlertsPaged returned an error: %v", err)
	}

	// Two pages of recorded fixtures contain 8 entries: 7 firing (one
	// fingerprint repeated three times) and 1 resolved. After merging the
	// three f2d2... duplicates and dropping the resolved alert, 5 unique
	// firing alerts remain.
	if len(alerts) != 5 {
		t.Fatalf("expected 5 merged firing alerts, got %d: %+v", len(alerts), alerts)
	}

	byFingerprint := make(map[string]alertmanagerAlert, len(alerts))
	for _, alert := range alerts {
		byFingerprint[alert.Fingerprint] = alert
	}

	resolved, exists := byFingerprint["f9d9999999999999"]
	if exists {
		t.Errorf("resolved alert must not be included, got: %+v", resolved)
	}

	duplicate, exists := byFingerprint["f2d2222222222222"]
	if !exists {
		t.Fatalf("expected merged alert f2d2222222222222 in result")
	}

	if duplicate.Occurrences != 3 {
		t.Errorf("expected f2d2... occurrences = 3, got %d", duplicate.Occurrences)
	}

	// The duplicate with the critical severity label must win over warning.
	if duplicate.Severity != "critical" {
		t.Errorf("expected merged severity critical, got %q", duplicate.Severity)
	}

	// Earliest startsAt across the three duplicates must be kept.
	wantStarts := time.Date(2026, 12, 4, 9, 2, 11, 0, time.UTC)
	if !duplicate.StartsAt.Equal(wantStarts) {
		t.Errorf("expected merged startsAt %s, got %s", wantStarts, duplicate.StartsAt)
	}

	if !duplicate.Silenced {
		t.Errorf("expected merged alert to retain silenced flag")
	}

	// A javascript: generatorURL must never reach the rendered alert.
	watchdog, exists := byFingerprint["f5d5555555555555"]
	if !exists {
		t.Fatalf("expected watchdog alert f5d5... in result")
	}

	if watchdog.URL != "" {
		t.Errorf("javascript: generatorURL must be sanitized, got %q", watchdog.URL)
	}

	if watchdog.Severity != "none" {
		t.Errorf("missing severity label should normalize to none, got %q", watchdog.Severity)
	}

	if watchdog.Summary != "Watchdog" {
		t.Errorf("expected summary Watchdog, got %q", watchdog.Summary)
	}

	// Ordering must be severity rank first, then newest startsAt.
	wantOrder := []string{
		"f2d2222222222222", // critical (merged), 09:02
		"f1d1111111111111", // critical, 08:10
		"f4d4444444444444", // warning, 10:15
		"f3d3333333333333", // info, 07:45
		"f5d5555555555555", // none, 2026-12-01
	}

	for i, want := range wantOrder {
		if alerts[i].Fingerprint != want {
			t.Errorf("position %d: expected %s, got %s", i, want, alerts[i].Fingerprint)
		}
	}

	if !alerts[1].StartsAt.Before(alerts[0].StartsAt) {
		t.Errorf("critical alerts should be ordered newest first within the same severity")
	}

	// Pagination: 8 entries with a page limit of 3 returns pages of 3, 3 and
	// 2 entries; the short final page terminates the loop, so 3 requests are
	// made without ever requesting an empty page.
	if len(*fixture.requests) != 3 {
		t.Fatalf("expected 3 paginated requests, got %d", len(*fixture.requests))
	}

	first := (*fixture.requests)[0]
	if got := first.URL.Query().Get("limit"); got != "3" {
		t.Errorf("expected limit=3 on first request, got %q", got)
	}

	if got := first.URL.Query().Get("offset"); got != "0" {
		t.Errorf("expected offset=0 on first request, got %q", got)
	}

	second := (*fixture.requests)[1]
	if got := second.URL.Query().Get("offset"); got != "3" {
		t.Errorf("expected offset=3 on second request, got %q", got)
	}

	third := (*fixture.requests)[2]
	if got := third.URL.Query().Get("offset"); got != "6" {
		t.Errorf("expected offset=6 on third request, got %q", got)
	}

	if got := first.URL.Query().Get("filter"); got != "severity!=none" {
		t.Errorf("expected filter query parameter, got %q", got)
	}
}

// TestAlertmanagerTokenOnlySentInAuthorizationHeader is the secret boundary
// test: the configured token may only travel in the Authorization header of
// the server-side request, never in the URL/query string, error output or
// rendered widget HTML.
func TestAlertmanagerTokenOnlySentInAuthorizationHeader(t *testing.T) {
	fixture := newRecordingAlertmanagerServer(t)

	alerts, err := fetchAlertmanagerAlertsPaged(
		context.Background(), fixture.URL(), testAlertmanagerToken, "", http.DefaultClient, 100,
	)
	if err != nil {
		t.Fatalf("fetch returned an error: %v", err)
	}

	if len(alerts) == 0 {
		t.Fatal("expected alerts from fixture")
	}

	for _, request := range *fixture.requests {
		if got := request.Header.Get("Authorization"); got != "Bearer "+testAlertmanagerToken {
			t.Errorf("expected Authorization header, got %q", got)
		}

		if strings.Contains(request.URL.String(), testAlertmanagerToken) {
			t.Errorf("token must not appear in the request URL: %s", request.URL)
		}
	}

	widget := newInitializedAlertmanagerWidget(t, fixture.URL(), testAlertmanagerToken)
	widget.update(context.Background())

	rendered := string(widget.Render())

	if strings.Contains(rendered, testAlertmanagerToken) {
		t.Errorf("token must never appear in rendered page HTML")
	}
}

// TestAlertmanagerWidget503KeepsTimestampedStaleResults verifies that after a
// successful fetch, a subsequent 503 response keeps the old list visible,
// flags it as stale with an error message, and a later successful fetch
// clears the stale state.
func TestAlertmanagerWidget503KeepsTimestampedStaleResults(t *testing.T) {
	fixture := newRecordingAlertmanagerServer(t)
	widget := newInitializedAlertmanagerWidget(t, fixture.URL(), "")

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("initial update failed: %v", widget.Error)
	}

	if len(widget.Alerts) == 0 {
		t.Fatal("expected alerts after initial successful update")
	}

	initialAlerts := widget.Alerts
	successAt := widget.LastSuccessAt()

	if successAt.IsZero() {
		t.Fatal("expected lastSuccessAt to be recorded")
	}

	fixture.FailNextRequest()
	widget.update(context.Background())

	if !widget.Stale() {
		t.Error("expected widget to be marked stale after a 503")
	}

	if widget.StaleError() == "" {
		t.Error("expected a stale error message describing the failure")
	}

	if !strings.Contains(widget.StaleError(), "503") {
		t.Errorf("stale error should mention status 503, got %q", widget.StaleError())
	}

	if len(widget.Alerts) != len(initialAlerts) {
		t.Errorf("stale update must retain the previous alerts, got %d want %d", len(widget.Alerts), len(initialAlerts))
	}

	if !widget.LastSuccessAt().Equal(successAt) {
		t.Errorf("lastSuccessAt must not change on failure: got %s want %s", widget.LastSuccessAt(), successAt)
	}

	if strings.Contains(widget.StaleError(), testAlertmanagerToken) {
		t.Error("stale error must not contain the token")
	}

	rendered := string(widget.Render())
	if !strings.Contains(rendered, "Showing stale alerts") {
		t.Error("rendered widget must contain the stale data banner")
	}

	if !strings.Contains(rendered, "503") {
		t.Error("rendered stale banner must contain the error details")
	}

	// Next successful update recovers and clears the stale banner.
	widget.update(context.Background())

	if widget.Stale() {
		t.Error("stale flag must be cleared after a successful update")
	}

	if widget.StaleError() != "" {
		t.Errorf("stale error must be cleared, got %q", widget.StaleError())
	}

	if !strings.Contains(string(widget.Render()), "Target down") {
		t.Error("recovered widget should render the fetched alerts")
	}
}

// TestAlertmanagerWidgetFirstFetchFailureShowsError verifies that when there
// is no previous result to fall back on, an API failure surfaces through the
// normal widget error path rather than rendering an empty stale list.
func TestAlertmanagerWidgetFirstFetchFailureShowsError(t *testing.T) {
	fixture := newRecordingAlertmanagerServer(t)
	widget := newInitializedAlertmanagerWidget(t, fixture.URL(), "")

	fixture.FailNextRequest()
	widget.update(context.Background())

	if widget.Error == nil {
		t.Error("expected an error when the first fetch fails")
	}

	if widget.Stale() {
		t.Error("there is no previous result, stale mode must not be used")
	}

	if widget.ContentAvailable {
		t.Error("widget should not report available content after a failed first fetch")
	}
}

// TestAlertmanagerWidgetTokenNotLogged ensures the token does not leak into
// slog output during a failed update.
func TestAlertmanagerWidgetTokenNotLogged(t *testing.T) {
	var logBuffer strings.Builder
	previousOutput := slog.Default().Handler()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuffer, nil)))
	t.Cleanup(func() {
		slog.SetDefault(slog.New(previousOutput))
	})

	fixture := newRecordingAlertmanagerServer(t)
	widget := newInitializedAlertmanagerWidget(t, fixture.URL(), testAlertmanagerToken)

	widget.update(context.Background())
	fixture.FailNextRequest()
	widget.update(context.Background())

	if strings.Contains(logBuffer.String(), testAlertmanagerToken) {
		t.Errorf("token must not appear in logs, got: %s", logBuffer.String())
	}
}

// TestAlertmanagerRenderedHTMLContents renders the full widget against the
// recorded fixtures and asserts that severity badges, relative times, safe
// links, state flags and the empty state make it into the HTML, while the
// token and javascript: links never do.
func TestAlertmanagerRenderedHTMLContents(t *testing.T) {
	fixture := newRecordingAlertmanagerServer(t)
	widget := newInitializedAlertmanagerWidget(t, fixture.URL(), testAlertmanagerToken)

	widget.update(context.Background())

	html := string(widget.Render())

	for _, want := range []string{
		"Target down",
		"alertmanager-severity-critical",
		"alertmanager-severity-warning",
		"alertmanager-severity-info",
		"alertmanager-severity-none",
		"f2d2222222222222",
		"data-dynamic-relative-time",
		"data-collapse-after",
		`rel="noopener noreferrer"`,
		"silenced",
		"inhibited",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}

	if strings.Contains(html, "javascript:alert") {
		t.Error("javascript: URL leaked into rendered HTML")
	}

	if strings.Contains(html, testAlertmanagerToken) {
		t.Error("token leaked into rendered HTML")
	}

	emptyWidget := newInitializedAlertmanagerWidget(t, fixture.URL(), "")
	emptyWidget.Limit = -1
	emptyWidget.Alerts = alertmanagerAlertList{}
	emptyWidget.ContentAvailable = true

	emptyHTML := string(emptyWidget.Render())
	if !strings.Contains(emptyHTML, "No firing alerts") {
		t.Error("expected empty-state message")
	}
}

func TestSafeAlertmanagerURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"https", "https://prometheus.example.com/graph", "https://prometheus.example.com/graph"},
		{"http", "http://localhost:9090/graph", "http://localhost:9090/graph"},
		{"javascript rejected", "javascript:alert(1)", ""},
		{"data rejected", "data:text/html,hello", ""},
		{"empty", "", ""},
		{"relative rejected", "/graph?x=1", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := safeAlertmanagerURL(tt.url); got != tt.want {
				t.Errorf("safeAlertmanagerURL(%q) = %q, want %q", tt.url, got, tt.want)
			}
		})
	}
}

func TestAlertmanagerWidgetInitializeValidation(t *testing.T) {
	tests := []struct {
		name        string
		instanceURL string
		wantErr     bool
	}{
		{"missing url", "", true},
		{"javascript scheme", "javascript:alert(1)", true},
		{"missing host", "https://", true},
		{"valid https", "https://alertmanager.example.com/", false},
		{"valid http with trailing slash", "http://localhost:9093/", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			widget := &alertmanagerWidget{InstanceURL: tt.instanceURL}
			err := widget.initialize()

			if tt.wantErr && err == nil {
				t.Error("expected an initialization error")
			}

			if !tt.wantErr && err != nil {
				t.Errorf("unexpected initialization error: %v", err)
			}

			if !tt.wantErr && strings.HasSuffix(widget.InstanceURL, "/") {
				t.Error("trailing slash should be trimmed")
			}
		})
	}
}

func TestAlertmanagerApplyLimit(t *testing.T) {
	alerts := alertmanagerAlertList{
		{Fingerprint: "a"}, {Fingerprint: "b"}, {Fingerprint: "c"},
	}

	tests := []struct {
		name  string
		limit int
		want  int
	}{
		{"truncates", 2, 2},
		{"unlimited", -1, 3},
		{"larger than list", 10, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			widget := &alertmanagerWidget{Limit: tt.limit}
			if got := widget.applyLimit(alerts); len(got) != tt.want {
				t.Errorf("applyLimit() returned %d alerts, want %d", len(got), tt.want)
			}
		})
	}
}

func newInitializedAlertmanagerWidget(t *testing.T, instanceURL, token string) *alertmanagerWidget {
	t.Helper()

	widget := &alertmanagerWidget{
		InstanceURL: instanceURL,
		Token:       token,
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("widget initialize failed: %v", err)
	}

	return widget
}
