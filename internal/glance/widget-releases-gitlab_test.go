package glance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Fake GitLab
// ---------------------------------------------------------------------------

type recordedGitLabRequest struct {
	EscapedPath     string
	Page            string
	IfNoneMatch     string
	IfModifiedSince string
	PrivateToken    string
}

type fakeGitLab struct {
	mu           sync.Mutex
	server       *httptest.Server
	projects     map[string][]gitLabRelease // decoded "namespace/project" -> releases in served order
	pageSize     int
	requireToken string // when non-empty, PRIVATE-TOKEN must match
	html401      bool   // serve an HTML error page on auth failure instead of JSON
	revision     int
	requests     []recordedGitLabRequest
}

func newFakeGitLab(t *testing.T, projects map[string][]gitLabRelease, pageSize int, requireToken string) *fakeGitLab {
	t.Helper()

	f := &fakeGitLab{
		projects:     projects,
		pageSize:     pageSize,
		requireToken: requireToken,
	}

	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)

	return f
}

func (f *fakeGitLab) url() string {
	return f.server.URL
}

func (f *fakeGitLab) recordedRequests() []recordedGitLabRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	copied := make([]recordedGitLabRequest, len(f.requests))
	copy(copied, f.requests)
	return copied
}

func (f *fakeGitLab) etagFor(project string, page int) string {
	return fmt.Sprintf(`"gitlab-%s-page-%d-rev-%d"`, project, page, f.revision)
}

func (f *fakeGitLab) bumpRevisionAndPrepend(project string, release gitLabRelease) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.revision++
	f.projects[project] = append([]gitLabRelease{release}, f.projects[project]...)
}

func (f *fakeGitLab) handle(w http.ResponseWriter, r *http.Request) {
	// Route the API releases collection. r.URL.Path is decoded, so a request
	// to /api/v4/projects/team%2Fapp/releases arrives as
	// /api/v4/projects/team/app/releases.
	const prefix = "/api/v4/projects/"

	if !strings.HasPrefix(r.URL.Path, prefix) || !strings.HasSuffix(r.URL.Path, "/releases") {
		http.NotFound(w, r)
		return
	}

	project := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, prefix), "/releases")

	f.mu.Lock()
	f.requests = append(f.requests, recordedGitLabRequest{
		EscapedPath:     r.URL.EscapedPath(),
		Page:            r.URL.Query().Get("page"),
		IfNoneMatch:     r.Header.Get("If-None-Match"),
		IfModifiedSince: r.Header.Get("If-Modified-Since"),
		PrivateToken:    r.Header.Get("PRIVATE-TOKEN"),
	})
	requireToken := f.requireToken
	html401 := f.html401
	releases := f.projects[project]
	pageSize := f.pageSize
	revision := f.revision
	f.mu.Unlock()

	if requireToken != "" && r.Header.Get("PRIVATE-TOKEN") != requireToken {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)

		if html401 {
			_, _ = io.WriteString(w, "<!doctype html><html><body><h1>401 Unauthorized</h1>"+
				"<p>Sign in to GitLab</p></body></html>")
		} else {
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "401 Unauthorized"})
		}
		return
	}

	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		if parsed, err := fmt.Sscanf(raw, "%d", &page); parsed != 1 || err != nil {
			page = 1
		}
	}

	start := (page - 1) * pageSize
	if start > len(releases) {
		start = len(releases)
	}

	end := min(start+pageSize, len(releases))
	pageReleases := releases[start:end]

	etag := fmt.Sprintf(`"gitlab-%s-page-%d-rev-%d"`, project, page, revision)

	// Conditional revalidation.
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", time.Unix(1760000000, 0).UTC().Format(http.TimeFormat))
	w.Header().Set("X-Page", fmt.Sprintf("%d", page))

	totalPages := (len(releases) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}

	w.Header().Set("X-Total-Pages", fmt.Sprintf("%d", totalPages))

	if page < totalPages {
		// Build absolute pagination URLs against the request host. httptest
		// serves plain HTTP, so the scheme is always http here.
		scheme := "http"
		next := fmt.Sprintf(
			"%s://%s/api/v4/projects/%s/releases?page=%d&per_page=%d",
			scheme, r.Host, encodeGitLabProjectPath(project), page+1, pageSize,
		)
		first := fmt.Sprintf(
			"%s://%s/api/v4/projects/%s/releases?page=1&per_page=%d",
			scheme, r.Host, encodeGitLabProjectPath(project), pageSize,
		)
		last := fmt.Sprintf(
			"%s://%s/api/v4/projects/%s/releases?page=%d&per_page=%d",
			scheme, r.Host, encodeGitLabProjectPath(project), totalPages, pageSize,
		)
		w.Header().Set("Link",
			"<"+next+">; rel=\"next\", <"+first+">; rel=\"first\", <"+last+">; rel=\"last\"")
		w.Header().Set("X-Next-Page", fmt.Sprintf("%d", page+1))
	} else {
		w.Header().Set("X-Next-Page", "")
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(pageReleases)
}

// directTestClient is an HTTP client that bypasses ambient proxy settings;
// the fake servers live on loopback and must be reached directly.
func directTestClient(checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: checkRedirect,
	}
}

func testGitLabRequest(baseURL, project, token string, includePreleases bool) *releaseRequest {
	request := &releaseRequest{
		source:           releaseSourceGitlab,
		Repository:       project,
		GitLabBaseURL:    baseURL,
		IncludePreleases: includePreleases,
	}

	if token != "" {
		tokenCopy := token
		request.token = &tokenCopy
	}

	return request
}

// swapDefaultGitLabFetcher temporarily replaces the package-level fetcher used
// by fetchLatestGitLabRelease.
func swapDefaultGitLabFetcher(t *testing.T, fetcher *gitLabReleaseFetcher) {
	t.Helper()

	original := defaultGitLabReleaseFetcher
	defaultGitLabReleaseFetcher = fetcher
	t.Cleanup(func() {
		defaultGitLabReleaseFetcher = original
	})
}

func glRelease(tag, releasedAt string) gitLabRelease {
	return gitLabRelease{TagName: tag, ReleasedAt: releasedAt}
}

// ---------------------------------------------------------------------------
// Config / encoding / prerelease unit tests
// ---------------------------------------------------------------------------

func TestNormalizeGitLabBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"empty defaults to gitlab.com", "", defaultGitLabBaseURL, false},
		{"public instance", "https://gitlab.com", "https://gitlab.com", false},
		{"trailing slash trimmed", "https://gitlab.example.com/", "https://gitlab.example.com", false},
		{"trailing api v4 stripped", "https://gitlab.example.com/api/v4", "https://gitlab.example.com", false},
		{"trailing api v4 with slash", "https://gitlab.example.com/api/v4/", "https://gitlab.example.com", false},
		{"loopback fake server", "http://127.0.0.1:18080", "http://127.0.0.1:18080", false},
		{"reverse proxy path prefix kept", "https://gitlab.example.com/gitlab", "https://gitlab.example.com/gitlab", false},
		{"userinfo stripped", "https://operator:secret@gitlab.example.com", "https://gitlab.example.com", false},
		{"missing scheme rejected", "gitlab.example.com", "", true},
		{"unsupported scheme rejected", "ftp://gitlab.example.com", "", true},
		{"missing host rejected", "http://", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeGitLabBaseURL(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("normalizeGitLabBaseURL(%q) expected error, got %q", tt.raw, got)
				}
				return
			}

			if err != nil {
				t.Fatalf("normalizeGitLabBaseURL(%q) unexpected error: %v", tt.raw, err)
			}

			if got != tt.want {
				t.Errorf("normalizeGitLabBaseURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestEncodeGitLabProjectPath(t *testing.T) {
	tests := map[string]string{
		"team/app":          "team%2Fapp",
		"group/sub/project": "group%2Fsub%2Fproject",
		" team/app/ ":       "team%2Fapp",
		"inkscape/inkscape": "inkscape%2Finkscape",
		"simple":            "simple",
	}

	for input, want := range tests {
		if got := encodeGitLabProjectPath(input); got != want {
			t.Errorf("encodeGitLabProjectPath(%q) = %q, want %q", input, got, want)
		}
	}

	// The encoded path must be usable as a single URL path segment and the
	// raw slash must not appear in the escaped segment.
	endpoint := gitLabReleasesEndpoint("https://gitlab.example.com", "group/sub/project", 1)
	if !strings.Contains(endpoint, "/projects/group%2Fsub%2Fproject/releases") {
		t.Errorf("endpoint %q does not contain correctly encoded nested project path", endpoint)
	}
}

func TestIsGitLabPrereleaseTag(t *testing.T) {
	prereleases := []string{
		"v2.0.0-rc.1", "2.0.0-rc1", "v3.1.0-beta2", "v1.0.0-alpha",
		"v1.0.0-preview", "v1.2.0-dev", "v9.0.0-snapshot", "v1.0.0-nightly",
		"v1.0.0-rc", "release-2.0.0-beta.3",
	}

	stables := []string{
		"v1.2.3", "1.23.2", "v1.0.0-stable", "v1.2.3-lts",
		"v1.2.3-release", "v1.2.3-final", "nginx-1.25.3", "v1.0.0-macos",
	}

	for _, tag := range prereleases {
		if !isGitLabPrereleaseTag(tag) {
			t.Errorf("expected %q to be detected as prerelease", tag)
		}
	}

	for _, tag := range stables {
		if isGitLabPrereleaseTag(tag) {
			t.Errorf("expected %q to be treated as stable", tag)
		}
	}
}

func TestRedactSecretInError(t *testing.T) {
	secret := "super-secret-token-value"
	err := fmt.Errorf("request failed: url=https://x response: token was %s in body", secret)

	redacted := redactSecretInError(err, &secret)
	if strings.Contains(redacted.Error(), secret) {
		t.Fatalf("redacted error still contains secret: %s", redacted.Error())
	}

	if redactSecretInError(err, nil) != err {
		t.Error("nil token should return the original error")
	}
}

// ---------------------------------------------------------------------------
// Pagination + prerelease filtering against a two-page fake GitLab
// ---------------------------------------------------------------------------

func TestGitLabTwoPagePaginationAndPrereleaseFilter(t *testing.T) {
	projects := map[string][]gitLabRelease{
		"team/app": {
			glRelease("v2.0.0-rc.1", "2026-11-20T10:00:00Z"), // newest, prerelease
			glRelease("v1.9.0", "2026-10-01T10:00:00Z"),      // newest stable on page 1
			glRelease("v1.8.0", "2026-09-01T10:00:00Z"),      // page 2
			glRelease("v1.0.0", "2026-01-15T10:00:00Z"),      // page 2, same tag as another project
		},
	}

	fake := newFakeGitLab(t, projects, 2, "tok-app")
	fetcher := newGitLabReleaseFetcher(directTestClient(nil), time.Hour)

	// Default: prereleases filtered out; pagination walks both pages.
	req := testGitLabRequest(fake.url(), "team/app", "tok-app", false)
	release, err := fetcher.fetchLatest(req)
	if err != nil {
		t.Fatalf("fetchLatest returned unexpected error: %v", err)
	}

	if release.Version != "v1.9.0" {
		t.Errorf("Version = %q, want v1.9.0 (newest stable across both pages)", release.Version)
	}

	if release.Name != "team/app" {
		t.Errorf("Name = %q, want team/app", release.Name)
	}

	wantURL := fake.url() + "/team/app/-/releases/v1.9.0"
	if release.NotesUrl != wantURL {
		t.Errorf("NotesUrl = %q, want %q", release.NotesUrl, wantURL)
	}

	if release.Source != releaseSourceGitlab {
		t.Errorf("Source = %q, want gitlab", release.Source)
	}

	wantTime, _ := time.Parse(time.RFC3339, "2026-10-01T10:00:00Z")
	if !release.TimeReleased.Equal(wantTime) {
		t.Errorf("TimeReleased = %v, want %v", release.TimeReleased, wantTime)
	}

	requests := fake.recordedRequests()
	if len(requests) != 2 {
		t.Fatalf("expected 2 page requests (two pages), got %d: %+v", len(requests), requests)
	}

	var sawPage1, sawPage2, encodedPath bool
	for _, recorded := range requests {
		if !strings.Contains(recorded.EscapedPath, "/projects/team%2Fapp/releases") {
			t.Errorf("request path %q does not encode the slash project path", recorded.EscapedPath)
		}
		if recorded.PrivateToken != "tok-app" {
			t.Errorf("PRIVATE-TOKEN = %q, want tok-app", recorded.PrivateToken)
		}
		switch recorded.Page {
		case "", "1":
			sawPage1 = true
		case "2":
			sawPage2 = true
		}
	}

	encodedPath = strings.Contains(requests[0].EscapedPath, "team%2Fapp")
	if !sawPage1 || !sawPage2 || !encodedPath {
		t.Errorf("pagination/encoding not observed: page1=%v page2=%v encoded=%v requests=%+v",
			sawPage1, sawPage2, encodedPath, requests)
	}

	// With include-prereleases the same cached aggregation yields the rc tag.
	reqPre := testGitLabRequest(fake.url(), "team/app", "tok-app", true)
	preRelease, err := fetcher.fetchLatest(reqPre)
	if err != nil {
		t.Fatalf("fetchLatest(include-prereleases) error: %v", err)
	}

	if preRelease.Version != "v2.0.0-rc.1" {
		t.Errorf("prerelease Version = %q, want v2.0.0-rc.1", preRelease.Version)
	}

	// Fresh cache entry must not trigger additional HTTP requests.
	if got := len(fake.recordedRequests()); got != 2 {
		t.Errorf("fresh cache should serve without requests, total requests = %d, want 2", got)
	}
}

// ---------------------------------------------------------------------------
// Same tag name on different projects must stay distinct cards/links
// ---------------------------------------------------------------------------

func TestGitLabSameTagNameDifferentProjects(t *testing.T) {
	sharedTag := glRelease("v1.0.0", "2026-06-01T10:00:00Z")

	projects := map[string][]gitLabRelease{
		"team/app": {
			sharedTag,
			glRelease("v0.9.0", "2026-05-01T10:00:00Z"),
			glRelease("v0.8.0", "2026-04-01T10:00:00Z"),
			glRelease("v0.7.0", "2026-03-01T10:00:00Z"),
		},
		"team/web": {
			glRelease("v1.0.0", "2026-06-02T10:00:00Z"), // same tag name, one day newer
			glRelease("v0.9.0", "2026-05-02T10:00:00Z"),
			glRelease("v0.8.0", "2026-04-02T10:00:00Z"),
			glRelease("v0.7.0", "2026-03-02T10:00:00Z"),
		},
	}

	fake := newFakeGitLab(t, projects, 2, "")
	fetcher := newGitLabReleaseFetcher(directTestClient(nil), time.Hour)
	swapDefaultGitLabFetcher(t, fetcher)

	requests := []*releaseRequest{
		testGitLabRequest(fake.url(), "team/app", "", false),
		testGitLabRequest(fake.url(), "team/web", "", false),
	}

	releases, err := fetchLatestReleases(requests)
	if err != nil {
		t.Fatalf("fetchLatestReleases error: %v", err)
	}

	if len(releases) != 2 {
		t.Fatalf("expected 2 releases (one per project), got %d", len(releases))
	}

	// sortByNewest is the same ordering used by the existing Release cards:
	// team/web (2026-06-02) before team/app (2026-06-01).
	if releases[0].Name != "team/web" || releases[1].Name != "team/app" {
		t.Errorf("unexpected order: %s then %s", releases[0].Name, releases[1].Name)
	}

	for _, release := range releases {
		if release.Version != "v1.0.0" {
			t.Errorf("project %s Version = %q, want shared v1.0.0", release.Name, release.Version)
		}
	}

	wantLinks := map[string]string{
		"team/app": fake.url() + "/team/app/-/releases/v1.0.0",
		"team/web": fake.url() + "/team/web/-/releases/v1.0.0",
	}

	for _, release := range releases {
		if release.NotesUrl != wantLinks[release.Name] {
			t.Errorf("project %s NotesUrl = %q, want %q", release.Name, release.NotesUrl, wantLinks[release.Name])
		}
	}

	// The cache must keep separate entries per project despite the shared tag.
	if entry := fetcher.cache.get(gitLabCacheKey(fake.url(), "team/app")); entry == nil {
		t.Error("missing cache entry for team/app")
	}
	if entry := fetcher.cache.get(gitLabCacheKey(fake.url(), "team/web")); entry == nil {
		t.Error("missing cache entry for team/web")
	}
}

// ---------------------------------------------------------------------------
// Expired cache -> conditional request -> 304 reuse -> changed 200 refresh
// ---------------------------------------------------------------------------

type mutableClock struct {
	now time.Time
}

func TestGitLabExpiredCacheConditionalRequests(t *testing.T) {
	projects := map[string][]gitLabRelease{
		"team/cache": {
			glRelease("v1.9.0", "2026-10-01T10:00:00Z"),
			glRelease("v1.8.0", "2026-09-01T10:00:00Z"),
			glRelease("v1.7.0", "2026-08-01T10:00:00Z"),
			glRelease("v1.6.0", "2026-07-01T10:00:00Z"),
		},
	}

	fake := newFakeGitLab(t, projects, 2, "tok-cache")

	clock := &mutableClock{now: time.Unix(1760000000, 0).UTC()}
	fetcher := newGitLabReleaseFetcher(directTestClient(nil), time.Minute)
	fetcher.cache.now = func() time.Time { return clock.now }

	req := testGitLabRequest(fake.url(), "team/cache", "tok-cache", false)

	// First fetch: full pagination, validators stored.
	first, err := fetcher.fetchLatest(req)
	if err != nil {
		t.Fatalf("first fetch error: %v", err)
	}

	if first.Version != "v1.9.0" {
		t.Fatalf("first Version = %q, want v1.9.0", first.Version)
	}

	firstRequests := fake.recordedRequests()
	if len(firstRequests) != 2 {
		t.Fatalf("first fetch expected 2 page requests, got %d", len(firstRequests))
	}

	cached := fetcher.cache.get(gitLabCacheKey(fake.url(), "team/cache"))
	if cached == nil || cached.etag == "" {
		t.Fatal("cache entry missing ETag validator after first fetch")
	}

	// Second fetch while the cache is fresh: no HTTP at all.
	clock.now = clock.now.Add(30 * time.Second)
	if _, err := fetcher.fetchLatest(req); err != nil {
		t.Fatalf("fresh cached fetch error: %v", err)
	}

	if got := len(fake.recordedRequests()); got != 2 {
		t.Fatalf("fresh cache must not issue requests, total = %d want 2", got)
	}

	// Advance past the TTL: the next fetch must send a conditional header.
	clock.now = clock.now.Add(2 * time.Minute)

	third, err := fetcher.fetchLatest(req)
	if err != nil {
		t.Fatalf("conditional 304 fetch error: %v", err)
	}

	if third.Version != "v1.9.0" {
		t.Errorf("after 304 Version = %q, want cached v1.9.0", third.Version)
	}

	afterRevalidation := fake.recordedRequests()
	if len(afterRevalidation) != 3 {
		t.Fatalf("expired cache should issue exactly one conditional page-1 request on 304, got %d requests",
			len(afterRevalidation)-2)
	}

	conditionalRequest := afterRevalidation[2]
	if conditionalRequest.IfNoneMatch != cached.etag {
		t.Errorf("If-None-Match = %q, want stored ETag %q", conditionalRequest.IfNoneMatch, cached.etag)
	}

	// The 304 must not have triggered page 2.
	if conditionalRequest.Page != "" && conditionalRequest.Page != "1" {
		t.Errorf("conditional request should target page 1, got page=%q", conditionalRequest.Page)
	}

	// Server side publishes a new release and new ETags: conditional request
	// now gets 200 and the widget picks up the new version.
	fake.bumpRevisionAndPrepend("team/cache", glRelease("v2.0.0", "2026-12-01T10:00:00Z"))
	clock.now = clock.now.Add(2 * time.Minute)

	fourth, err := fetcher.fetchLatest(req)
	if err != nil {
		t.Fatalf("refresh fetch error: %v", err)
	}

	if fourth.Version != "v2.0.0" {
		t.Errorf("after content change Version = %q, want v2.0.0", fourth.Version)
	}

	lastRequests := fake.recordedRequests()
	var sawConditionalOnRefresh bool
	for _, recorded := range lastRequests[3:] {
		if recorded.IfNoneMatch != "" {
			sawConditionalOnRefresh = true
		}
	}

	if !sawConditionalOnRefresh {
		t.Error("refresh after expiry should carry If-None-Match")
	}
}

// ---------------------------------------------------------------------------
// Auth failures must surface as errors, never as an empty "no releases" list
// ---------------------------------------------------------------------------

func TestGitLabUnauthorizedIsErrorNotEmpty(t *testing.T) {
	projects := map[string][]gitLabRelease{
		"team/private": {glRelease("v1.0.0", "2026-01-01T00:00:00Z")},
	}

	t.Run("wrong token returns 401 and redacts token", func(t *testing.T) {
		fake := newFakeGitLab(t, projects, 2, "correct-token")
		fake.html401 = true

		swapDefaultGitLabFetcher(t, newGitLabReleaseFetcher(directTestClient(nil), time.Hour))

		secret := "wrong-secret-token-value"
		req := testGitLabRequest(fake.url(), "team/private", secret, false)

		_, err := fetchLatestGitLabRelease(req)
		if err == nil {
			t.Fatal("expected error for 401, got nil (error page must not be parsed as empty releases)")
		}

		if !strings.Contains(err.Error(), "401") {
			t.Errorf("error %q should mention status 401", err.Error())
		}

		if strings.Contains(err.Error(), secret) {
			t.Errorf("error message leaks the token: %s", err.Error())
		}

		// Through the aggregate path every request failing yields errNoContent,
		// which makes the widget render its ERROR state rather than an empty list.
		_, aggErr := fetchLatestReleases([]*releaseRequest{req})
		if !errors.Is(aggErr, errNoContent) {
			t.Errorf("fetchLatestReleases error = %v, want errNoContent", aggErr)
		}
	})

	t.Run("no token against private instance returns 401", func(t *testing.T) {
		fake := newFakeGitLab(t, projects, 2, "required-token")

		swapDefaultGitLabFetcher(t, newGitLabReleaseFetcher(directTestClient(nil), time.Hour))

		req := testGitLabRequest(fake.url(), "team/private", "", false)

		_, err := fetchLatestGitLabRelease(req)
		if err == nil {
			t.Fatal("expected error when no token is configured for a private project")
		}

		if !strings.Contains(err.Error(), "401") {
			t.Errorf("error %q should mention 401", err.Error())
		}

		recorded := fake.recordedRequests()
		if len(recorded) != 1 {
			t.Fatalf("expected one request, got %d", len(recorded))
		}

		if recorded[0].PrivateToken != "" {
			t.Errorf("request without token must not carry PRIVATE-TOKEN, got %q", recorded[0].PrivateToken)
		}
	})
}

// ---------------------------------------------------------------------------
// Token secrecy through the full widget + rendered HTML + logs
// ---------------------------------------------------------------------------

func TestReleasesWidgetGitLabEndToEndTokenSecrecy(t *testing.T) {
	const secret = "glpat-fake-secret-0123456789abcdef"

	projects := map[string][]gitLabRelease{
		"team/app": {
			glRelease("v1.9.0", "2026-10-01T10:00:00Z"),
			glRelease("v1.8.0", "2026-09-01T10:00:00Z"),
			glRelease("v1.7.0", "2026-08-01T10:00:00Z"),
			glRelease("v1.6.0", "2026-07-01T10:00:00Z"),
		},
	}

	fake := newFakeGitLab(t, projects, 2, secret)
	swapDefaultGitLabFetcher(t, newGitLabReleaseFetcher(directTestClient(nil), time.Hour))

	configYAML := fmt.Sprintf(`
type: releases
gitlab-url: %s
gitlab-token: %s
show-source-icon: true
limit: 5
repositories:
  - gitlab:team/app
`, fake.url(), secret)

	var widget releasesWidget
	if err := yaml.Unmarshal([]byte(configYAML), &widget); err != nil {
		t.Fatalf("yaml unmarshal: %v", err)
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	if widget.gitLabBase != fake.url() {
		t.Errorf("normalized base = %q, want %q", widget.gitLabBase, fake.url())
	}

	if len(widget.Repositories) != 1 || widget.Repositories[0].GitLabBaseURL != fake.url() {
		t.Fatalf("repository base not wired: %+v", widget.Repositories)
	}

	if widget.Repositories[0].token == nil || *widget.Repositories[0].token != secret {
		t.Fatal("widget token was not wired to the GitLab request")
	}

	widget.setProviders(&widgetProviders{
		assetResolver: func(path string) string { return "/assets/" + path },
	})

	var logBuffer bytes.Buffer
	oldDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuffer, nil)))
	t.Cleanup(func() { slog.SetDefault(oldDefault) })

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("widget update error: %v", widget.Error)
	}

	if len(widget.Releases) != 1 {
		t.Fatalf("expected 1 release card, got %d", len(widget.Releases))
	}

	if widget.Releases[0].Version != "v1.9.0" {
		t.Errorf("card Version = %q, want v1.9.0", widget.Releases[0].Version)
	}

	rendered := string(widget.Render())

	if strings.Contains(rendered, secret) {
		t.Error("token leaked into rendered HTML")
	}

	if strings.Contains(rendered, "PRIVATE-TOKEN") {
		t.Error("header name leaked into rendered HTML")
	}

	expectedHref := fake.url() + "/team/app/-/releases/v1.9.0"
	if !strings.Contains(rendered, `href="`+expectedHref+`"`) {
		t.Errorf("rendered HTML does not contain expected card link %q", expectedHref)
	}

	hrefPattern := regexp.MustCompile(`href="([^"]*)"`)
	for _, match := range hrefPattern.FindAllStringSubmatch(rendered, -1) {
		href := match[1]
		if strings.Contains(href, secret) {
			t.Errorf("token leaked into a link href: %s", href)
		}
	}

	if strings.Contains(logBuffer.String(), secret) {
		t.Error("token leaked into slog output")
	}

	// The request must actually carry the token as a header (server-side only).
	requests := fake.recordedRequests()
	if len(requests) == 0 || requests[0].PrivateToken != secret {
		t.Errorf("expected authenticated request with PRIVATE-TOKEN, got %+v", requests)
	}
}

func TestReleasesWidgetGitLab401RendersErrorAndKeepsTokenOutOfLogs(t *testing.T) {
	const secret = "glpat-secret-for-401-test"

	projects := map[string][]gitLabRelease{
		"team/private": {glRelease("v1.0.0", "2026-01-01T00:00:00Z")},
	}

	fake := newFakeGitLab(t, projects, 2, "the-real-expected-token")
	fake.html401 = false
	swapDefaultGitLabFetcher(t, newGitLabReleaseFetcher(directTestClient(nil), time.Hour))

	configYAML := fmt.Sprintf(`
type: releases
gitlab-url: %s
gitlab-token: %s
repositories:
  - gitlab:team/private
`, fake.url(), secret)

	var widget releasesWidget
	if err := yaml.Unmarshal([]byte(configYAML), &widget); err != nil {
		t.Fatalf("yaml unmarshal: %v", err)
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	widget.setProviders(&widgetProviders{
		assetResolver: func(path string) string { return "/assets/" + path },
	})

	var logBuffer bytes.Buffer
	oldDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuffer, nil)))
	t.Cleanup(func() { slog.SetDefault(oldDefault) })

	widget.update(context.Background())

	if widget.Error == nil {
		t.Fatal("expected widget error on 401, got nil (error page treated as no releases?)")
	}

	rendered := string(widget.Render())
	if !strings.Contains(rendered, "ERROR") {
		t.Errorf("expected ERROR block in rendered widget, got: %s", rendered)
	}

	if strings.Contains(rendered, secret) {
		t.Error("token leaked into error HTML")
	}

	logs := logBuffer.String()
	if strings.Contains(logs, secret) {
		t.Error("token leaked into logs")
	}

	if !strings.Contains(logs, "401") {
		t.Errorf("logs should record the 401 failure, got: %s", logs)
	}
}

func TestReleasesWidgetInvalidGitLabURLFailsInitialize(t *testing.T) {
	widget := releasesWidget{
		GitLabURL: "not-a-valid-base",
		Repositories: []*releaseRequest{
			{source: releaseSourceGitlab, Repository: "team/app"},
		},
	}

	if err := widget.initialize(); err == nil {
		t.Fatal("expected initialize to reject an invalid gitlab-url")
	}
}

func TestReleasesWidgetGitLabBaseURLAlias(t *testing.T) {
	widget := releasesWidget{
		GitLabBaseURL: "https://gitlab.alias.example.com/",
		Repositories: []*releaseRequest{
			{source: releaseSourceGitlab, Repository: "team/app"},
		},
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initialize with gitlab-base-url alias: %v", err)
	}

	if widget.gitLabBase != "https://gitlab.alias.example.com" {
		t.Errorf("gitLabBase = %q", widget.gitLabBase)
	}

	if widget.Repositories[0].GitLabBaseURL != "https://gitlab.alias.example.com" {
		t.Errorf("request base = %q", widget.Repositories[0].GitLabBaseURL)
	}
}

// ---------------------------------------------------------------------------
// Redirects must not carry the token to another host
// ---------------------------------------------------------------------------

func TestGitLabRedirectDoesNotForwardToken(t *testing.T) {
	var targetMu sync.Mutex
	targetGotToken := false
	targetPath := ""

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetMu.Lock()
		targetGotToken = r.Header.Get("PRIVATE-TOKEN") != ""
		targetPath = r.URL.EscapedPath()
		targetMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]gitLabRelease{
			glRelease("v1.0.0", "2026-01-01T00:00:00Z"),
		})
	}))
	defer target.Close()

	var redirectGotToken bool
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectGotToken = r.Header.Get("PRIVATE-TOKEN") == "redirect-secret"
		// Preserve the percent-encoded project segment in the Location, as a
		// real GitLab redirect would.
		http.Redirect(w, r, target.URL+r.URL.EscapedPath(), http.StatusFound)
	}))
	defer redirect.Close()

	client := directTestClient(gitLabCheckRedirect)
	fetcher := newGitLabReleaseFetcher(client, time.Hour)

	req := testGitLabRequest(redirect.URL, "team/app", "redirect-secret", false)
	release, err := fetcher.fetchLatest(req)
	if err != nil {
		t.Fatalf("fetch through redirect error: %v", err)
	}

	if release.Version != "v1.0.0" {
		t.Errorf("Version = %q, want v1.0.0 from redirect target", release.Version)
	}

	if !redirectGotToken {
		t.Error("the original trusted base should receive the PRIVATE-TOKEN")
	}

	targetMu.Lock()
	defer targetMu.Unlock()

	if targetGotToken {
		t.Error("PRIVATE-TOKEN was forwarded to the redirect target; token must stay on the trusted base")
	}

	if !strings.Contains(targetPath, "team%2Fapp") {
		t.Errorf("redirect target path %q lost encoded project path", targetPath)
	}

	if strings.Contains(release.NotesUrl, "redirect-secret") {
		t.Errorf("card link contains token: %s", release.NotesUrl)
	}
}

// ---------------------------------------------------------------------------
// Selection edge cases
// ---------------------------------------------------------------------------

func TestSelectLatestGitLabReleaseDedupAndEmpty(t *testing.T) {
	request := testGitLabRequest("https://gitlab.example.com", "team/app", "", false)

	// Same tag repeated across pages is deduped; newest stable wins.
	releases := []gitLabRelease{
		glRelease("v1.9.0", "2026-10-01T10:00:00Z"),
		glRelease("v1.9.0", "2026-10-01T10:00:00Z"),
		glRelease("v1.8.0", "2026-09-01T10:00:00Z"),
	}

	release, err := selectLatestGitLabRelease(releases, request, "https://gitlab.example.com", "team/app")
	if err != nil {
		t.Fatalf("select with duplicate tags error: %v", err)
	}

	if release.Version != "v1.9.0" {
		t.Errorf("Version = %q, want v1.9.0", release.Version)
	}

	// Only prereleases and default filtering -> descriptive error, not empty.
	prereleases := []gitLabRelease{
		glRelease("v2.0.0-rc.1", "2026-11-01T10:00:00Z"),
		glRelease("v2.0.0-beta.2", "2026-10-01T10:00:00Z"),
	}

	if _, err := selectLatestGitLabRelease(prereleases, request, "https://gitlab.example.com", "team/app"); err == nil {
		t.Error("expected error when all releases are prereleases and filtering is enabled")
	}

	// Explicit include-prereleases picks the newest prerelease.
	requestInclude := testGitLabRequest("https://gitlab.example.com", "team/app", "", true)
	release, err = selectLatestGitLabRelease(prereleases, requestInclude, "https://gitlab.example.com", "team/app")
	if err != nil {
		t.Fatalf("select with include-prereleases error: %v", err)
	}

	if release.Version != "v2.0.0-rc.1" {
		t.Errorf("Version = %q, want v2.0.0-rc.1", release.Version)
	}

	// Completely empty list -> no-releases error.
	if _, err := selectLatestGitLabRelease(nil, request, "https://gitlab.example.com", "team/app"); err == nil {
		t.Error("expected error for empty release list")
	}
}
