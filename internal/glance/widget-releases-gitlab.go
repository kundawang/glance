package glance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// defaultGitLabBaseURL is the public GitLab instance used when the releases
// widget does not configure a trusted self-hosted `gitlab-url`.
const defaultGitLabBaseURL = "https://gitlab.com"

const (
	gitLabAPIPathSegment      = "api/v4"
	gitLabReleasesPerPage     = 20
	gitLabMaxPages            = 20
	gitLabMaxResponseBody     = 16 << 20 // 16 MiB
	gitLabConditionalCacheTTL = 30 * time.Minute
)

// gitLabRelease is the subset of a GitLab Releases API object that the widget
// needs. GitLab does not have a native prerelease flag, so prereleases are
// detected from the tag name (see isGitLabPrereleaseTag). The optional
// `prerelease` field is accepted for fake/mocked servers that model it.
type gitLabRelease struct {
	TagName    string `json:"tag_name"`
	Name       string `json:"name"`
	ReleasedAt string `json:"released_at"`
	CreatedAt  string `json:"created_at"`
	Prerelease bool   `json:"prerelease"`
	Links      struct {
		Self string `json:"self"`
	} `json:"_links"`
}

// gitLabReleaseCacheEntry stores the aggregated releases of one project and
// the validators of the first list response, which are used for conditional
// revalidation once the entry has expired.
type gitLabReleaseCacheEntry struct {
	releases     []gitLabRelease
	etag         string
	lastModified string
	expiresAt    time.Time
}

type gitLabReleaseCache struct {
	mu      sync.Mutex
	entries map[string]*gitLabReleaseCacheEntry
	ttl     time.Duration
	now     func() time.Time
}

func newGitLabReleaseCache(ttl time.Duration) *gitLabReleaseCache {
	return &gitLabReleaseCache{
		entries: make(map[string]*gitLabReleaseCacheEntry),
		ttl:     ttl,
		now:     time.Now,
	}
}

func gitLabCacheKey(baseURL, project string) string {
	return baseURL + "\x00" + project
}

// get returns the entry even if it has expired; callers decide whether the
// stored validators should be used for a conditional request.
func (c *gitLabReleaseCache) get(key string) *gitLabReleaseCacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[key]
}

func (c *gitLabReleaseCache) isFresh(entry *gitLabReleaseCacheEntry) bool {
	return entry != nil && c.now().Before(entry.expiresAt)
}

func (c *gitLabReleaseCache) put(key string, releases []gitLabRelease, etag, lastModified string) *gitLabReleaseCacheEntry {
	now := c.now()
	entry := &gitLabReleaseCacheEntry{
		releases:     releases,
		etag:         etag,
		lastModified: lastModified,
		expiresAt:    now.Add(c.ttl),
	}

	c.mu.Lock()
	c.entries[key] = entry
	c.mu.Unlock()

	return entry
}

// gitLabReleaseFetcher reads releases from exactly one trusted GitLab base.
// A fetcher is safe for concurrent use (the worker pool calls it in parallel).
type gitLabReleaseFetcher struct {
	client requestDoer
	cache  *gitLabReleaseCache
}

func newGitLabReleaseFetcher(client requestDoer, ttl time.Duration) *gitLabReleaseFetcher {
	return &gitLabReleaseFetcher{
		client: client,
		cache:  newGitLabReleaseCache(ttl),
	}
}

// defaultGitLabReleaseFetcher backs the package-level
// fetchLatestGitLabRelease task. Tests may swap it for a fetcher pointed at a
// fake server with a controllable cache clock.
var defaultGitLabReleaseFetcher = newGitLabReleaseFetcher(newGitLabHTTPClient(), gitLabConditionalCacheTTL)

// newGitLabHTTPClient builds the client used for GitLab requests. It is
// proxy-aware like defaultHTTPClient but strips the private token when
// following redirects so the server token can never be sent to a redirect
// target (or otherwise travel beyond the configured trusted base).
func newGitLabHTTPClient() *http.Client {
	return &http.Client{
		Timeout: defaultClientTimeout,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 10,
			Proxy:               http.ProxyFromEnvironment,
		},
		CheckRedirect: gitLabCheckRedirect,
	}
}

func gitLabCheckRedirect(req *http.Request, via []*http.Request) error {
	// PRIVATE-TOKEN is scoped to the originally configured trusted base.
	req.Header.Del("PRIVATE-TOKEN")

	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}

	return nil
}

// firstNonEmptyString returns the first non-empty (after trimming) value.
func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return ""
}

// normalizeGitLabBaseURL validates the operator-configured trusted GitLab
// base. An empty value means the public gitlab.com. A trailing "/api/v4" is
// accepted (and removed) so the value is always the instance root. Any
// userinfo (e.g. a token embedded in the URL) is stripped so it can never end
// up in request URLs, errors or rendered links.
func normalizeGitLabBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultGitLabBaseURL, nil
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid gitlab-url %q: %w", raw, err)
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("gitlab-url %q must start with http:// or https://", raw)
	}

	if parsed.Host == "" {
		return "", fmt.Errorf("gitlab-url %q must include a host", raw)
	}

	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Path = strings.TrimSuffix(strings.TrimRight(parsed.Path, "/"), gitLabAPIPathSegment)

	normalized := strings.TrimRight(parsed.String(), "/")
	if normalized == "" {
		return "", fmt.Errorf("gitlab-url %q is invalid", raw)
	}

	return normalized, nil
}

// encodeGitLabProjectPath encodes a namespace/project path for use as a single
// path segment in the GitLab API. Slashes (including nested subgroups) must be
// percent-encoded as %2F; url.PathEscape does exactly that while leaving the
// rest of the path safe.
func encodeGitLabProjectPath(project string) string {
	project = strings.TrimSpace(project)
	project = strings.Trim(project, "/")

	return url.PathEscape(project)
}

// gitLabReleasesEndpoint builds the paginated releases list URL. The project
// path is encoded as one API path segment; the optional base path prefix of a
// self-hosted (possibly reverse-proxied) instance is preserved. The URL is
// assembled as a string so the already-encoded project segment is not escaped
// a second time by url.URL.String.
func gitLabReleasesEndpoint(baseURL, project string, page int) string {
	query := url.Values{}
	query.Set("per_page", strconv.Itoa(gitLabReleasesPerPage))
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}

	return strings.TrimRight(baseURL, "/") +
		"/" + gitLabAPIPathSegment +
		"/projects/" + encodeGitLabProjectPath(project) +
		"/releases?" + query.Encode()
}

// gitLabReleaseWebURL builds the human-facing release page on the trusted
// instance. Unlike the API endpoint, the namespace slashes are real path
// separators here (e.g. https://gitlab.example.com/team/app/-/releases/v1.2.3).
// It never contains the server token.
func gitLabReleaseWebURL(baseURL, project, tag string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.Trim(project, "/") + "/-/releases/" + tag
}

var gitLabPrereleaseKeywordPattern = regexp.MustCompile(
	`(?i)(?:^|[-.])(?:alpha|beta|rc|cr|pre|preview|dev|devel|development|snapshot|nightly|canary|milestone|ea|experimental|unstable|wip|test)(?:[0-9._-]|$)`,
)

// isGitLabPrereleaseTag reports whether a Git tag looks like a prerelease
// (e.g. v2.0.0-rc.1, 1.0.0-beta2, v3.1-alpha). Stable suffixes such as
// -stable, -lts or -release are intentionally not matched.
func isGitLabPrereleaseTag(tag string) bool {
	return gitLabPrereleaseKeywordPattern.MatchString(strings.TrimSpace(tag))
}

func gitLabReleaseIsPrerelease(release gitLabRelease, tag string) bool {
	return release.Prerelease || isGitLabPrereleaseTag(tag)
}

// gitLabAPIError carries a safe-to-log description of a failed GitLab request.
// It never includes request headers (and therefore never the token).
type gitLabAPIError struct {
	StatusCode  int
	URL         string
	BodySnippet string
	Hint        string
}

func newGitLabAPIError(statusCode int, requestURL string, body []byte) *gitLabAPIError {
	snippet, _ := limitStringLength(strings.TrimSpace(string(body)), 256)

	err := &gitLabAPIError{
		StatusCode:  statusCode,
		URL:         requestURL,
		BodySnippet: snippet,
	}

	switch statusCode {
	case http.StatusUnauthorized:
		err.Hint = "GitLab returned 401 Unauthorized: configure a valid 'gitlab-token' (or make the project public on this trusted instance)"
	case http.StatusForbidden:
		err.Hint = "GitLab returned 403 Forbidden: the configured 'gitlab-token' may not have access to this project"
	case http.StatusNotFound:
		err.Hint = "GitLab returned 404 Not Found: check the project path (including the full namespace) and the token's access"
	}

	return err
}

func (e *gitLabAPIError) Error() string {
	var builder strings.Builder

	fmt.Fprintf(&builder, "GitLab releases request failed: unexpected status code %d from %s", e.StatusCode, e.URL)

	if e.Hint != "" {
		builder.WriteString(": ")
		builder.WriteString(e.Hint)
	}

	if e.BodySnippet != "" {
		fmt.Fprintf(&builder, ", response: %s", e.BodySnippet)
	}

	return builder.String()
}

// redactSecretInError defensively removes the token from any error text before
// it reaches slog or the widget error display. The token is only sent as a
// header, but a proxy or server could theoretically echo it in a response body.
func redactSecretInError(err error, secret *string) error {
	if err == nil || secret == nil || *secret == "" {
		return err
	}

	message := err.Error()
	if strings.Contains(message, *secret) {
		return errors.New(strings.ReplaceAll(message, *secret, "[REDACTED_TOKEN]"))
	}

	return err
}

func (f *gitLabReleaseFetcher) fetchLatest(request *releaseRequest) (*appRelease, error) {
	baseURL, err := normalizeGitLabBaseURL(request.GitLabBaseURL)
	if err != nil {
		return nil, err
	}

	project := strings.Trim(strings.TrimSpace(request.Repository), "/")
	if project == "" {
		return nil, errors.New("gitlab project path is empty")
	}

	cacheKey := gitLabCacheKey(baseURL, project)
	cached := f.cache.get(cacheKey)

	if f.cache.isFresh(cached) {
		return selectLatestGitLabRelease(cached.releases, request, baseURL, project)
	}

	releases, etag, lastModified, err := f.fetchAllPages(request, baseURL, project, cached)
	if err != nil {
		return nil, err
	}

	// A 304 revalidation returns the cached slice together with the previous
	// validators; putting the entry back refreshes its expiry.
	f.cache.put(cacheKey, releases, etag, lastModified)

	return selectLatestGitLabRelease(releases, request, baseURL, project)
}

// fetchAllPages walks the paginated releases list, following GitLab's Link
// rel="next" header (with X-Next-Page as a fallback). Conditional validators
// from an expired cache entry are attached to the first page only; a 304 on
// that page means the aggregated list is unchanged and the cached releases
// are reused.
func (f *gitLabReleaseFetcher) fetchAllPages(
	request *releaseRequest,
	baseURL string,
	project string,
	cached *gitLabReleaseCacheEntry,
) ([]gitLabRelease, string, string, error) {
	var allReleases []gitLabRelease
	var etag, lastModified string

	currentURL := gitLabReleasesEndpoint(baseURL, project, 1)
	seenURLs := make(map[string]struct{})

	for page := 1; page <= gitLabMaxPages; page++ {
		if _, seen := seenURLs[currentURL]; seen {
			break
		}
		seenURLs[currentURL] = struct{}{}

		var conditional *gitLabReleaseCacheEntry
		if page == 1 {
			conditional = cached
		}

		response, body, err := f.doRequest(request, currentURL, conditional)
		if err != nil {
			return nil, "", "", err
		}

		switch response.StatusCode {
		case http.StatusNotModified:
			if cached == nil {
				return nil, "", "", fmt.Errorf("GitLab returned 304 Not Modified for %s but no cached releases exist", project)
			}

			return cached.releases, cached.etag, cached.lastModified, nil

		case http.StatusOK:
			// continue below to decode the page

		default:
			return nil, "", "", newGitLabAPIError(response.StatusCode, currentURL, body)
		}

		if page == 1 {
			etag = response.Header.Get("ETag")
			lastModified = response.Header.Get("Last-Modified")
		}

		var pageReleases []gitLabRelease
		if err := json.Unmarshal(body, &pageReleases); err != nil {
			return nil, "", "", fmt.Errorf("decoding GitLab releases response from %s: %w", currentURL, err)
		}

		allReleases = append(allReleases, pageReleases...)

		nextURL := nextGitLabPageURL(response, currentURL)
		if nextURL == "" {
			break
		}

		currentURL = nextURL
	}

	return allReleases, etag, lastModified, nil
}

func (f *gitLabReleaseFetcher) doRequest(
	request *releaseRequest,
	targetURL string,
	conditional *gitLabReleaseCacheEntry,
) (*http.Response, []byte, error) {
	httpRequest, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}

	httpRequest.Header.Set("Accept", "application/json")

	// The server token travels exclusively in the PRIVATE-TOKEN header; it is
	// never placed in the URL (which would end up in logs and links).
	if request.token != nil && *request.token != "" {
		httpRequest.Header.Set("PRIVATE-TOKEN", *request.token)
	}

	if conditional != nil {
		if conditional.etag != "" {
			httpRequest.Header.Set("If-None-Match", conditional.etag)
		}
		if conditional.lastModified != "" {
			httpRequest.Header.Set("If-Modified-Since", conditional.lastModified)
		}
	}

	response, err := f.client.Do(httpRequest)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, gitLabMaxResponseBody))
	if err != nil {
		return response, nil, err
	}

	return response, body, nil
}

// nextGitLabPageURL extracts the next page URL from the Link header using
// rel="next", resolving relative references against the current URL. It
// falls back to the X-Next-Page header (a page number) used by GitLab.
func nextGitLabPageURL(response *http.Response, currentURL string) string {
	if linkHeader := response.Header.Get("Link"); linkHeader != "" {
		for _, part := range strings.Split(linkHeader, ",") {
			segments := strings.SplitN(part, ";", 2)
			if len(segments) != 2 {
				continue
			}

			uri := strings.TrimSpace(segments[0])
			uri = strings.TrimPrefix(uri, "<")
			uri = strings.TrimSuffix(uri, ">")

			rel := ""
			for _, parameter := range strings.Split(segments[1], ";") {
				key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if ok && strings.EqualFold(strings.TrimSpace(key), "rel") {
					rel = strings.Trim(value, `"'`)
				}
			}

			if !strings.EqualFold(rel, "next") || uri == "" {
				continue
			}

			next, err := url.Parse(uri)
			if err != nil {
				return uri
			}

			if current, err := url.Parse(currentURL); err == nil {
				return current.ResolveReference(next).String()
			}

			return next.String()
		}
	}

	if nextPage := strings.TrimSpace(response.Header.Get("X-Next-Page")); nextPage != "" {
		if current, err := url.Parse(currentURL); err == nil {
			query := current.Query()
			query.Set("page", nextPage)
			current.RawQuery = query.Encode()
			return current.String()
		}
	}

	return ""
}

// selectLatestGitLabRelease dedupes tags that may overlap across pages,
// filters prereleases unless requested, and returns the newest remaining
// release as a card-shaped appRelease. The final cross-repository ordering is
// applied by appReleaseList.sortByNewest in fetchLatestReleases, identical to
// every other source.
func selectLatestGitLabRelease(
	releases []gitLabRelease,
	request *releaseRequest,
	baseURL string,
	project string,
) (*appRelease, error) {
	type candidate struct {
		release gitLabRelease
		time    time.Time
	}

	candidates := make([]candidate, 0, len(releases))
	seenTags := make(map[string]struct{}, len(releases))
	prereleaseCount := 0

	for _, release := range releases {
		tag := strings.TrimSpace(release.TagName)
		if tag == "" {
			continue
		}

		// The same tag can be returned on overlapping pages; keep one copy.
		if _, duplicate := seenTags[tag]; duplicate {
			continue
		}
		seenTags[tag] = struct{}{}

		if !request.IncludePreleases && gitLabReleaseIsPrerelease(release, tag) {
			prereleaseCount++
			continue
		}

		candidates = append(candidates, candidate{
			release: release,
			time:    parseRFC3339Time(release.ReleasedAt),
		})
	}

	if len(candidates) == 0 {
		if prereleaseCount > 0 {
			return nil, fmt.Errorf(
				"no stable GitLab release found for %s: %d release(s) are prereleases; set include-prereleases: true to show them",
				project, prereleaseCount,
			)
		}

		return nil, fmt.Errorf("no releases found for GitLab project %s", project)
	}

	newest := candidates[0]
	for _, candidate := range candidates[1:] {
		if candidate.time.After(newest.time) {
			newest = candidate
		}
	}

	tag := strings.TrimSpace(newest.release.TagName)

	return &appRelease{
		Source:       releaseSourceGitlab,
		Name:         request.Repository,
		Version:      normalizeVersionFormat(tag),
		NotesUrl:     gitLabReleaseWebURL(baseURL, project, tag),
		TimeReleased: newest.time,
	}, nil
}

func fetchLatestGitLabRelease(request *releaseRequest) (*appRelease, error) {
	release, err := defaultGitLabReleaseFetcher.fetchLatest(request)
	return release, redactSecretInError(err, request.token)
}
