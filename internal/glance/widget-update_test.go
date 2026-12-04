package glance

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testRSSFeedBody = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Test Feed</title>
    <item>
      <title>%s</title>
      <link>https://example.com/post/1</link>
      <pubDate>Mon, 02 Jan 2026 15:04:05 GMT</pubDate>
    </item>
  </channel>
</rss>`

// testFeedServer serves an RSS feed with a configurable delay and status
// code, counting how many times the upstream was actually hit.
type testFeedServer struct {
	*httptest.Server
	delay  time.Duration
	status int
	hits   atomic.Int32
}

func newTestFeedServer(t *testing.T, itemTitle string, delay time.Duration, status int) *testFeedServer {
	t.Helper()

	feed := &testFeedServer{delay: delay, status: status}
	feed.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feed.hits.Add(1)

		if feed.delay > 0 {
			time.Sleep(feed.delay)
		}

		if feed.status != http.StatusOK {
			w.WriteHeader(feed.status)
			return
		}

		w.Header().Set("Content-Type", "application/rss+xml")
		w.Write([]byte(fmt.Sprintf(testRSSFeedBody, itemTitle)))
	}))
	t.Cleanup(feed.Server.Close)

	return feed
}

func newTestApplication(t *testing.T, widgetsYAML string) *application {
	t.Helper()

	configYAML := `server:
  port: 8080
pages:
  - name: Test
    columns:
      - size: full
        widgets:
` + widgetsYAML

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

func doPageContentRequest(app *application, slug string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/api/pages/"+slug+"/content/", nil)
	req.SetPathValue("page", slug)
	recorder := httptest.NewRecorder()
	app.handlePageContentRequest(recorder, req)

	return recorder
}

func doWidgetContentRequest(app *application, id uint64) *httptest.ResponseRecorder {
	idString := strconv.FormatUint(id, 10)
	req := httptest.NewRequest("GET", "/api/widgets/"+idString+"/content/", nil)
	req.SetPathValue("widget", idString)
	recorder := httptest.NewRecorder()
	app.handleWidgetContentRequest(recorder, req)

	return recorder
}

func staleWidgetIDsFromResponse(recorder *httptest.ResponseRecorder) map[uint64]bool {
	ids := make(map[uint64]bool)

	for _, idString := range strings.Split(recorder.Header().Get("X-Stale-Widgets"), ",") {
		if idString == "" {
			continue
		}

		id, err := strconv.ParseUint(idString, 10, 64)
		if err == nil {
			ids[id] = true
		}
	}

	return ids
}

const testStaticWidgetsYAML = `          - type: bookmarks
            groups:
              - title: Dev
                links:
                  - title: GitHub
                    url: https://github.com
`

// A page holding static bookmarks, an RSS widget backed by a 2s slow source
// and an RSS widget backed by an instant source: the first paint must be
// delivered from cache/placeholders without waiting for the slow source,
// stale widgets then update independently, the final content must be
// complete, and the slow upstream must be hit exactly once.
func TestPageContentServedBeforeSlowWidgetUpdates(t *testing.T) {
	slowFeed := newTestFeedServer(t, "Slow Source Item", 2*time.Second, http.StatusOK)
	instantFeed := newTestFeedServer(t, "Instant Source Item", 0, http.StatusOK)

	app := newTestApplication(t, testStaticWidgetsYAML+`          - type: rss
            title: Slow RSS
            feeds:
              - url: `+slowFeed.URL+`
          - type: rss
            title: Instant RSS
            feeds:
              - url: `+instantFeed.URL+`
`)

	widgets := app.Config.Pages[0].Columns[0].Widgets
	bookmarksWidgetID := widgets[0].GetID()
	slowWidgetID := widgets[1].GetID()
	instantWidgetID := widgets[2].GetID()

	// First paint: page content must come back quickly even though one of
	// the sources takes 2 seconds to respond.
	start := time.Now()
	recorder := doPageContentRequest(app, "")
	firstPaint := time.Since(start)

	if recorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", recorder.Code)
	}

	if firstPaint > time.Second {
		t.Errorf("First paint took %v, expected well under the 2s slow source delay", firstPaint)
	}

	body := recorder.Body.String()

	if !strings.Contains(body, "GitHub") {
		t.Error("First paint should contain the static bookmarks")
	}

	staleIDs := staleWidgetIDsFromResponse(recorder)

	if staleIDs[bookmarksWidgetID] {
		t.Error("Static bookmarks widget should not be marked as stale")
	}

	if !staleIDs[slowWidgetID] {
		t.Error("Slow RSS widget should be marked as stale on first load")
	}

	if !staleIDs[instantWidgetID] {
		t.Error("Instant RSS widget should be marked as stale on first load")
	}

	// The instant widget's content becomes available independently of the
	// slow one.
	instantRecorder := doWidgetContentRequest(app, instantWidgetID)

	if instantRecorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for instant widget, got %d", instantRecorder.Code)
	}

	if !strings.Contains(instantRecorder.Body.String(), "Instant Source Item") {
		t.Error("Instant widget should have its content without waiting for the slow widget")
	}

	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Errorf("Instant widget content took %v, should not have waited for the 2s slow source", elapsed)
	}

	// The slow widget's content arrives after its source responds. The
	// endpoint joins the in-flight update rather than starting a new one.
	slowRecorder := doWidgetContentRequest(app, slowWidgetID)
	total := time.Since(start)

	if slowRecorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for slow widget, got %d", slowRecorder.Code)
	}

	if !strings.Contains(slowRecorder.Body.String(), "Slow Source Item") {
		t.Error("Slow widget should eventually render its content")
	}

	if total < 2*time.Second {
		t.Errorf("Slow widget content arrived after %v, expected it to take at least the 2s source delay", total)
	}

	// Singleflight: the page content request triggered an update and the
	// widget endpoint joined it, so each upstream was hit exactly once.
	if hits := slowFeed.hits.Load(); hits != 1 {
		t.Errorf("Slow upstream was hit %d times, expected exactly 1 (singleflight)", hits)
	}

	if hits := instantFeed.hits.Load(); hits != 1 {
		t.Errorf("Instant upstream was hit %d times, expected exactly 1", hits)
	}

	// Final state: a subsequent page content request has everything and
	// nothing is stale anymore.
	finalRecorder := doPageContentRequest(app, "")
	finalBody := finalRecorder.Body.String()

	if !strings.Contains(finalBody, "GitHub") ||
		!strings.Contains(finalBody, "Slow Source Item") ||
		!strings.Contains(finalBody, "Instant Source Item") {
		t.Error("Final page content should contain the static and both dynamic widgets' content")
	}

	if stale := finalRecorder.Header().Get("X-Stale-Widgets"); stale != "" {
		t.Errorf("No widgets should be stale after the updates completed, got %s", stale)
	}

	t.Logf("comparison: first paint with 2s slow source = %v, full content after = %v, upstream hits = %d",
		firstPaint, total, slowFeed.hits.Load())
}

// First paint with a 2s slow source must be comparable to first paint with
// only instant sources.
func TestFirstPaintSlowSourceVersusInstantSource(t *testing.T) {
	measureFirstPaint := func(t *testing.T, feedDelay time.Duration) time.Duration {
		feed := newTestFeedServer(t, "Feed Item", feedDelay, http.StatusOK)

		app := newTestApplication(t, testStaticWidgetsYAML+`          - type: rss
            feeds:
              - url: `+feed.URL+`
`)

		start := time.Now()
		recorder := doPageContentRequest(app, "")
		elapsed := time.Since(start)

		if recorder.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", recorder.Code)
		}

		// Let the background update settle before the feed server is closed
		for id := range staleWidgetIDsFromResponse(recorder) {
			doWidgetContentRequest(app, id)
		}

		return elapsed
	}

	instantFirstPaint := measureFirstPaint(t, 0)
	slowFirstPaint := measureFirstPaint(t, 2*time.Second)

	if slowFirstPaint > time.Second {
		t.Errorf("First paint with a 2s slow source took %v, expected it to be served from cache/placeholders", slowFirstPaint)
	}

	t.Logf("first paint: instant source = %v, 2s slow source = %v", instantFirstPaint, slowFirstPaint)
}

// Concurrent page content requests must not queue behind each other and
// must not duplicate upstream fetches.
func TestConcurrentPageContentRequestsShareSingleUpdate(t *testing.T) {
	slowFeed := newTestFeedServer(t, "Slow Source Item", 2*time.Second, http.StatusOK)

	app := newTestApplication(t, testStaticWidgetsYAML+`          - type: rss
            feeds:
              - url: `+slowFeed.URL+`
`)

	const concurrentRequests = 10

	var wg sync.WaitGroup
	maxDuration := atomic.Int64{}

	start := time.Now()

	for i := 0; i < concurrentRequests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			requestStart := time.Now()
			recorder := doPageContentRequest(app, "")

			if recorder.Code != http.StatusOK {
				t.Errorf("Expected status 200, got %d", recorder.Code)
			}

			if duration := time.Since(requestStart).Milliseconds(); duration > maxDuration.Load() {
				maxDuration.CompareAndSwap(maxDuration.Load(), duration)
			}
		}()
	}

	wg.Wait()

	if maxDuration := time.Duration(maxDuration.Load()); maxDuration > time.Second {
		t.Errorf("Slowest concurrent page content request took %v, requests must not queue behind the 2s update", maxDuration)
	}

	// Wait for the background update to finish, then verify the upstream
	// was only hit once despite the concurrent requests.
	widgetID := app.Config.Pages[0].Columns[0].Widgets[1].GetID()
	doWidgetContentRequest(app, widgetID)

	if hits := slowFeed.hits.Load(); hits != 1 {
		t.Errorf("Slow upstream was hit %d times for %d concurrent requests, expected 1", hits, concurrentRequests)
	}

	t.Logf("%d concurrent requests: slowest response = %v, upstream hits = %d, settled in %v",
		concurrentRequests, time.Duration(maxDuration.Load()), slowFeed.hits.Load(), time.Since(start))
}

// A failing widget must not prevent other widgets or the page itself from
// being served.
func TestFailingWidgetDoesNotBlockOthers(t *testing.T) {
	failingFeed := newTestFeedServer(t, "", 0, http.StatusInternalServerError)
	goodFeed := newTestFeedServer(t, "Good Source Item", 0, http.StatusOK)

	app := newTestApplication(t, testStaticWidgetsYAML+`          - type: rss
            title: Failing RSS
            feeds:
              - url: `+failingFeed.URL+`
          - type: rss
            title: Good RSS
            feeds:
              - url: `+goodFeed.URL+`
`)

	widgets := app.Config.Pages[0].Columns[0].Widgets
	failingWidgetID := widgets[1].GetID()
	goodWidgetID := widgets[2].GetID()

	start := time.Now()
	recorder := doPageContentRequest(app, "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", recorder.Code)
	}

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Page content took %v with a failing widget, expected it to be fast", elapsed)
	}

	// The failing widget renders its own error state with a 200 so the
	// client can swap it in without affecting anything else.
	failingRecorder := doWidgetContentRequest(app, failingWidgetID)

	if failingRecorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for failing widget, got %d", failingRecorder.Code)
	}

	if !strings.Contains(failingRecorder.Body.String(), fmt.Sprintf(`id="widget-%d"`, failingWidgetID)) {
		t.Error("Failing widget should still render its own frame")
	}

	goodRecorder := doWidgetContentRequest(app, goodWidgetID)

	if goodRecorder.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for good widget, got %d", goodRecorder.Code)
	}

	if !strings.Contains(goodRecorder.Body.String(), "Good Source Item") {
		t.Error("Good widget should have its content despite the other widget failing")
	}

	// The failing widget schedules an early retry so it remains stale,
	// while the good one stays fresh.
	finalRecorder := doPageContentRequest(app, "")
	finalBody := finalRecorder.Body.String()

	if !strings.Contains(finalBody, "Good Source Item") {
		t.Error("Final page content should contain the good widget's content")
	}

	staleIDs := staleWidgetIDsFromResponse(finalRecorder)

	if staleIDs[goodWidgetID] {
		t.Error("Good widget should not be marked stale after a successful update")
	}
}

// Widget updates must be bounded in concurrency and deduplicated per widget.
func TestWidgetUpdatesBoundedConcurrencyAndSingleflight(t *testing.T) {
	const widgetCount = 20

	var currentConcurrent atomic.Int32
	var maxConcurrent atomic.Int32

	widgets := make([]widget, widgetCount)

	for i := range widgets {
		testWidget := &updateTrackingWidget{
			onUpdate: func() {
				current := currentConcurrent.Add(1)
				defer currentConcurrent.Add(-1)

				for {
					max := maxConcurrent.Load()
					if current <= max || maxConcurrent.CompareAndSwap(max, current) {
						break
					}
				}

				time.Sleep(50 * time.Millisecond)
			},
		}
		testWidget.setID(uint64(i + 1))
		testWidget.withCacheDuration(time.Minute)
		widgets[i] = testWidget
	}

	var wg sync.WaitGroup

	for _, w := range widgets {
		// Multiple concurrent callers per widget to exercise singleflight.
		for j := 0; j < 3; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				updateWidget(t.Context(), w, true)
			}()
		}
	}

	wg.Wait()

	if max := maxConcurrent.Load(); max > maxConcurrentWidgetUpdates {
		t.Errorf("Observed %d concurrent widget updates, expected at most %d", max, maxConcurrentWidgetUpdates)
	}

	for _, w := range widgets {
		tracking := w.(*updateTrackingWidget)
		if updates := tracking.updateCount.Load(); updates != 1 {
			t.Errorf("Widget %d was updated %d times, expected exactly 1 (singleflight)", w.GetID(), updates)
		}
	}

	t.Logf("max concurrent updates observed = %d (bound = %d)", maxConcurrent.Load(), maxConcurrentWidgetUpdates)
}

type updateTrackingWidget struct {
	widgetBase
	updateCount atomic.Int32
	onUpdate    func()
}

func (w *updateTrackingWidget) initialize() error { return nil }

func (w *updateTrackingWidget) update(ctx context.Context) {
	w.updateCount.Add(1)
	w.onUpdate()
	w.scheduleNextUpdate()
}

func (w *updateTrackingWidget) Render() template.HTML {
	return template.HTML("test")
}

// Unauthenticated clients must not be able to read widget updates or
// trigger them.
func TestWidgetAndPageContentRequireAuth(t *testing.T) {
	secretKey, err := makeAuthSecretKey(AUTH_SECRET_KEY_LENGTH)
	if err != nil {
		t.Fatalf("Failed to generate secret key: %v", err)
	}

	feed := newTestFeedServer(t, "Feed Item", 0, http.StatusOK)

	configYAML := `server:
  port: 8080
auth:
  secret-key: ` + secretKey + `
  users:
    admin:
      password: secret
pages:
  - name: Test
    columns:
      - size: full
        widgets:
          - type: rss
            feeds:
              - url: ` + feed.URL + `
`

	config, err := newConfigFromYAML([]byte(configYAML))
	if err != nil {
		t.Fatalf("Failed to parse config: %v", err)
	}

	app, err := newApplication(config)
	if err != nil {
		t.Fatalf("Failed to create application: %v", err)
	}

	if recorder := doPageContentRequest(app, ""); recorder.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 for unauthenticated page content request, got %d", recorder.Code)
	}

	widgetID := app.Config.Pages[0].Columns[0].Widgets[0].GetID()

	if recorder := doWidgetContentRequest(app, widgetID); recorder.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 for unauthenticated widget content request, got %d", recorder.Code)
	}

	if hits := feed.hits.Load(); hits != 0 {
		t.Errorf("Unauthenticated requests must not trigger updates, upstream was hit %d times", hits)
	}
}
