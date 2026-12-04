package glance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

var widgetIDCounter atomic.Uint64

func newWidget(widgetType string) (widget, error) {
	if widgetType == "" {
		return nil, errors.New("widget 'type' property is empty or not specified")
	}

	var w widget

	switch widgetType {
	case "calendar":
		w = &calendarWidget{}
	case "calendar-legacy":
		w = &oldCalendarWidget{}
	case "clock":
		w = &clockWidget{}
	case "weather":
		w = &weatherWidget{}
	case "bookmarks":
		w = &bookmarksWidget{}
	case "iframe":
		w = &iframeWidget{}
	case "html":
		w = &htmlWidget{}
	case "hacker-news":
		w = &hackerNewsWidget{}
	case "releases":
		w = &releasesWidget{}
	case "videos":
		w = &videosWidget{}
	case "markets", "stocks":
		w = &marketsWidget{}
	case "reddit":
		w = &redditWidget{}
	case "rss":
		w = &rssWidget{}
	case "monitor":
		w = &monitorWidget{}
	case "twitch-top-games":
		w = &twitchGamesWidget{}
	case "twitch-channels":
		w = &twitchChannelsWidget{}
	case "lobsters":
		w = &lobstersWidget{}
	case "change-detection":
		w = &changeDetectionWidget{}
	case "repository":
		w = &repositoryWidget{}
	case "search":
		w = &searchWidget{}
	case "extension":
		w = &extensionWidget{}
	case "group":
		w = &groupWidget{}
	case "dns-stats":
		w = &dnsStatsWidget{}
	case "split-column":
		w = &splitColumnWidget{}
	case "custom-api":
		w = &customAPIWidget{}
	case "docker-containers":
		w = &dockerContainersWidget{}
	case "server-stats":
		w = &serverStatsWidget{}
	case "to-do":
		w = &todoWidget{}
	default:
		return nil, fmt.Errorf("unknown widget type: %s", widgetType)
	}

	w.setID(widgetIDCounter.Add(1))

	return w, nil
}

type widgets []widget

func (w *widgets) UnmarshalYAML(node *yaml.Node) error {
	var nodes []yaml.Node

	if err := node.Decode(&nodes); err != nil {
		return err
	}

	for _, node := range nodes {
		meta := struct {
			Type string `yaml:"type"`
		}{}

		if err := node.Decode(&meta); err != nil {
			return err
		}

		widget, err := newWidget(meta.Type)
		if err != nil {
			return fmt.Errorf("line %d: %w", node.Line, err)
		}

		if err = node.Decode(widget); err != nil {
			return err
		}

		*w = append(*w, widget)
	}

	return nil
}

type widget interface {
	// These need to be exported because they get called in templates
	Render() template.HTML
	GetType() string
	GetID() uint64

	initialize() error
	requiresUpdate(*time.Time) bool
	setProviders(*widgetProviders)
	update(context.Context)
	setID(uint64)
	handleRequest(w http.ResponseWriter, r *http.Request)
	setHideHeader(bool)
	getWidgetBase() *widgetBase
}

type cacheType int

const (
	cacheTypeInfinite cacheType = iota
	cacheTypeDuration
	cacheTypeOnTheHour
)

type widgetBase struct {
	ID                  uint64           `yaml:"-"`
	Providers           *widgetProviders `yaml:"-"`
	Type                string           `yaml:"type"`
	Title               string           `yaml:"title"`
	TitleURL            string           `yaml:"title-url"`
	HideHeader          bool             `yaml:"hide-header"`
	CSSClass            string           `yaml:"css-class"`
	CustomCacheDuration durationField    `yaml:"cache"`
	ContentAvailable    bool             `yaml:"-"`
	WIP                 bool             `yaml:"-"`
	Error               error            `yaml:"-"`
	Notice              error            `yaml:"-"`
	templateBuffer      bytes.Buffer     `yaml:"-"`
	cacheDuration       time.Duration    `yaml:"-"`
	cacheType           cacheType        `yaml:"-"`
	nextUpdate          time.Time        `yaml:"-"`
	updateRetriedTimes  int              `yaml:"-"`

	// updateMu serializes updates and renders of this widget so that the
	// widget's state is never mutated while it's being read for rendering.
	// Renders use TryLock and fall back to the last cached render (or a
	// placeholder) while an update is in progress so that a slow upstream
	// never blocks the delivery of the rest of the page.
	updateMu sync.Mutex `yaml:"-"`
	// sfMu guards updateInFlight which provides per-widget singleflight:
	// concurrent requests for the same outdated widget share a single update.
	sfMu           sync.Mutex    `yaml:"-"`
	updateInFlight chan struct{} `yaml:"-"`
	// cachedRender holds the most recent successful render, allowing renders
	// to be served instantly while an update is running in the background.
	cachedRender atomic.Value `yaml:"-"` // stores template.HTML
}

type widgetProviders struct {
	assetResolver func(string) string
}

func (w *widgetBase) getWidgetBase() *widgetBase {
	return w
}

func (w *widgetBase) requiresUpdate(now *time.Time) bool {
	if w.cacheType == cacheTypeInfinite {
		return false
	}

	if !w.updateMu.TryLock() {
		// The widget is currently being updated or rendered, treat it as
		// stale so that the caller schedules a refresh of its content.
		return true
	}
	defer w.updateMu.Unlock()

	return w.requiresUpdateLocked(now)
}

func (w *widgetBase) requiresUpdateLocked(now *time.Time) bool {
	if w.cacheType == cacheTypeInfinite {
		return false
	}

	if w.nextUpdate.IsZero() {
		return true
	}

	return now.After(w.nextUpdate)
}

func (w *widgetBase) isUpdating() bool {
	w.sfMu.Lock()
	defer w.sfMu.Unlock()

	return w.updateInFlight != nil
}

func (w *widgetBase) IsWIP() bool {
	return w.WIP
}

func (w *widgetBase) update(ctx context.Context) {

}

func (w *widgetBase) GetID() uint64 {
	return w.ID
}

func (w *widgetBase) setID(id uint64) {
	w.ID = id
}

func (w *widgetBase) setHideHeader(value bool) {
	w.HideHeader = value
}

func (widget *widgetBase) handleRequest(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "not implemented", http.StatusNotImplemented)
}

func (w *widgetBase) GetType() string {
	return w.Type
}

func (w *widgetBase) setProviders(providers *widgetProviders) {
	w.Providers = providers
}

func (w *widgetBase) renderTemplate(data any, t *template.Template) template.HTML {
	if !w.updateMu.TryLock() {
		if w.isUpdating() {
			// The widget is being updated in the background, serve the most
			// recent render if there is one so that a slow upstream doesn't
			// block the rest of the page.
			return w.fallbackRender()
		}

		// Another render is in progress, wait for it to finish and render
		// with the latest state.
		w.updateMu.Lock()
	}
	defer w.updateMu.Unlock()

	return w.renderTemplateLocked(data, t)
}

// fallbackRender returns the most recent render of the widget or, if it has
// never been rendered, a placeholder. Used while an update is in progress.
func (w *widgetBase) fallbackRender() template.HTML {
	if cached, ok := w.cachedRender.Load().(template.HTML); ok {
		return cached
	}

	return w.renderUpdatingPlaceholder()
}

// renderTemplateLocked must only be called with the widget's updateMu held,
// either via renderTemplate or from within the widget's own update.
func (w *widgetBase) renderTemplateLocked(data any, t *template.Template) template.HTML {
	w.templateBuffer.Reset()
	err := t.Execute(&w.templateBuffer, data)
	if err != nil {
		w.ContentAvailable = false
		w.Error = err

		slog.Error("Failed to render template", "error", err)

		// need to immediately re-render with the error,
		// otherwise risk breaking the page since the widget
		// will likely be partially rendered with tags not closed.
		w.templateBuffer.Reset()
		err2 := t.Execute(&w.templateBuffer, data)

		if err2 != nil {
			slog.Error("Failed to render error within widget", "error", err2, "initial_error", err)
			w.templateBuffer.Reset()
			// TODO: add some kind of a generic widget error template when the widget
			// failed to render, and we also failed to re-render the widget with the error
		}
	}

	rendered := template.HTML(w.templateBuffer.String())
	w.cachedRender.Store(rendered)

	return rendered
}

// renderUpdatingPlaceholder returns a temporary widget frame shown while the
// widget's very first update is still in progress. It carries the same
// widget-<id> element ID as a regular render so that the client can swap in
// the real content once the update finishes. Only immutable fields (set
// during initialization) are read here since no lock is held.
func (w *widgetBase) renderUpdatingPlaceholder() template.HTML {
	var sb strings.Builder

	sb.WriteString(`<div id="widget-`)
	sb.WriteString(strconv.FormatUint(w.ID, 10))
	sb.WriteString(`" class="widget widget-type-`)
	sb.WriteString(template.HTMLEscapeString(w.Type))
	sb.WriteString(`">`)

	if !w.HideHeader {
		sb.WriteString(`<div class="widget-header"><h2 class="uppercase">`)
		sb.WriteString(template.HTMLEscapeString(w.Title))
		sb.WriteString(`</h2></div>`)
	}

	sb.WriteString(`<div class="widget-content"><div class="flex items-center justify-center padding-block-5">` +
		`<div class="loading-icon" aria-hidden="true"></div><div class="visually-hidden">Loading</div>` +
		`</div></div></div>`)

	return template.HTML(sb.String())
}

// maxConcurrentWidgetUpdates bounds how many widgets can be fetching from
// upstream sources at the same time across the entire application.
const maxConcurrentWidgetUpdates = 8

var widgetUpdateSemaphore = make(chan struct{}, maxConcurrentWidgetUpdates)

type widgetContainerMarker interface {
	isWidgetContainer()
}

// updateWidget runs the widget's update with per-widget singleflight and
// globally bounded concurrency. If an update for this widget is already in
// flight, the caller either waits for it to finish (wait=true) or returns
// immediately (wait=false) without starting a duplicate update. A failure
// inside a single widget's update only affects that widget's own state.
func updateWidget(ctx context.Context, w widget, wait bool) {
	base := w.getWidgetBase()

	base.sfMu.Lock()
	if base.updateInFlight != nil {
		done := base.updateInFlight
		base.sfMu.Unlock()

		if wait {
			<-done
		}

		return
	}

	done := make(chan struct{})
	base.updateInFlight = done
	base.sfMu.Unlock()

	defer func() {
		base.sfMu.Lock()
		base.updateInFlight = nil
		base.sfMu.Unlock()
		close(done)
	}()

	// Container widgets only orchestrate the updates of their children and
	// do no upstream work of their own, so they don't consume a slot. This
	// also prevents a deadlock where all slots are held by containers
	// waiting for children that can't acquire a slot themselves.
	_, isContainer := w.(widgetContainerMarker)

	if !isContainer {
		widgetUpdateSemaphore <- struct{}{}
		defer func() { <-widgetUpdateSemaphore }()
	}

	base.updateMu.Lock()
	defer base.updateMu.Unlock()

	if !isContainer {
		// The widget may have become fresh while we were waiting for a slot
		// or the lock (e.g. a concurrent update completed), don't fetch
		// again. Containers delegate this check to their children.
		now := time.Now()
		if !base.requiresUpdateLocked(&now) {
			return
		}
	}

	w.update(ctx)
}

func (w *widgetBase) withTitle(title string) *widgetBase {
	if w.Title == "" {
		w.Title = title
	}

	return w
}

func (w *widgetBase) withTitleURL(titleURL string) *widgetBase {
	if w.TitleURL == "" {
		w.TitleURL = titleURL
	}

	return w
}

func (w *widgetBase) withCacheDuration(duration time.Duration) *widgetBase {
	w.cacheType = cacheTypeDuration

	if duration == -1 || w.CustomCacheDuration == 0 {
		w.cacheDuration = duration
	} else {
		w.cacheDuration = time.Duration(w.CustomCacheDuration)
	}

	return w
}

func (w *widgetBase) withCacheOnTheHour() *widgetBase {
	w.cacheType = cacheTypeOnTheHour

	return w
}

func (w *widgetBase) withNotice(err error) *widgetBase {
	w.Notice = err

	return w
}

func (w *widgetBase) withError(err error) *widgetBase {
	if err == nil && !w.ContentAvailable {
		w.ContentAvailable = true
	}

	w.Error = err

	return w
}

func (w *widgetBase) canContinueUpdateAfterHandlingErr(err error) bool {
	// TODO: needs covering more edge cases.
	// if there's partial content and we update early there's a chance
	// the early update returns even less content than the initial update.
	// need some kind of mechanism that tells us whether we should update early
	// or not depending on the number of things that failed during the initial
	// and subsequent update and how they failed - ie whether it was server
	// error (like gateway timeout, do retry early) or client error (like
	// hitting a rate limit, don't retry early). will require reworking a
	// good amount of code in the feed package and probably having a custom
	// error type that holds more information because screw wrapping errors.
	// alternatively have a resource cache and only refetch the failed resources,
	// then rebuild the widget.

	if err != nil {
		w.scheduleEarlyUpdate()

		if !errors.Is(err, errPartialContent) {
			w.withError(err)
			w.withNotice(nil)
			return false
		}

		w.withError(nil)
		w.withNotice(err)
		return true
	}

	w.withNotice(nil)
	w.withError(nil)
	w.scheduleNextUpdate()
	return true
}

func (w *widgetBase) getNextUpdateTime() time.Time {
	now := time.Now()

	if w.cacheType == cacheTypeDuration {
		return now.Add(w.cacheDuration)
	}

	if w.cacheType == cacheTypeOnTheHour {
		return now.Add(time.Duration(
			((60-now.Minute())*60)-now.Second(),
		) * time.Second)
	}

	return time.Time{}
}

func (w *widgetBase) scheduleNextUpdate() *widgetBase {
	w.nextUpdate = w.getNextUpdateTime()
	w.updateRetriedTimes = 0

	return w
}

func (w *widgetBase) scheduleEarlyUpdate() *widgetBase {
	w.updateRetriedTimes++

	if w.updateRetriedTimes > 5 {
		w.updateRetriedTimes = 5
	}

	nextEarlyUpdate := time.Now().Add(time.Duration(math.Pow(float64(w.updateRetriedTimes), 2)) * time.Minute)
	nextUsualUpdate := w.getNextUpdateTime()

	if nextEarlyUpdate.After(nextUsualUpdate) {
		w.nextUpdate = nextUsualUpdate
	} else {
		w.nextUpdate = nextEarlyUpdate
	}

	return w
}
