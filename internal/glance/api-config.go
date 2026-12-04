package glance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"
)

// The config API exposes a read-only, sanitized view of the parsed pages and
// widgets so that external clients (e.g. native apps) can lay out and render
// widgets without scraping HTML or reading the raw YAML config, which may
// contain credentials. It is disabled by default and can be enabled with
// `server.config-api: true`.
//
// The security boundary is the rendered HTML page: anything an authenticated
// user could already see by scraping the page (titles, layout, display
// options, bookmark links, ...) may be exposed, while anything that only
// exists in the server-side config (external service tokens, passwords,
// request headers, templates with substituted secret values, server internal
// paths) must never leave the process. To enforce this, widget fields are
// passed through an explicit allowlist rather than a denylist.

// Scalar (or list-of-scalars) widget fields that are safe to expose. Anything
// not listed here is dropped.
var configAPIAllowedWidgetFields = map[string]struct{}{
	// widget base
	"type":        {},
	"title":       {},
	"title-url":   {},
	"hide-header": {},
	"css-class":   {},

	// generic display options shared by multiple widgets
	"limit":                  {},
	"collapse-after":         {},
	"collapse-after-rows":    {},
	"style":                  {},
	"sort-by":                {},
	"extra-sort-by":          {},
	"show-thumbnails":        {},
	"show-flairs":            {},
	"show-source-icon":       {},
	"show-area-name":         {},
	"show-failing-only":      {},
	"show-description":       {},
	"hide-description":       {},
	"hide-categories":        {},
	"hide-graph":             {},
	"hide-location":          {},
	"hide-top-domains":       {},
	"hide-swap":              {},
	"hide-arrow":             {},
	"hide-by-default":        {},
	"hour-format":            {},
	"first-day-of-week":      {},
	"start-sunday":           {},
	"timezone":               {},
	"timezones":              {},
	"units":                  {},
	"location":               {},
	"autofocus":              {},
	"placeholder":            {},
	"search-engine":          {},
	"new-tab":                {},
	"same-tab":               {},
	"target":                 {},
	"frameless":              {},
	"height":                 {},
	"card-height":            {},
	"thumbnail-height":       {},
	"max-columns":            {},
	"single-line-titles":     {},
	"preserve-order":         {},
	"include-prereleases":    {},
	"include-shorts":         {},
	"commits-limit":          {},
	"issues-limit":           {},
	"pull-requests-limit":    {},
	"top-period":             {},
	"subreddit":              {},
	"tags":                   {},
	"category":               {},
	"symbol":                 {},
	"name":                   {},
	"label":                  {},
	"description":            {},
	"format-container-names": {},
	"running-only":           {},
	"exclude":                {},
	"channels":               {},
	"playlists":              {},
	"alt-status-codes":       {},

	// html/iframe widget source, already rendered verbatim into the page HTML
	"source":                           {},
	"allow-potentially-dangerous-html": {},
}

// Defense in depth: these fields are dropped even if they somehow end up in
// one of the allowlists. Keep in sync when adding new credential-bearing fields.
var configAPIDeniedWidgetFields = map[string]struct{}{
	"token":        {},
	"gitlab-token": {},
	"secret":       {},
	"password":     {},
	"api-key":      {},
	"key":          {},
	"username":     {},
	"headers":      {},
	"parameters":   {},
	"body":         {},
	"template":     {},
	"basic-auth":   {},
	"app-auth":     {},
	"sock-path":    {},
}

var configAPIAllowedBookmarkGroupFields = map[string]struct{}{
	"title":      {},
	"same-tab":   {},
	"hide-arrow": {},
	"target":     {},
}

var configAPIAllowedBookmarkLinkFields = map[string]struct{}{
	"title":       {},
	"url":         {},
	"description": {},
	"same-tab":    {},
	"hide-arrow":  {},
	"target":      {},
}

var configAPIAllowedMonitorSiteFields = map[string]struct{}{
	"title":            {},
	"url":              {},
	"same-tab":         {},
	"error-url":        {},
	"alt-status-codes": {},
}

type configAPIWidget = map[string]any

type configAPIColumn struct {
	Size    string            `json:"size"`
	Widgets []configAPIWidget `json:"widgets"`
}

type configAPIPage struct {
	Title                  string            `json:"title"`
	Slug                   string            `json:"slug"`
	Width                  string            `json:"width,omitempty"`
	DesktopNavigationWidth string            `json:"desktopNavigationWidth,omitempty"`
	ShowMobileHeader       bool              `json:"showMobileHeader"`
	HideDesktopNavigation  bool              `json:"hideDesktopNavigation"`
	CenterVertically       bool              `json:"centerVertically"`
	PrimaryColumnIndex     int8              `json:"primaryColumnIndex"`
	HeadWidgets            []configAPIWidget `json:"headWidgets"`
	Columns                []configAPIColumn `json:"columns"`
}

type configAPIResponse struct {
	BaseURL string          `json:"baseUrl"`
	Pages   []configAPIPage `json:"pages"`
}

func configAPIIsScalar(value any) bool {
	switch value.(type) {
	case string, bool, int, int64, uint64, float64:
		return true
	}

	return false
}

func configAPIIsScalarList(list []any) bool {
	for _, item := range list {
		if !configAPIIsScalar(item) {
			return false
		}
	}

	return true
}

func configAPIToFloat(value any) (float64, bool) {
	switch v := value.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	}

	return 0, false
}

// customIconField serializes to {url, autoinvert}; expose both since they
// affect how the icon should be displayed and are visible in the page HTML.
func configAPISanitizeIcon(value any) (map[string]any, bool) {
	m, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}

	iconURL, _ := m["url"].(string)
	if iconURL == "" {
		return nil, false
	}

	out := map[string]any{"url": iconURL}

	if autoInvert, ok := m["autoinvert"].(bool); ok && autoInvert {
		out["auto-invert"] = true
	}

	return out, true
}

// hslColorField serializes to {h, s, l}; convert back to its CSS string form.
func configAPISanitizeColor(value any) (string, bool) {
	m, ok := value.(map[string]any)
	if !ok {
		return "", false
	}

	h, okH := configAPIToFloat(m["h"])
	s, okS := configAPIToFloat(m["s"])
	l, okL := configAPIToFloat(m["l"])

	if !okH || !okS || !okL {
		return "", false
	}

	return fmt.Sprintf("hsl(%g, %g%%, %g%%)", h, s, l), true
}

func configAPISanitizeScalarFields(raw map[string]any, allowed map[string]struct{}, out map[string]any) {
	for key, value := range raw {
		if _, denied := configAPIDeniedWidgetFields[key]; denied {
			continue
		}

		if _, ok := allowed[key]; !ok {
			continue
		}

		if configAPIIsScalar(value) {
			out[key] = value
		} else if list, ok := value.([]any); ok && configAPIIsScalarList(list) {
			out[key] = list
		}
	}
}

func configAPISanitizeBookmarkGroups(value any) []any {
	groups, ok := value.([]any)
	if !ok {
		return nil
	}

	out := make([]any, 0, len(groups))

	for _, group := range groups {
		groupMap, ok := group.(map[string]any)
		if !ok {
			continue
		}

		sanitizedGroup := make(map[string]any)
		configAPISanitizeScalarFields(groupMap, configAPIAllowedBookmarkGroupFields, sanitizedGroup)

		if color, ok := configAPISanitizeColor(groupMap["color"]); ok {
			sanitizedGroup["color"] = color
		}

		links, ok := groupMap["links"].([]any)
		if !ok {
			out = append(out, sanitizedGroup)
			continue
		}

		sanitizedLinks := make([]any, 0, len(links))

		for _, link := range links {
			linkMap, ok := link.(map[string]any)
			if !ok {
				continue
			}

			sanitizedLink := make(map[string]any)
			configAPISanitizeScalarFields(linkMap, configAPIAllowedBookmarkLinkFields, sanitizedLink)

			if icon, ok := configAPISanitizeIcon(linkMap["icon"]); ok {
				sanitizedLink["icon"] = icon
			}

			sanitizedLinks = append(sanitizedLinks, sanitizedLink)
		}

		sanitizedGroup["links"] = sanitizedLinks
		out = append(out, sanitizedGroup)
	}

	return out
}

func configAPISanitizeMonitorSites(value any) []any {
	sites, ok := value.([]any)
	if !ok {
		return nil
	}

	out := make([]any, 0, len(sites))

	for _, site := range sites {
		siteMap, ok := site.(map[string]any)
		if !ok {
			continue
		}

		sanitizedSite := make(map[string]any)
		configAPISanitizeScalarFields(siteMap, configAPIAllowedMonitorSiteFields, sanitizedSite)

		if icon, ok := configAPISanitizeIcon(siteMap["icon"]); ok {
			sanitizedSite["icon"] = icon
		}

		out = append(out, sanitizedSite)
	}

	return out
}

func configAPISanitizeWidgetMap(raw map[string]any) configAPIWidget {
	out := make(configAPIWidget, len(raw))
	widgetType, _ := raw["type"].(string)

	configAPISanitizeScalarFields(raw, configAPIAllowedWidgetFields, out)

	if icon, ok := configAPISanitizeIcon(raw["icon"]); ok {
		out["icon"] = icon
	}

	if color, ok := configAPISanitizeColor(raw["color"]); ok {
		out["color"] = color
	}

	// Nested structures whose items are rendered as anchors in the page HTML
	// and are therefore safe to expose, but only for the widget types they
	// belong to.
	switch widgetType {
	case "bookmarks":
		if groups := configAPISanitizeBookmarkGroups(raw["groups"]); groups != nil {
			out["groups"] = groups
		}
	case "monitor":
		if sites := configAPISanitizeMonitorSites(raw["sites"]); sites != nil {
			out["sites"] = sites
		}
	}

	return out
}

func configAPISanitizeWidget(w widget) (configAPIWidget, error) {
	serialized, err := yaml.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("serializing widget: %w", err)
	}

	var raw map[string]any
	if err := yaml.Unmarshal(serialized, &raw); err != nil {
		return nil, fmt.Errorf("deserializing widget: %w", err)
	}

	sanitized := configAPISanitizeWidgetMap(raw)
	sanitized["id"] = w.GetID()

	// Container widgets hold nested widgets whose IDs are not part of the
	// serialized YAML, so handle them separately.
	var nested widgets
	switch container := w.(type) {
	case *groupWidget:
		nested = container.Widgets
	case *splitColumnWidget:
		nested = container.Widgets
	}

	if nested != nil {
		sanitizedNested, err := configAPISanitizeWidgets(nested)
		if err != nil {
			return nil, err
		}

		sanitized["widgets"] = sanitizedNested
	}

	return sanitized, nil
}

func configAPISanitizeWidgets(ws widgets) ([]configAPIWidget, error) {
	out := make([]configAPIWidget, 0, len(ws))

	for _, w := range ws {
		sanitized, err := configAPISanitizeWidget(w)
		if err != nil {
			return nil, err
		}

		out = append(out, sanitized)
	}

	return out, nil
}

func (a *application) buildConfigAPIPayload() ([]byte, error) {
	response := configAPIResponse{
		BaseURL: a.Config.Server.BaseURL,
		Pages:   make([]configAPIPage, 0, len(a.Config.Pages)),
	}

	for p := range a.Config.Pages {
		page := &a.Config.Pages[p]

		out := configAPIPage{
			Title:                  page.Title,
			Slug:                   page.Slug,
			Width:                  page.Width,
			DesktopNavigationWidth: page.DesktopNavigationWidth,
			ShowMobileHeader:       page.ShowMobileHeader,
			HideDesktopNavigation:  page.HideDesktopNavigation,
			CenterVertically:       page.CenterVertically,
			PrimaryColumnIndex:     page.PrimaryColumnIndex,
			Columns:                make([]configAPIColumn, 0, len(page.Columns)),
		}

		headWidgets, err := configAPISanitizeWidgets(page.HeadWidgets)
		if err != nil {
			return nil, fmt.Errorf("page %q: %w", page.Title, err)
		}
		out.HeadWidgets = headWidgets

		for c := range page.Columns {
			column := configAPIColumn{Size: page.Columns[c].Size}

			columnWidgets, err := configAPISanitizeWidgets(page.Columns[c].Widgets)
			if err != nil {
				return nil, fmt.Errorf("page %q: %w", page.Title, err)
			}
			column.Widgets = columnWidgets

			out.Columns = append(out.Columns, column)
		}

		response.Pages = append(response.Pages, out)
	}

	return json.Marshal(response)
}

func configAPIIfNoneMatchMatches(header string, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		candidate = strings.TrimPrefix(candidate, "W/")

		if candidate == "*" || candidate == etag {
			return true
		}
	}

	return false
}

func (a *application) handleConfigAPIRequest(w http.ResponseWriter, r *http.Request) {
	if a.handleUnauthorizedResponse(w, r, showUnauthorizedJSON) {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", a.configAPIETag)

	if configAPIIfNoneMatchMatches(r.Header.Get("If-None-Match"), a.configAPIETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Write(a.parsedConfigAPI)
}
