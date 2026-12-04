package glance

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

var alertmanagerWidgetTemplate = mustParseTemplate("alertmanager.html", "widget-base.html")

const (
	alertmanagerDefaultLimit       = 10
	alertmanagerDefaultPageLimit   = 100
	alertmanagerMaxPages           = 100
	alertmanagerDefaultCache       = 5 * time.Minute
	alertmanagerDefaultCollapse    = 5
	alertmanagerAlertStateFiring   = "firing"
	alertmanagerAlertStateResolved = "resolved"
)

// alertmanagerSeverities is ordered from most to least severe so that the
// highest known severity of a merged alert can be picked deterministically.
var alertmanagerSeverities = []string{"critical", "warning", "info", "none"}

type alertmanagerWidget struct {
	widgetBase    `yaml:",inline"`
	InstanceURL   string                `yaml:"instance-url"`
	Token         string                `yaml:"token"`
	Filter        string                `yaml:"filter"`
	Limit         int                   `yaml:"limit"`
	CollapseAfter int                   `yaml:"collapse-after"`
	Alerts        alertmanagerAlertList `yaml:"-"`
	lastSuccessAt time.Time             `yaml:"-"`
	stale         bool                  `yaml:"-"`
	staleError    string                `yaml:"-"`
}

func (widget *alertmanagerWidget) initialize() error {
	widget.withTitle("Alertmanager").withCacheDuration(alertmanagerDefaultCache)

	if widget.InstanceURL == "" {
		return fmt.Errorf("alertmanager widget requires an instance-url")
	}

	instanceURL, err := url.Parse(widget.InstanceURL)
	if err != nil {
		return fmt.Errorf("invalid instance-url: %w", err)
	}

	if instanceURL.Scheme != "http" && instanceURL.Scheme != "https" {
		return fmt.Errorf("invalid instance-url %q: scheme must be http or https", widget.InstanceURL)
	}

	if instanceURL.Host == "" {
		return fmt.Errorf("invalid instance-url %q: missing host", widget.InstanceURL)
	}

	widget.InstanceURL = strings.TrimRight(widget.InstanceURL, "/")

	if widget.Limit == 0 {
		widget.Limit = alertmanagerDefaultLimit
	} else if widget.Limit < -1 {
		widget.Limit = alertmanagerDefaultLimit
	}

	if widget.CollapseAfter == 0 || widget.CollapseAfter < -1 {
		widget.CollapseAfter = alertmanagerDefaultCollapse
	}

	return nil
}

func (widget *alertmanagerWidget) update(ctx context.Context) {
	alerts, err := fetchAlertmanagerAlerts(ctx, widget.InstanceURL, widget.Token, widget.Filter, defaultHTTPClient)

	if err != nil {
		// Keep showing the last successful result, marked as stale, instead of
		// replacing the list with an error page.
		if widget.lastSuccessAt.IsZero() {
			widget.canContinueUpdateAfterHandlingErr(err)
			return
		}

		widget.scheduleEarlyUpdate()
		widget.stale = true
		widget.staleError = err.Error()
		return
	}

	alerts = widget.applyLimit(alerts)

	widget.Alerts = alerts
	widget.lastSuccessAt = time.Now()
	widget.stale = false
	widget.staleError = ""
	widget.scheduleNextUpdate()
	widget.withError(nil)
	widget.withNotice(nil)
}

func (widget *alertmanagerWidget) applyLimit(alerts alertmanagerAlertList) alertmanagerAlertList {
	if widget.Limit == -1 || len(alerts) <= widget.Limit {
		return alerts
	}

	return alerts[:widget.Limit]
}

func (widget *alertmanagerWidget) Render() template.HTML {
	return widget.renderTemplate(widget, alertmanagerWidgetTemplate)
}

// Stale reports whether the currently displayed alerts are from a previous
// successful fetch because the latest attempt to reach the API failed.
func (widget *alertmanagerWidget) Stale() bool {
	return widget.stale
}

// LastSuccessAt is used by the template to show when the displayed data was
// last fetched from the API.
func (widget *alertmanagerWidget) LastSuccessAt() time.Time {
	return widget.lastSuccessAt
}

// StaleError is used by the template to render the stale-data banner.
func (widget *alertmanagerWidget) StaleError() string {
	return widget.staleError
}

type alertmanagerAlertJson struct {
	Annotations map[string]string `json:"annotations"`
	Labels      map[string]string `json:"labels"`
	StartsAt    string            `json:"startsAt"`
	Status      struct {
		State       string   `json:"state"`
		SilencedBy  []string `json:"silencedBy"`
		InhibitedBy []string `json:"inhibitedBy"`
	} `json:"status"`
	Fingerprint  string `json:"fingerprint"`
	GeneratorURL string `json:"generatorURL"`
}

type alertmanagerAlert struct {
	Fingerprint string
	Severity    string
	Summary     string
	Description string
	StartsAt    time.Time
	URL         string
	Silenced    bool
	Inhibited   bool
	Labels      map[string]string
	Occurrences int
}

type alertmanagerAlertList []alertmanagerAlert

// sortBySeverityThenTime puts the most severe and most recently firing alerts
// first. Ordering is fully deterministic so the list does not reshuffle
// between updates.
func (a alertmanagerAlertList) sortBySeverityThenTime() {
	severityRank := func(severity string) int {
		for i, known := range alertmanagerSeverities {
			if severity == known {
				return i
			}
		}

		return len(alertmanagerSeverities)
	}

	sort.Slice(a, func(i, j int) bool {
		ri, rj := severityRank(a[i].Severity), severityRank(a[j].Severity)
		if ri != rj {
			return ri < rj
		}

		if !a[i].StartsAt.Equal(a[j].StartsAt) {
			return a[i].StartsAt.After(a[j].StartsAt)
		}

		return a[i].Fingerprint < a[j].Fingerprint
	})
}

// fetchAlertmanagerAlerts pages through the Alertmanager v2 alerts API, keeps
// only firing alerts, merges duplicates sharing the same fingerprint and
// returns a stable, sorted list. The token is sent exclusively as an
// Authorization header on the server-side request and is never part of the
// URL, query string or any logged message.
func fetchAlertmanagerAlerts(ctx context.Context, instanceURL, token, filter string, client requestDoer) (alertmanagerAlertList, error) {
	return fetchAlertmanagerAlertsPaged(ctx, instanceURL, token, filter, client, alertmanagerDefaultPageLimit)
}

func fetchAlertmanagerAlertsPaged(ctx context.Context, instanceURL, token, filter string, client requestDoer, pageLimit int) (alertmanagerAlertList, error) {
	merged := make(map[string]*alertmanagerAlert)
	order := make([]string, 0)

	for offset, page := 0, 0; page < alertmanagerMaxPages; page++ {
		requestURL := fmt.Sprintf("%s/api/v2/alerts?limit=%d&offset=%d", instanceURL, pageLimit, offset)

		if filter != "" {
			requestURL += "&filter=" + url.QueryEscape(filter)
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if err != nil {
			return nil, err
		}

		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}

		pageAlerts, err := decodeAlertmanagerPage(client, request)
		if err != nil {
			return nil, err
		}

		if len(pageAlerts) == 0 {
			break
		}

		for i := range pageAlerts {
			raw := pageAlerts[i]

			// Resolved alerts must never appear in the widget.
			if raw.Status.State == alertmanagerAlertStateResolved {
				continue
			}

			if raw.Status.State != alertmanagerAlertStateFiring {
				continue
			}

			startsAt, parseErr := time.Parse(time.RFC3339Nano, raw.StartsAt)
			if parseErr != nil {
				startsAt, parseErr = time.Parse(time.RFC3339, raw.StartsAt)
			}

			if parseErr != nil {
				return nil, fmt.Errorf("could not parse startsAt %q for alert %s: %w", raw.StartsAt, raw.Fingerprint, parseErr)
			}

			if existing, ok := merged[raw.Fingerprint]; ok {
				existing.Occurrences++
				// Keep the earliest start time and the most severe label
				// across duplicate entries.
				if startsAt.Before(existing.StartsAt) {
					existing.StartsAt = startsAt
				}

				if severityRankOf(raw.labelOr("severity", "")) < severityRankOf(existing.Severity) {
					existing.Severity = normalizeAlertmanagerSeverity(raw.labelOr("severity", ""))
				}

				continue
			}

			alert := alertmanagerAlert{
				Fingerprint: raw.Fingerprint,
				Severity:    normalizeAlertmanagerSeverity(raw.labelOr("severity", "")),
				Summary:     raw.annotationOr("summary", ""),
				Description: raw.annotationOr("description", ""),
				StartsAt:    startsAt,
				URL:         safeAlertmanagerURL(raw.GeneratorURL),
				Silenced:    len(raw.Status.SilencedBy) > 0,
				Inhibited:   len(raw.Status.InhibitedBy) > 0,
				Labels:      raw.Labels,
				Occurrences: 1,
			}

			if alert.Summary == "" {
				alert.Summary = raw.labelOr("alertname", "Alert")
			}

			merged[raw.Fingerprint] = &alert
			order = append(order, raw.Fingerprint)
		}

		if len(pageAlerts) < pageLimit {
			break
		}

		offset += pageLimit
	}

	alerts := make(alertmanagerAlertList, 0, len(order))

	for _, fingerprint := range order {
		alerts = append(alerts, *merged[fingerprint])
	}

	alerts.sortBySeverityThenTime()

	return alerts, nil
}

func decodeAlertmanagerPage(client requestDoer, request *http.Request) ([]alertmanagerAlertJson, error) {
	var alerts []alertmanagerAlertJson

	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code %d from Alertmanager", response.StatusCode)
	}

	if err := json.NewDecoder(response.Body).Decode(&alerts); err != nil {
		return nil, fmt.Errorf("could not decode Alertmanager response: %w", err)
	}

	return alerts, nil
}

func (raw alertmanagerAlertJson) labelOr(key, fallback string) string {
	if value, ok := raw.Labels[key]; ok && value != "" {
		return value
	}

	return fallback
}

func (raw alertmanagerAlertJson) annotationOr(key, fallback string) string {
	if value, ok := raw.Annotations[key]; ok && value != "" {
		return value
	}

	return fallback
}

func severityRankOf(severity string) int {
	normalized := normalizeAlertmanagerSeverity(severity)

	for i, known := range alertmanagerSeverities {
		if normalized == known {
			return i
		}
	}

	return len(alertmanagerSeverities)
}

func normalizeAlertmanagerSeverity(severity string) string {
	if severity == "" {
		return "none"
	}

	if slices.Contains(alertmanagerSeverities, severity) {
		return severity
	}

	return severity
}

// safeAlertmanagerURL only accepts http(s) links coming from the API so that a
// malicious or misconfigured instance cannot inject javascript: URLs into the
// rendered page.
func safeAlertmanagerURL(raw string) string {
	if raw == "" {
		return ""
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}

	return raw
}
