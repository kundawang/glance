package glance

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/url"
	"time"

	_ "time/tzdata"
)

var calendarWidgetTemplate = mustParseTemplate("calendar.html", "widget-base.html")

var calendarWeekdaysToInt = map[string]time.Weekday{
	"sunday":    time.Sunday,
	"monday":    time.Monday,
	"tuesday":   time.Tuesday,
	"wednesday": time.Wednesday,
	"thursday":  time.Thursday,
	"friday":    time.Friday,
	"saturday":  time.Saturday,
}

type calendarWidget struct {
	widgetBase     `yaml:",inline"`
	FirstDayOfWeek string        `yaml:"first-day-of-week"`
	FirstDay       int           `yaml:"-"`
	cachedHTML     template.HTML `yaml:"-"`

	// Optional read-only CalDAV event source. The credentials are only ever
	// used for the Authorization header of the calendar query and are never
	// rendered, logged or used as part of a cache key.
	CaldavURL       string `yaml:"caldav-url"`
	CaldavUsername  string `yaml:"caldav-username"`
	CaldavPassword  string `yaml:"caldav-password"`
	CaldavDaysAhead int    `yaml:"caldav-days-ahead"`
	Timezone        string `yaml:"timezone"`
	HourFormat      string `yaml:"hour-format"`
	CollapseAfter   int    `yaml:"collapse-after"`

	location        *time.Location  `yaml:"-"`
	Events          []calendarEvent `yaml:"-"`
	EventsUpdatedAt time.Time       `yaml:"-"`
}

func (widget *calendarWidget) initialize() error {
	widget.withTitle("Calendar").withError(nil)

	if widget.FirstDayOfWeek == "" {
		widget.FirstDayOfWeek = "monday"
	} else if _, ok := calendarWeekdaysToInt[widget.FirstDayOfWeek]; !ok {
		return errors.New("invalid first day of week")
	}

	widget.FirstDay = int(calendarWeekdaysToInt[widget.FirstDayOfWeek])

	if widget.Timezone == "" {
		widget.location = time.Local
	} else {
		location, err := time.LoadLocation(widget.Timezone)
		if err != nil {
			return fmt.Errorf("invalid timezone: %v", err)
		}

		widget.location = location
	}

	if widget.HourFormat == "" {
		widget.HourFormat = "12h"
	} else if widget.HourFormat != "12h" && widget.HourFormat != "24h" {
		return errors.New("hour-format must be either 12h or 24h")
	}

	if widget.CaldavURL != "" {
		parsed, err := url.Parse(widget.CaldavURL)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return errors.New("caldav-url must be a valid absolute URL")
		}

		if parsed.User != nil {
			// credentials in the URL would end up in redirect targets, error
			// messages and server logs, force them into the dedicated fields
			return errors.New("credentials must not be included in caldav-url, use caldav-username and caldav-password instead")
		}

		if widget.CaldavDaysAhead == 0 {
			widget.CaldavDaysAhead = 7
		} else if widget.CaldavDaysAhead < 1 || widget.CaldavDaysAhead > 92 {
			return errors.New("caldav-days-ahead must be between 1 and 92")
		}

		if widget.CollapseAfter == 0 || widget.CollapseAfter < -1 {
			widget.CollapseAfter = 5
		}

		widget.withCacheDuration(30 * time.Minute)
	} else {
		// without an event source the widget is rendered entirely on the
		// client and never needs to update
		widget.cachedHTML = widget.renderTemplate(widget, calendarWidgetTemplate)
	}

	return nil
}

func (widget *calendarWidget) HasEventsSource() bool {
	return widget.CaldavURL != ""
}

func (widget *calendarWidget) update(ctx context.Context) {
	if !widget.HasEventsSource() {
		return
	}

	// the window is computed in the display timezone and spans from the
	// start of today to the end of the last requested day, so events which
	// started yesterday and are still ongoing (e.g. ones spanning midnight)
	// are included through the overlap check
	now := time.Now().In(widget.location)
	windowStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, widget.location)
	windowEnd := windowStart.AddDate(0, 0, widget.CaldavDaysAhead)

	payloads, err := fetchCalDAVCalendarData(
		ctx, defaultHTTPClient,
		widget.CaldavURL, widget.CaldavUsername, widget.CaldavPassword,
		windowStart, windowEnd,
	)
	if err != nil {
		// keep the previously fetched events along with their last
		// successful update time rather than blanking the widget
		widget.withError(err).scheduleEarlyUpdate()
		return
	}

	events, err := expandCalDAVPayloads(payloads, windowStart, windowEnd, widget.location, widget.HourFormat)
	if err != nil && !errors.Is(err, errPartialContent) {
		widget.withError(err).scheduleEarlyUpdate()
		return
	}

	widget.Events = events
	widget.EventsUpdatedAt = time.Now()
	widget.withError(nil)

	if err != nil {
		widget.withNotice(err)
	} else {
		widget.withNotice(nil)
	}

	widget.scheduleNextUpdate()
}

func (widget *calendarWidget) Render() template.HTML {
	if !widget.HasEventsSource() {
		return widget.cachedHTML
	}

	return widget.renderTemplate(widget, calendarWidgetTemplate)
}

type calendarEvent struct {
	uid       string
	Summary   string
	Start     time.Time
	End       time.Time
	AllDay    bool
	DayLabel  string
	TimeLabel string
}

func (event *calendarEvent) computeLabels(hourFormat string) {
	event.DayLabel = event.Start.Format("Mon, Jan 2")

	formatTime := func(t time.Time) string {
		if hourFormat == "24h" {
			return t.Format("15:04")
		}

		return t.Format("3:04pm")
	}

	switch {
	case event.AllDay:
		if event.End.Sub(event.Start) <= 24*time.Hour {
			event.TimeLabel = "All day"
		} else {
			// the end of an all-day event is exclusive, show the last day
			event.TimeLabel = "until " + event.End.Add(-time.Nanosecond).Format("Mon, Jan 2")
		}
	case sameCalendarDay(event.Start, event.End):
		event.TimeLabel = formatTime(event.Start) + " – " + formatTime(event.End)
	default:
		// the event spans midnight, include the end day to make that clear
		event.TimeLabel = formatTime(event.Start) + " – " + event.End.Format("Mon, Jan 2") + " " + formatTime(event.End)
	}
}

func sameCalendarDay(a, b time.Time) bool {
	// an event ending exactly at midnight is considered to end on the day it
	// started
	if b.IsZero() || b.Equal(a) {
		return true
	}

	end := b
	if b.Sub(a) > 0 {
		end = b.Add(-time.Nanosecond)
	}

	ay, am, ad := a.Date()
	ey, em, ed := end.Date()

	return ay == ey && am == em && ad == ed
}
