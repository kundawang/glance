package glance

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func wrapICal(events ...string) string {
	return "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//glance-test//fake-caldav//EN\n" +
		strings.Join(events, "") +
		"END:VCALENDAR\n"
}

func vevent(lines ...string) string {
	return "BEGIN:VEVENT\n" + strings.Join(lines, "\n") + "\nEND:VEVENT\n"
}

func wrapMultistatus(payloads ...string) string {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">` + "\n")

	for i, payload := range payloads {
		sb.WriteString(fmt.Sprintf(`<response>
  <href>/calendars/user/personal/%d.ics</href>
  <propstat>
    <prop>
      <C:calendar-data>%s</C:calendar-data>
    </prop>
    <status>HTTP/1.1 200 OK</status>
  </propstat>
</response>
`, i, payload))
	}

	sb.WriteString(`</multistatus>`)

	return sb.String()
}

func mustLoadLocation(t *testing.T, name string) *time.Location {
	t.Helper()

	location, err := time.LoadLocation(name)
	if err != nil {
		t.Fatalf("loading location %s: %v", name, err)
	}

	return location
}

func TestCalendarWidgetCalDAV(t *testing.T) {
	const username = "secret-user-7f3"
	const password = "secret-pass-9z2"

	shanghai := mustLoadLocation(t, "Asia/Shanghai")
	newYork := mustLoadLocation(t, "America/New_York")

	now := time.Now().In(shanghai)
	windowStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, shanghai)
	at := func(days, hour, minute int) time.Time {
		return windowStart.AddDate(0, 0, days).Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
	}
	icalTime := func(t time.Time) string { return t.Format("20060102T150405") }

	// a cross-timezone event: 21:00 in Shanghai is sent by the server as a
	// wall-clock time in America/New_York and must be displayed back at
	// exactly 21:00 Shanghai time
	nyCallInstant := at(3, 21, 0)

	payloads := []string{
		wrapICal(vevent(
			"UID:single-1",
			"SUMMARY:Single meeting",
			"DTSTART;TZID=Asia/Shanghai:"+icalTime(at(1, 10, 0)),
			"DTEND;TZID=Asia/Shanghai:"+icalTime(at(1, 11, 0)),
		)),
		wrapICal(vevent(
			"UID:weekly-1",
			"SUMMARY:Weekly sync",
			"DTSTART;TZID=Asia/Shanghai:"+icalTime(at(2, 14, 0)),
			"DTEND;TZID=Asia/Shanghai:"+icalTime(at(2, 14, 30)),
			"RRULE:FREQ=WEEKLY",
		)),
		wrapICal(vevent(
			"UID:cancelled-1",
			"SUMMARY:Cancelled meeting",
			"STATUS:CANCELLED",
			"DTSTART;TZID=Asia/Shanghai:"+icalTime(at(1, 12, 0)),
			"DTEND;TZID=Asia/Shanghai:"+icalTime(at(1, 13, 0)),
		)),
		wrapICal(vevent(
			"UID:ny-1",
			"SUMMARY:NY call",
			"DTSTART;TZID=America/New_York:"+icalTime(nyCallInstant.In(newYork)),
			"DTEND;TZID=America/New_York:"+icalTime(nyCallInstant.In(newYork).Add(time.Hour)),
		)),
		wrapICal(vevent(
			"UID:late-1",
			"SUMMARY:Late night deploy",
			"DTSTART;TZID=Asia/Shanghai:"+icalTime(at(4, 23, 0)),
			"DTEND;TZID=Asia/Shanghai:"+icalTime(at(5, 1, 0)),
		)),
		wrapICal(vevent(
			"UID:allday-1",
			"SUMMARY:Public holiday",
			"DTSTART;VALUE=DATE:"+at(5, 0, 0).Format("20060102"),
		)),
	}

	var sawReport atomic.Bool
	var requestBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "REPORT" {
			t.Errorf("expected REPORT request, got %s", r.Method)
		}

		if depth := r.Header.Get("Depth"); depth != "1" {
			t.Errorf("expected Depth: 1 header, got %q", depth)
		}

		user, pass, ok := r.BasicAuth()
		if !ok || user != username || pass != password {
			t.Errorf("invalid basic auth credentials: ok=%v user=%q", ok, user)
		}

		body, _ := io.ReadAll(r.Body)
		requestBody = string(body)
		sawReport.Store(true)

		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		fmt.Fprint(w, wrapMultistatus(payloads...))
	}))
	defer server.Close()

	widget := &calendarWidget{
		CaldavURL:       server.URL,
		CaldavUsername:  username,
		CaldavPassword:  password,
		CaldavDaysAhead: 10,
		Timezone:        "Asia/Shanghai",
	}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initializing widget: %v", err)
	}

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("widget update returned an error: %v", widget.Error)
	}

	if !sawReport.Load() {
		t.Fatal("calendar server did not receive a REPORT request")
	}

	// the time window must be queried in UTC covering the display-timezone
	// window
	expectedStart := windowStart.UTC().Format("20060102T150405Z")
	expectedEnd := windowStart.AddDate(0, 0, 10).UTC().Format("20060102T150405Z")

	if !strings.Contains(requestBody, `start="`+expectedStart+`"`) {
		t.Errorf("request body does not contain the expected window start %s:\n%s", expectedStart, requestBody)
	}

	if !strings.Contains(requestBody, `end="`+expectedEnd+`"`) {
		t.Errorf("request body does not contain the expected window end %s:\n%s", expectedEnd, requestBody)
	}

	expectedSummaries := []string{
		"Single meeting",
		"Weekly sync",
		"NY call",
		"Late night deploy",
		"Public holiday",
		"Weekly sync", // second occurrence of the weekly event
	}

	if len(widget.Events) != len(expectedSummaries) {
		t.Fatalf("expected %d events, got %d: %+v", len(expectedSummaries), len(widget.Events), widget.Events)
	}

	for i, summary := range expectedSummaries {
		if widget.Events[i].Summary != summary {
			t.Errorf("event %d: expected summary %q, got %q", i, summary, widget.Events[i].Summary)
		}
	}

	// events must be sorted by start time
	for i := 1; i < len(widget.Events); i++ {
		if widget.Events[i].Start.Before(widget.Events[i-1].Start) {
			t.Errorf("events are not sorted by start time at index %d", i)
		}
	}

	// the cross-timezone event must be displayed in the display timezone
	if !widget.Events[2].Start.Equal(nyCallInstant) {
		t.Errorf("NY call: expected start %v, got %v", nyCallInstant, widget.Events[2].Start)
	}

	// the cross-midnight event must show both days
	lateNight := widget.Events[3]
	if !strings.Contains(lateNight.TimeLabel, "11:00pm") ||
		!strings.Contains(lateNight.TimeLabel, at(5, 1, 0).Format("Mon, Jan 2")) {
		t.Errorf("cross-midnight event has unexpected time label %q", lateNight.TimeLabel)
	}

	// the all-day event must be marked as such
	if !widget.Events[4].AllDay || widget.Events[4].TimeLabel != "All day" {
		t.Errorf("all-day event: AllDay=%v TimeLabel=%q", widget.Events[4].AllDay, widget.Events[4].TimeLabel)
	}

	if widget.EventsUpdatedAt.IsZero() {
		t.Error("expected EventsUpdatedAt to be set")
	}

	// credentials must never appear in the rendered output
	rendered := string(widget.Render())

	if strings.Contains(rendered, password) || strings.Contains(rendered, username) {
		t.Error("rendered widget HTML contains credentials")
	}

	if !strings.Contains(rendered, "Single meeting") {
		t.Error("rendered widget HTML does not contain the expected event")
	}

	if strings.Contains(rendered, "Cancelled meeting") {
		t.Error("rendered widget HTML contains a cancelled event")
	}
}

func TestCalDAVWeeklyRecurrencePreservesWallClockAcrossDST(t *testing.T) {
	shanghai := mustLoadLocation(t, "Asia/Shanghai")
	newYork := mustLoadLocation(t, "America/New_York")

	// the US switches to DST on March 8th 2026, in the middle of this weekly
	// series; the occurrences must stay at 9:00 New York wall-clock time,
	// which shifts the displayed Shanghai time from 22:00 to 21:00
	payload := wrapICal(vevent(
		"UID:dst-weekly",
		"SUMMARY:NY standup",
		"DTSTART;TZID=America/New_York:20260302T090000",
		"DTEND;TZID=America/New_York:20260302T093000",
		"RRULE:FREQ=WEEKLY;COUNT=3",
	))

	windowStart := time.Date(2026, 3, 1, 0, 0, 0, 0, shanghai)
	windowEnd := time.Date(2026, 3, 22, 0, 0, 0, 0, shanghai)

	events, err := expandCalDAVPayloads([]string{payload}, windowStart, windowEnd, shanghai, "24h")
	if err != nil {
		t.Fatalf("expanding payloads: %v", err)
	}

	if len(events) != 3 {
		t.Fatalf("expected 3 occurrences, got %d: %+v", len(events), events)
	}

	expectedShanghaiHours := []int{22, 21, 21}
	expectedDays := []int{2, 9, 16}

	for i, event := range events {
		if event.Start.In(newYork).Hour() != 9 {
			t.Errorf("occurrence %d: expected 9:00 New York wall-clock time, got %v", i, event.Start.In(newYork))
		}

		if event.Start.Hour() != expectedShanghaiHours[i] || event.Start.Day() != expectedDays[i] {
			t.Errorf(
				"occurrence %d: expected %d:00 Shanghai on March %d, got %v",
				i, expectedShanghaiHours[i], expectedDays[i], event.Start,
			)
		}
	}
}

func TestCalDAVExdatesAndRecurrenceOverrides(t *testing.T) {
	shanghai := mustLoadLocation(t, "Asia/Shanghai")

	// a weekly series whose first occurrence is cancelled through a
	// RECURRENCE-ID override and whose second occurrence is excluded through
	// an EXDATE, leaving only the third one visible
	seriesWithCancellations := wrapICal(
		vevent(
			"UID:weekly-cancelled",
			"SUMMARY:Review",
			"DTSTART;TZID=Asia/Shanghai:20260302T090000",
			"DTEND;TZID=Asia/Shanghai:20260302T100000",
			"RRULE:FREQ=WEEKLY;COUNT=3",
			"EXDATE;TZID=Asia/Shanghai:20260309T090000",
		),
		vevent(
			"UID:weekly-cancelled",
			"SUMMARY:Review",
			"STATUS:CANCELLED",
			"RECURRENCE-ID;TZID=Asia/Shanghai:20260302T090000",
			"DTSTART;TZID=Asia/Shanghai:20260302T090000",
			"DTEND;TZID=Asia/Shanghai:20260302T100000",
		),
	)

	// a weekly series whose first occurrence is moved to a different time
	// and renamed through a RECURRENCE-ID override
	seriesWithMovedOccurrence := wrapICal(
		vevent(
			"UID:weekly-moved",
			"SUMMARY:Standup",
			"DTSTART;TZID=Asia/Shanghai:20260303T090000",
			"DTEND;TZID=Asia/Shanghai:20260303T091500",
			"RRULE:FREQ=WEEKLY;COUNT=2",
		),
		vevent(
			"UID:weekly-moved",
			"SUMMARY:Moved standup",
			"RECURRENCE-ID;TZID=Asia/Shanghai:20260303T090000",
			"DTSTART;TZID=Asia/Shanghai:20260303T110000",
			"DTEND;TZID=Asia/Shanghai:20260303T111500",
		),
	)

	windowStart := time.Date(2026, 3, 1, 0, 0, 0, 0, shanghai)
	windowEnd := time.Date(2026, 3, 22, 0, 0, 0, 0, shanghai)

	events, err := expandCalDAVPayloads(
		[]string{seriesWithCancellations, seriesWithMovedOccurrence},
		windowStart, windowEnd, shanghai, "24h",
	)
	if err != nil {
		t.Fatalf("expanding payloads: %v", err)
	}

	type expectation struct {
		summary string
		day     int
		hour    int
	}

	expected := []expectation{
		{"Moved standup", 3, 11},
		{"Standup", 10, 9},
		{"Review", 16, 9},
	}

	if len(events) != len(expected) {
		t.Fatalf("expected %d events, got %d: %+v", len(expected), len(events), events)
	}

	for i, want := range expected {
		event := events[i]

		if event.Summary != want.summary || event.Start.Day() != want.day || event.Start.Hour() != want.hour {
			t.Errorf(
				"event %d: expected %q on March %d at %d:00, got %q at %v",
				i, want.summary, want.day, want.hour, event.Summary, event.Start,
			)
		}
	}
}

func TestCalendarWidgetKeepsEventsOnUpdateFailure(t *testing.T) {
	var fail atomic.Bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		start := time.Now().Add(2 * time.Hour)
		payload := wrapICal(vevent(
			"UID:upcoming-1",
			"SUMMARY:Upcoming event",
			"DTSTART:"+start.UTC().Format("20060102T150405Z"),
			"DTEND:"+start.Add(time.Hour).UTC().Format("20060102T150405Z"),
		))

		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		fmt.Fprint(w, wrapMultistatus(payload))
	}))
	defer server.Close()

	widget := &calendarWidget{CaldavURL: server.URL}

	if err := widget.initialize(); err != nil {
		t.Fatalf("initializing widget: %v", err)
	}

	widget.update(context.Background())

	if widget.Error != nil {
		t.Fatalf("initial update returned an error: %v", widget.Error)
	}

	if len(widget.Events) != 1 {
		t.Fatalf("expected 1 event after the initial update, got %d", len(widget.Events))
	}

	firstUpdatedAt := widget.EventsUpdatedAt

	fail.Store(true)
	widget.update(context.Background())

	if widget.Error == nil {
		t.Error("expected an error after the failed update")
	}

	if len(widget.Events) != 1 || widget.Events[0].Summary != "Upcoming event" {
		t.Errorf("expected the previous events to be kept after a failed update, got %+v", widget.Events)
	}

	if !widget.EventsUpdatedAt.Equal(firstUpdatedAt) {
		t.Errorf("expected EventsUpdatedAt to remain %v, got %v", firstUpdatedAt, widget.EventsUpdatedAt)
	}

	// the stale events must still be rendered along with the update time
	rendered := string(widget.Render())

	if !strings.Contains(rendered, "Upcoming event") {
		t.Error("rendered widget no longer contains the previous events")
	}

	if !strings.Contains(rendered, "Updated") {
		t.Error("rendered widget does not show the last update time")
	}
}

func TestCalendarWidgetRejectsCredentialsInURL(t *testing.T) {
	widget := &calendarWidget{
		CaldavURL: "https://user:password@example.com/caldav/",
	}

	if err := widget.initialize(); err == nil {
		t.Fatal("expected an error when credentials are included in the URL")
	}
}
