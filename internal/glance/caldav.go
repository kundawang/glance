package glance

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// This file implements the read-only CalDAV (RFC 4791) event source used by
// the calendar widget. A single REPORT calendar-query request with a
// time-range filter is issued against the calendar collection URL and the
// returned iCalendar payloads are expanded locally. The server is never
// written to.
//
// Credentials are sent exclusively via the Authorization header. They are
// never included in the request URL, in error messages, in log output or in
// any cache key (the widget cache is keyed by widget instance only), and they
// are never passed to the template.

const calDAVMaxResponseBytes = 10 << 20

type calDAVMultistatusXml struct {
	Responses []struct {
		PropStats []struct {
			Prop struct {
				CalendarData string `xml:"calendar-data"`
			} `xml:"prop"`
		} `xml:"propstat"`
	} `xml:"response"`
}

// fetchCalDAVCalendarData issues a calendar-query REPORT for the given window
// and returns the raw iCalendar payloads of the matching events.
func fetchCalDAVCalendarData(
	ctx context.Context,
	client requestDoer,
	calendarURL string,
	username string,
	password string,
	windowStart time.Time,
	windowEnd time.Time,
) ([]string, error) {
	// the time-range is sent in UTC, the window itself is computed in the
	// display timezone by the caller
	query := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <C:calendar-data/>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="%s" end="%s"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>`,
		windowStart.UTC().Format("20060102T150405Z"),
		windowEnd.UTC().Format("20060102T150405Z"),
	)

	request, err := http.NewRequestWithContext(ctx, "REPORT", calendarURL, strings.NewReader(query))
	if err != nil {
		return nil, fmt.Errorf("creating calendar query request: %w", err)
	}

	request.Header.Set("Content-Type", "application/xml; charset=utf-8")
	request.Header.Set("Depth", "1")

	if username != "" || password != "" {
		request.SetBasicAuth(username, password)
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("sending calendar query: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, calDAVMaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("reading calendar server response: %w", err)
	}

	if response.StatusCode != http.StatusMultiStatus && response.StatusCode != http.StatusOK {
		truncatedBody, _ := limitStringLength(string(body), 256)

		// deliberately does not include the request URL or any headers so
		// that credentials can never leak into logs or the rendered error
		return nil, fmt.Errorf(
			"unexpected status code %d from calendar server, response: %s",
			response.StatusCode,
			truncatedBody,
		)
	}

	var multistatus calDAVMultistatusXml
	if err := xml.Unmarshal(body, &multistatus); err != nil {
		return nil, fmt.Errorf("parsing calendar server response: %w", err)
	}

	payloads := make([]string, 0, len(multistatus.Responses))

	for i := range multistatus.Responses {
		for j := range multistatus.Responses[i].PropStats {
			data := strings.TrimSpace(multistatus.Responses[i].PropStats[j].Prop.CalendarData)
			if data != "" {
				payloads = append(payloads, data)
			}
		}
	}

	return payloads, nil
}

// expandCalDAVPayloads parses and expands the given iCalendar payloads into
// the set of events visible within the window. Events that fail to parse are
// skipped and reported as partial content so that the rest of the calendar
// remains visible.
func expandCalDAVPayloads(
	payloads []string,
	windowStart time.Time,
	windowEnd time.Time,
	loc *time.Location,
	hourFormat string,
) ([]calendarEvent, error) {
	var allEvents []*icalEvent
	var parseErrors []error

	for _, payload := range payloads {
		events, err := parseICalendar(payload, loc)
		if err != nil {
			parseErrors = append(parseErrors, err)
		}

		allEvents = append(allEvents, events...)
	}

	expanded := expandICalEvents(allEvents, windowStart, windowEnd, loc)

	for i := range expanded {
		expanded[i].computeLabels(hourFormat)
	}

	if len(parseErrors) > 0 {
		return expanded, fmt.Errorf("%w: %v", errPartialContent, errors.Join(parseErrors...))
	}

	return expanded, nil
}

// sortCalendarEventsStably sorts events by start time with deterministic
// tie-breaks so that the rendered order is stable between updates.
func sortCalendarEventsStably(events []calendarEvent) {
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].Start.Equal(events[j].Start) {
			return events[i].Start.Before(events[j].Start)
		}

		if events[i].Summary != events[j].Summary {
			return events[i].Summary < events[j].Summary
		}

		return events[i].uid < events[j].uid
	})
}
