package glance

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// This file implements a minimal read-only iCalendar (RFC 5545) parser and
// recurrence expander, scoped to what the calendar widget needs in order to
// display events from a CalDAV server:
//
//   - VEVENT properties: UID, SUMMARY, DTSTART, DTEND, STATUS, RRULE, EXDATE,
//     RECURRENCE-ID
//   - RRULE frequencies DAILY, WEEKLY (incl. BYDAY), MONTHLY and YEARLY with
//     INTERVAL, COUNT and UNTIL
//   - cancellations via STATUS:CANCELLED, both for an entire series and for
//     single occurrences through RECURRENCE-ID
//
// Recurrences are expanded using calendar arithmetic in the event's own time
// zone so that the local wall-clock time of an occurrence is preserved across
// DST transitions (a 9am weekly event in America/New_York stays at 9am local
// when the offset changes). Adding fixed 24h/168h durations instead would
// shift the local time by an hour after a transition.

// Bounds the amount of occurrences generated for a single event so that a
// malformed or endless RRULE cannot expand indefinitely.
const maxIcalOccurrencesPerEvent = 500

type icalEvent struct {
	uid             string
	summary         string
	start           time.Time
	end             time.Time
	allDay          bool
	status          string
	recurrence      *icalRecurrence
	exDates         []time.Time
	recurrenceID    time.Time
	hasRecurrenceID bool
	parseErr        error
}

type icalRecurrence struct {
	freq     string
	interval int
	count    int
	until    time.Time
	hasUntil bool
	byDays   []time.Weekday
}

var icalWeekdayNames = map[string]time.Weekday{
	"SU": time.Sunday,
	"MO": time.Monday,
	"TU": time.Tuesday,
	"WE": time.Wednesday,
	"TH": time.Thursday,
	"FR": time.Friday,
	"SA": time.Saturday,
}

type icalProperty struct {
	name   string
	params map[string]string
	value  string
}

// unfoldICalLines splits the payload into content lines, joining folded
// (continuation) lines which start with a space or a horizontal tab.
func unfoldICalLines(data string) []string {
	raw := strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(raw))

	for _, line := range raw {
		if line == "" {
			continue
		}

		if (line[0] == ' ' || line[0] == '\t') && len(lines) > 0 {
			lines[len(lines)-1] += line[1:]
			continue
		}

		lines = append(lines, line)
	}

	return lines
}

// parseICalProperty parses a content line of the form
// NAME;PARAM=VALUE;PARAM="QUOTED:VALUE":value
func parseICalProperty(line string) icalProperty {
	prop := icalProperty{params: map[string]string{}}

	// find the first ':' that is not inside a quoted parameter value
	inQuotes := false
	colon := -1

	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case ':':
			if !inQuotes {
				colon = i
			}
		}

		if colon != -1 {
			break
		}
	}

	if colon == -1 {
		prop.name = strings.ToUpper(strings.TrimSpace(line))
		return prop
	}

	prop.value = line[colon+1:]

	parts := strings.Split(line[:colon], ";")
	prop.name = strings.ToUpper(strings.TrimSpace(parts[0]))

	for _, part := range parts[1:] {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}

		prop.params[strings.ToUpper(strings.TrimSpace(kv[0]))] = strings.Trim(strings.TrimSpace(kv[1]), `"`)
	}

	return prop
}

func unescapeICalText(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}

	var sb strings.Builder
	sb.Grow(len(value))

	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++

			switch value[i] {
			case 'n', 'N':
				sb.WriteByte('\n')
			case '\\', ',', ';':
				sb.WriteByte(value[i])
			default:
				sb.WriteByte(value[i])
			}

			continue
		}

		sb.WriteByte(value[i])
	}

	return sb.String()
}

// parseICalTime parses a DATE or DATE-TIME property value. The returned bool
// reports whether the value is a date-only (all-day) value. Values without an
// explicit zone or TZID ("floating" times) are interpreted in defaultLoc,
// which for our purposes is the widget's display timezone. An unknown TZID
// also falls back to defaultLoc rather than failing the entire event.
func parseICalTime(value string, params map[string]string, defaultLoc *time.Location) (time.Time, bool, error) {
	value = strings.TrimSpace(value)

	loc := defaultLoc
	if tzid, ok := params["TZID"]; ok && tzid != "" {
		if l, err := time.LoadLocation(tzid); err == nil {
			loc = l
		}
	}

	if len(value) == 8 || strings.EqualFold(params["VALUE"], "DATE") {
		t, err := time.ParseInLocation("20060102", value, loc)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("invalid date value %q", value)
		}

		return t, true, nil
	}

	if strings.HasSuffix(value, "Z") {
		t, err := time.Parse("20060102T150405Z", value)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("invalid UTC date-time value %q", value)
		}

		return t, false, nil
	}

	t, err := time.ParseInLocation("20060102T150405", value, loc)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("invalid date-time value %q", value)
	}

	return t, false, nil
}

func parseICalRecurrence(value string, loc *time.Location) (*icalRecurrence, error) {
	rule := &icalRecurrence{interval: 1}

	for _, part := range strings.Split(value, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid RRULE part %q", part)
		}

		key := strings.ToUpper(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])

		switch key {
		case "FREQ":
			rule.freq = strings.ToUpper(val)
		case "INTERVAL":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("invalid RRULE INTERVAL %q", val)
			}

			rule.interval = n
		case "COUNT":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("invalid RRULE COUNT %q", val)
			}

			rule.count = n
		case "UNTIL":
			until, allDay, err := parseICalTime(val, nil, loc)
			if err != nil {
				return nil, fmt.Errorf("invalid RRULE UNTIL: %v", err)
			}

			if allDay {
				// a date-only UNTIL includes the whole day
				until = until.AddDate(0, 0, 1).Add(-time.Nanosecond)
			}

			rule.until = until
			rule.hasUntil = true
		case "BYDAY":
			for _, day := range strings.Split(val, ",") {
				day = strings.ToUpper(strings.TrimSpace(day))

				weekday, ok := icalWeekdayNames[day]
				if !ok {
					return nil, fmt.Errorf("unsupported RRULE BYDAY value %q", day)
				}

				rule.byDays = append(rule.byDays, weekday)
			}
		default:
			// BYMONTH, BYSETPOS, WKST and other parts are currently not
			// supported and are ignored
		}
	}

	switch rule.freq {
	case "DAILY", "WEEKLY", "MONTHLY", "YEARLY":
	default:
		return nil, fmt.Errorf("unsupported RRULE FREQ %q", rule.freq)
	}

	return rule, nil
}

// parseICalendar parses all VEVENT components in an iCalendar payload. Events
// that fail to parse are skipped and reported through the returned error so
// that a single broken event doesn't discard the rest of the calendar.
func parseICalendar(data string, defaultLoc *time.Location) ([]*icalEvent, error) {
	lines := unfoldICalLines(data)

	var events []*icalEvent
	var current *icalEvent
	var parseErrors []string

	for _, line := range lines {
		upper := strings.ToUpper(line)

		switch {
		case upper == "BEGIN:VEVENT":
			current = &icalEvent{}
		case upper == "END:VEVENT":
			if current != nil {
				if current.parseErr != nil {
					parseErrors = append(parseErrors, current.parseErr.Error())
				} else if err := finalizeICalEvent(current); err != nil {
					parseErrors = append(parseErrors, err.Error())
				} else {
					events = append(events, current)
				}

				current = nil
			}
		case current != nil:
			applyICalProperty(current, parseICalProperty(line), defaultLoc)
		}
	}

	if len(parseErrors) > 0 {
		return events, fmt.Errorf("%d event(s) could not be parsed: %s", len(parseErrors), strings.Join(parseErrors, "; "))
	}

	return events, nil
}

func applyICalProperty(event *icalEvent, prop icalProperty, defaultLoc *time.Location) {
	// only keep the first error, subsequent properties of an already broken
	// event are ignored
	if event.parseErr != nil {
		return
	}

	switch prop.name {
	case "UID":
		event.uid = prop.value
	case "SUMMARY":
		event.summary = unescapeICalText(prop.value)
	case "STATUS":
		event.status = strings.ToUpper(strings.TrimSpace(prop.value))
	case "DTSTART":
		t, allDay, err := parseICalTime(prop.value, prop.params, defaultLoc)
		if err != nil {
			event.parseErr = fmt.Errorf("event %q: invalid DTSTART: %v", event.uid, err)
			return
		}

		event.start = t
		event.allDay = allDay
	case "DTEND":
		t, _, err := parseICalTime(prop.value, prop.params, defaultLoc)
		if err != nil {
			event.parseErr = fmt.Errorf("event %q: invalid DTEND: %v", event.uid, err)
			return
		}

		event.end = t
	case "RRULE":
		rule, err := parseICalRecurrence(prop.value, defaultLoc)
		if err != nil {
			event.parseErr = fmt.Errorf("event %q: %v", event.uid, err)
			return
		}

		event.recurrence = rule
	case "EXDATE":
		// EXDATE may hold a comma separated list of date-time values
		for _, value := range strings.Split(prop.value, ",") {
			t, _, err := parseICalTime(value, prop.params, defaultLoc)
			if err != nil {
				event.parseErr = fmt.Errorf("event %q: invalid EXDATE: %v", event.uid, err)
				return
			}

			event.exDates = append(event.exDates, t)
		}
	case "RECURRENCE-ID":
		t, _, err := parseICalTime(prop.value, prop.params, defaultLoc)
		if err != nil {
			event.parseErr = fmt.Errorf("event %q: invalid RECURRENCE-ID: %v", event.uid, err)
			return
		}

		event.recurrenceID = t
		event.hasRecurrenceID = true
	}
}

func finalizeICalEvent(event *icalEvent) error {
	if event.start.IsZero() {
		return fmt.Errorf("event %q is missing DTSTART", event.uid)
	}

	if event.end.IsZero() {
		// RFC 5545: a DATE-TIME DTSTART without DTEND ends at the same
		// instant it starts, a DATE DTSTART lasts the whole day
		if event.allDay {
			event.end = event.start.AddDate(0, 0, 1)
		} else {
			event.end = event.start
		}
	}

	if event.end.Before(event.start) {
		return fmt.Errorf("event %q ends before it starts", event.uid)
	}

	return nil
}

// addDaysInLoc adds days using calendar arithmetic in the event's location,
// keeping the wall-clock time intact across DST transitions.
func addDaysInLoc(t time.Time, days int) time.Time {
	return t.AddDate(0, 0, days)
}

// occurrenceStarts generates the start times of all occurrences of a
// recurring event whose start is not after the given limit, in chronological
// order. EXDATE and RECURRENCE-ID overrides are applied by the caller.
func (event *icalEvent) occurrenceStarts(limit time.Time) []time.Time {
	rule := event.recurrence

	if rule == nil {
		return []time.Time{event.start}
	}

	starts := make([]time.Time, 0, 16)
	count := 0

	// emit returns false when no further occurrences should be generated
	emit := func(t time.Time) bool {
		if rule.hasUntil && t.After(rule.until) {
			return false
		}

		starts = append(starts, t)
		count++

		if rule.count > 0 && count >= rule.count {
			return false
		}

		return len(starts) < maxIcalOccurrencesPerEvent
	}

	switch rule.freq {
	case "DAILY":
		for i := 0; ; i++ {
			t := addDaysInLoc(event.start, i*rule.interval)
			if t.After(limit) || !emit(t) {
				break
			}
		}
	case "WEEKLY":
		byDays := rule.byDays
		if len(byDays) == 0 {
			byDays = []time.Weekday{event.start.Weekday()}
		}

		// DTSTART itself is always part of the recurrence set, even when its
		// weekday is not listed in BYDAY
		includeStart := true
		for _, day := range byDays {
			if day == event.start.Weekday() {
				includeStart = false
				break
			}
		}

		if includeStart {
			if !emit(event.start) {
				break
			}
		}

		// expand week by week starting from the Monday of DTSTART's week
		// (WKST defaults to Monday per RFC 5545)
		weekStart := addDaysInLoc(event.start, -((int(event.start.Weekday()) - int(time.Monday) + 7) % 7))

	weeks:
		for week := 0; ; week++ {
			base := addDaysInLoc(weekStart, week*7*rule.interval)

			for _, day := range byDays {
				offset := (int(day) - int(time.Monday) + 7) % 7
				t := addDaysInLoc(base, offset)

				if t.Before(event.start) {
					continue
				}

				if t.After(limit) {
					break weeks
				}

				if !emit(t) {
					break weeks
				}
			}
		}
	case "MONTHLY":
		day := event.start.Day()

		for i := 0; ; i++ {
			year, month, _ := event.start.Date()
			t := time.Date(
				year, month+time.Month(i*rule.interval), day,
				event.start.Hour(), event.start.Minute(), event.start.Second(), event.start.Nanosecond(),
				event.start.Location(),
			)

			// months without this day-of-month (e.g. the 31st in February)
			// are skipped rather than rolled over into the next month
			if t.Day() != day {
				continue
			}

			if t.After(limit) || !emit(t) {
				break
			}
		}
	case "YEARLY":
		day := event.start.Day()
		month := event.start.Month()

		for i := 0; ; i++ {
			year, _, _ := event.start.Date()
			t := time.Date(
				year+i*rule.interval, month, day,
				event.start.Hour(), event.start.Minute(), event.start.Second(), event.start.Nanosecond(),
				event.start.Location(),
			)

			// skip February 29th in non-leap years
			if t.Month() != month || t.Day() != day {
				continue
			}

			if t.After(limit) || !emit(t) {
				break
			}
		}
	}

	return starts
}

// intervalOverlaps reports whether the half-open interval [start, end)
// overlaps the half-open window [windowStart, windowEnd). Zero-duration
// events are included when their instant falls inside the window. Events
// spanning midnight or the window boundary itself are covered by the plain
// instant comparison.
func intervalOverlaps(start, end, windowStart, windowEnd time.Time) bool {
	if end.Equal(start) {
		return !start.Before(windowStart) && start.Before(windowEnd)
	}

	return start.Before(windowEnd) && end.After(windowStart)
}

// expandICalEvents expands all events within the window and returns the
// visible set of calendar events, stably sorted by start time. Cancelled
// events and cancelled occurrences are excluded, RECURRENCE-ID overrides are
// applied and EXDATEs are removed from their series.
func expandICalEvents(events []*icalEvent, windowStart, windowEnd time.Time, loc *time.Location) []calendarEvent {
	masters := make(map[string]*icalEvent)
	overrides := make(map[string][]*icalEvent)
	var singles []*icalEvent

	for _, event := range events {
		switch {
		case event.hasRecurrenceID:
			overrides[event.uid] = append(overrides[event.uid], event)
		case event.recurrence != nil:
			masters[event.uid] = event
		default:
			singles = append(singles, event)
		}
	}

	expanded := make([]calendarEvent, 0, len(singles))

	add := func(summary string, start, end time.Time, allDay bool, uid string) {
		if !intervalOverlaps(start, end, windowStart, windowEnd) {
			return
		}

		expanded = append(expanded, calendarEvent{
			uid:     uid,
			Summary: summary,
			Start:   start.In(loc),
			End:     end.In(loc),
			AllDay:  allDay,
		})
	}

	for _, event := range singles {
		if event.status == "CANCELLED" {
			continue
		}

		add(event.summary, event.start, event.end, event.allDay, event.uid)
	}

	for uid, master := range masters {
		if master.status == "CANCELLED" {
			continue
		}

		excluded := make(map[int64]bool, len(master.exDates))
		for _, exDate := range master.exDates {
			excluded[exDate.Unix()] = true
		}

		overridesByRecurrenceID := make(map[int64]*icalEvent, len(overrides[uid]))
		for _, override := range overrides[uid] {
			overridesByRecurrenceID[override.recurrenceID.Unix()] = override
		}

		duration := master.end.Sub(master.start)

		for _, start := range master.occurrenceStarts(windowEnd) {
			key := start.Unix()

			if excluded[key] {
				continue
			}

			if override, ok := overridesByRecurrenceID[key]; ok {
				if override.status == "CANCELLED" {
					continue
				}

				end := override.end
				if end.Equal(override.start) && duration != 0 {
					// the override has no explicit duration of its own,
					// inherit the master's
					end = override.start.Add(duration)
				}

				summary := override.summary
				if summary == "" {
					summary = master.summary
				}

				add(summary, override.start, end, override.allDay, uid)
				continue
			}

			add(master.summary, start, start.Add(duration), master.allDay, uid)
		}
	}

	// include overrides of series whose master was not part of the response
	for uid, list := range overrides {
		if _, ok := masters[uid]; ok {
			continue
		}

		for _, override := range list {
			if override.status == "CANCELLED" {
				continue
			}

			add(override.summary, override.start, override.end, override.allDay, uid)
		}
	}

	sortCalendarEventsStably(expanded)

	return expanded
}
