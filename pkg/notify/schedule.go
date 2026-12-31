package notify

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// SLAClockWall measures SLA elapsed time continuously across nights and weekends (default).
	SLAClockWall = "wall"
	// SLAClockBusinessHours measures SLA elapsed time only within configured business hours.
	SLAClockBusinessHours = "business_hours"
)

// BusinessHoursConfig defines a recurring weekly business-hours window in an IANA timezone.
type BusinessHoursConfig struct {
	Timezone string   `yaml:"timezone" json:"timezone"`
	Days     []string `yaml:"days,omitempty" json:"days,omitempty"`
	Start    string   `yaml:"start" json:"start"`
	End      string   `yaml:"end" json:"end"`
}

type parsedBusinessHours struct {
	loc      *time.Location
	days     [7]bool
	startMin int
	endMin   int
}

func (c BusinessHoursConfig) parse() (parsedBusinessHours, error) {
	tz := strings.TrimSpace(c.Timezone)
	if tz == "" {
		return parsedBusinessHours{}, fmt.Errorf("notify: business_hours.timezone is required")
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return parsedBusinessHours{}, fmt.Errorf("notify: invalid business_hours.timezone %q: %w", c.Timezone, err)
	}
	startMin, err := parseClockMinutes(c.Start)
	if err != nil {
		return parsedBusinessHours{}, fmt.Errorf("notify: invalid business_hours.start %q: %w", c.Start, err)
	}
	endMin, err := parseClockMinutes(c.End)
	if err != nil {
		return parsedBusinessHours{}, fmt.Errorf("notify: invalid business_hours.end %q: %w", c.End, err)
	}
	if startMin >= endMin {
		return parsedBusinessHours{}, fmt.Errorf("notify: business_hours.start (%s) must be before end (%s)", c.Start, c.End)
	}
	var days [7]bool
	if len(c.Days) == 0 {
		for d := time.Monday; d <= time.Friday; d++ {
			days[d] = true
		}
	} else {
		for _, raw := range c.Days {
			wd, ok := parseWeekdayToken(raw)
			if !ok {
				return parsedBusinessHours{}, fmt.Errorf("notify: invalid business_hours weekday %q", raw)
			}
			days[wd] = true
		}
	}
	return parsedBusinessHours{
		loc:      loc,
		days:     days,
		startMin: startMin,
		endMin:   endMin,
	}, nil
}

// Validate checks that timezone, weekdays, and start/end HH:MM bounds are valid.
func (c BusinessHoursConfig) Validate() error {
	_, err := c.parse()
	return err
}

func parseClockMinutes(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("expected HH:MM")
	}
	hh, err := strconv.Atoi(parts[0])
	if err != nil || hh < 0 || hh > 23 {
		return 0, fmt.Errorf("hour out of range")
	}
	mm, err := strconv.Atoi(parts[1])
	if err != nil || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("minute out of range")
	}
	return hh*60 + mm, nil
}

func parseWeekdayToken(raw string) (time.Weekday, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sun", "sunday":
		return time.Sunday, true
	case "mon", "monday":
		return time.Monday, true
	case "tue", "tues", "tuesday":
		return time.Tuesday, true
	case "wed", "wednesday":
		return time.Wednesday, true
	case "thu", "thur", "thurs", "thursday":
		return time.Thursday, true
	case "fri", "friday":
		return time.Friday, true
	case "sat", "saturday":
		return time.Saturday, true
	default:
		return 0, false
	}
}

// IsWithinBusinessHours reports whether t falls inside the configured [start, end) window
// on an active weekday in cfg.Timezone.
func IsWithinBusinessHours(t time.Time, cfg BusinessHoursConfig) (bool, error) {
	pb, err := cfg.parse()
	if err != nil {
		return false, err
	}
	local := t.In(pb.loc)
	if !pb.days[local.Weekday()] {
		return false, nil
	}
	y, m, d := local.Date()
	winStart := time.Date(y, m, d, pb.startMin/60, pb.startMin%60, 0, 0, pb.loc)
	winEnd := time.Date(y, m, d, pb.endMin/60, pb.endMin%60, 0, 0, pb.loc)
	return !local.Before(winStart) && local.Before(winEnd), nil
}

// BusinessHoursElapsed returns the total duration within [start, end) that overlaps
// active business-hours windows in cfg.Timezone, handling DST transitions accurately.
func BusinessHoursElapsed(start, end time.Time, cfg BusinessHoursConfig) (time.Duration, error) {
	pb, err := cfg.parse()
	if err != nil {
		return 0, err
	}
	if !end.After(start) {
		return 0, nil
	}
	sLocal := start.In(pb.loc)
	eLocal := end.In(pb.loc)
	sy, sm, sd := sLocal.Date()
	ey, em, ed := eLocal.Date()
	// Advance using a UTC calendar-date cursor so timezones whose DST transition occurs at
	// local midnight (e.g., America/Santiago) cannot stall the loop.
	cur := time.Date(sy, sm, sd, 0, 0, 0, 0, time.UTC)
	lastDay := time.Date(ey, em, ed, 0, 0, 0, 0, time.UTC)

	var total time.Duration
	for ; !cur.After(lastDay); cur = cur.AddDate(0, 0, 1) {
		if !pb.days[cur.Weekday()] {
			continue
		}
		winStart := time.Date(cur.Year(), cur.Month(), cur.Day(), pb.startMin/60, pb.startMin%60, 0, 0, pb.loc)
		winEnd := time.Date(cur.Year(), cur.Month(), cur.Day(), pb.endMin/60, pb.endMin%60, 0, 0, pb.loc)
		if !winEnd.After(winStart) {
			continue
		}
		ovStart := winStart
		if sLocal.After(ovStart) {
			ovStart = sLocal
		}
		ovEnd := winEnd
		if eLocal.Before(ovEnd) {
			ovEnd = eLocal
		}
		if ovEnd.After(ovStart) {
			total += ovEnd.Sub(ovStart)
		}
	}
	return total, nil
}
