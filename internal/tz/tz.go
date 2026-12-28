// Package tz is the time zone people see. The database and the upstream
// cursors stay in UTC; only pages, day boundaries and digest hours use this
// zone.
package tz

import (
	"strings"
	"time"
	_ "time/tzdata" // zone data for hosts without it (Windows, minimal containers)
)

// Zone is the display zone: UTC unless Set changes it at start-up.
var Zone = time.UTC

// Set changes the zone to an IANA name such as "Europe/Istanbul". Call it
// before anything reads Zone.
func Set(name string) error {
	l, err := time.LoadLocation(name)
	if err != nil {
		return err
	}
	Zone = l
	return nil
}

// Label is the short name of the zone at t: "UTC", "CET", "TRT", or "UTC+04"
// where the zone has no abbreviation.
func Label(t time.Time) string {
	name := t.In(Zone).Format("MST")
	switch {
	case Zone.String() == "Europe/Istanbul" && name == "+03":
		return "TRT" // the zone data has no abbreviation for it
	case strings.HasPrefix(name, "+"), strings.HasPrefix(name, "-"):
		return "UTC" + name
	}
	return name
}

// Day is the calendar day of t in Zone, YYYY-MM-DD.
func Day(t time.Time) string { return t.In(Zone).Format(time.DateOnly) }

// Stamp renders t with minutes and the zone.
func Stamp(t time.Time) string { return t.In(Zone).Format("2006-01-02 15:04 ") + Label(t) }

// Start is the UTC moment a YYYY-MM-DD day begins in Zone, in a form that
// compares as text with stored timestamps and with stored plain dates (which
// sort into the day they name). An invalid day is returned unchanged.
func Start(day string) string {
	t, err := time.ParseInLocation(time.DateOnly, day, Zone)
	if err != nil {
		return day
	}
	return t.UTC().Format("2006-01-02T15:04:05")
}

// End is Start of the following day.
func End(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return Start(t.AddDate(0, 0, 1).Format(time.DateOnly))
}
