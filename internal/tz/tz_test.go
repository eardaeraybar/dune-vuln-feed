package tz

import (
	"testing"
	"time"
)

func set(t *testing.T, name string) {
	t.Helper()
	if err := Set(name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Zone = time.UTC })
}

func TestZones(t *testing.T) {
	winter, summer := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	if got := Stamp(winter); got != "2026-01-15 12:00 UTC" {
		t.Errorf("default zone: %q", got)
	}
	set(t, "Europe/Berlin")
	if a, b := Stamp(winter), Stamp(summer); a != "2026-01-15 13:00 CET" || b != "2026-07-15 14:00 CEST" {
		t.Errorf("Berlin: %q, %q", a, b)
	}
	// The day the clocks go forward has 23 hours.
	if a, b := Start("2026-03-29"), End("2026-03-29"); a != "2026-03-28T23:00:00" || b != "2026-03-29T22:00:00" {
		t.Errorf("DST day = [%s, %s)", a, b)
	}
	set(t, "Asia/Dubai")
	if got := Label(winter); got != "UTC+04" {
		t.Errorf("Dubai: %q", got)
	}
	if Set("No/Such") == nil {
		t.Error("unknown zone accepted")
	}
}

func TestDayBoundaries(t *testing.T) {
	set(t, "Europe/Istanbul")
	late := time.Date(2026, 12, 18, 22, 30, 0, 0, time.UTC)
	if got := Day(late); got != "2026-12-19" {
		t.Errorf("Day = %q", got)
	}
	if got := Stamp(late); got != "2026-12-19 01:30 TRT" {
		t.Errorf("Stamp = %q", got)
	}
	start, end := Start("2026-12-19"), End("2026-12-19")
	if start != "2026-12-18T21:00:00" || end != "2026-12-19T21:00:00" {
		t.Errorf("day = [%s, %s)", start, end)
	}
	for v, in := range map[string]bool{
		"2026-12-18": false, "2026-12-18T20:59:59.999Z": false,
		"2026-12-18T21:00:00Z": true, "2026-12-18T21:00:00.000": true, "2026-12-19": true, "2026-12-19T20:59:59Z": true,
		"2026-12-19T21:00:00Z": false, "2026-12-20": false,
	} {
		if got := v >= start && v < end; got != in {
			t.Errorf("%s in day = %v", v, got)
		}
	}
	if Start("x") != "x" || End("x") != "x" {
		t.Error("invalid day changed")
	}
}
