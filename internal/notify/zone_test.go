package notify

import "dune/internal/tz"

// The tests expect a zone that is not UTC, so that mixing the two shows.
func init() {
	if err := tz.Set("Europe/Istanbul"); err != nil {
		panic(err)
	}
}
