package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"dune/internal/search"
	"dune/internal/tz"
)

// DayEvent is an event with the CVE title, for archive pages.
type DayEvent struct {
	Event
	Title string
}

// ListEventsBetween returns events created in [from, to) (ISO strings),
// oldest first. types limits the event types (nil: every type but new_cve,
// which the archive lists as published CVEs); offset pages through them.
func (s Store) ListEventsBetween(ctx context.Context, from, to string, types []string, limit, offset int) ([]DayEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	offset = max(offset, 0)
	q := `SELECT e.id,e.cve_id,e.type,e.payload,e.created_at,COALESCE(c.title,'') FROM events e LEFT JOIN cves c ON c.id=e.cve_id WHERE e.created_at>=? AND e.created_at<?`
	args := []any{from, to}
	if len(types) == 0 {
		q += ` AND e.type NOT IN ('new_cve','malicious_package')`
	} else {
		q += ` AND e.type IN (?` + strings.Repeat(",?", len(types)-1) + `)`
		for _, t := range types {
			args = append(args, t)
		}
	}
	q += ` ORDER BY e.created_at,e.id LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayEvent{}
	for rows.Next() {
		var v DayEvent
		if err = rows.Scan(&v.ID, &v.CVEID, &v.Type, &v.Payload, &v.CreatedAt, &v.Title); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// TypeCount is the number of events of one type.
type TypeCount struct {
	Type  string
	Count int
}

// EventTypeCounts counts the events created in [from, to) per type, new_cve
// excluded, most frequent first.
func (s Store) EventTypeCounts(ctx context.Context, from, to string) ([]TypeCount, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT type,count(*) FROM events WHERE created_at>=? AND created_at<? AND type NOT IN ('new_cve','malicious_package') GROUP BY type ORDER BY 2 DESC,1`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TypeCount{}
	for rows.Next() {
		var v TypeCount
		if err = rows.Scan(&v.Type, &v.Count); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// TopNames returns the most frequent vendor or product names ("vendor",
// "product") in the search index, for form suggestions.
func (s Store) TopNames(ctx context.Context, kind string, limit int) ([]string, error) {
	if kind != "vendor" && kind != "product" {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT value FROM cve_index WHERE kind=? GROUP BY value ORDER BY count(*) DESC,value LIMIT ?`, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err = rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CountHighRisk returns how many of the given CVEs the high-risk list shows.
func (s Store) CountHighRisk(ctx context.Context, ids []string) (int, error) {
	list, err := jsonText(ids)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.DB.QueryRowContext(ctx, `SELECT count(*) FROM json_each(?) j JOIN risk r ON r.cve_id=j.value JOIN cves c ON c.id=j.value WHERE r.is_high_risk=1 AND c.rejected=0`, list).Scan(&n)
	return n, err
}

// DayCount is the number of CVEs published and events created on a day.
type DayCount struct {
	Day               string
	Published, Events int
}

// ArchiveDays returns counts per day of the display zone for days from..to
// (both included), newest first; days without activity are left out.
func (s Store) ArchiveDays(ctx context.Context, from, to string) ([]DayCount, error) {
	last, err := time.Parse(time.DateOnly, to)
	if err != nil {
		return nil, err
	}
	var out []DayCount
	for t := last; t.Format(time.DateOnly) >= from; t = t.AddDate(0, 0, -1) {
		d := DayCount{Day: t.Format(time.DateOnly)}
		start, end := tz.Start(d.Day), tz.End(d.Day)
		err := s.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM cves WHERE published>=?1 AND published<?2 AND rejected=0),
			(SELECT count(*) FROM events WHERE created_at>=?1 AND created_at<?2 AND type NOT IN ('new_cve','malicious_package'))`, start, end).Scan(&d.Published, &d.Events)
		if err != nil {
			return nil, err
		}
		if d.Published+d.Events > 0 {
			out = append(out, d)
		}
	}
	return out, nil
}

// NameCount is a vendor or product name with its CVE count.
type NameCount struct {
	Name  string
	Count int
}

// VendorProducts lists products that appear on CVEs of a vendor, most CVEs first.
func (s Store) VendorProducts(ctx context.Context, vendor string, limit int) ([]NameCount, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT p.value,count(*) FROM cve_index v JOIN cve_index p ON p.cve_id=v.cve_id AND p.kind='product' WHERE v.kind='vendor_key' AND v.value=? GROUP BY p.value ORDER BY 2 DESC,1 LIMIT ?`, search.Key(vendor), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NameCount{}
	for rows.Next() {
		var v NameCount
		if err = rows.Scan(&v.Name, &v.Count); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func pairs(rows *sql.Rows, err error) ([][2]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var a, b string
		if err = rows.Scan(&a, &b); err != nil {
			return nil, err
		}
		out = append(out, [2]string{a, b})
	}
	return out, rows.Err()
}
