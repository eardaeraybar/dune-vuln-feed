package store

import (
	"context"
	"time"

	"dune/internal/tz"
)

// Dashboard holds the numbers behind the home page. Everything comes from
// source data (published dates, KEV dates, scores), not from our own event
// log, so it is meaningful from the first collection.
type Dashboard struct {
	HighRisk, HighRiskKEV int // high-risk CVEs; of those, in CISA KEV
	KEV30, KEVPrev30      int // KEV additions in the last 30 days and the 30 before
	KEVDue14              int // CISA KEV remediation due dates in the next 14 days
	New7, NewPrev7        int // CVEs published in the last 7 days and the 7 before
	KEVMonths             []MonthCount
	Tiers                 []TierCount
	TopVendors            []NameCount
	News                  []NewsLite
}

type MonthCount struct {
	Month string // YYYY-MM
	Count int
}

type TierCount struct {
	Tier, Label string
	Count       int
}

type NewsLite struct {
	Source, URL, Title, Seen string
}

func (s Store) Dashboard(ctx context.Context, now time.Time) (Dashboard, error) {
	var d Dashboard
	day := func(n int) string { return now.In(tz.Zone).AddDate(0, 0, -n).Format("2006-01-02") }
	err := s.DB.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM risk WHERE is_high_risk=1),
		(SELECT count(*) FROM risk r JOIN kev k ON k.cve_id=r.cve_id WHERE r.is_high_risk=1),
		(SELECT count(*) FROM kev WHERE date_added>=?),
		(SELECT count(*) FROM kev WHERE date_added>=? AND date_added<?),
		(SELECT count(*) FROM kev WHERE due_date>=? AND due_date<?),
		(SELECT count(*) FROM cves WHERE published>=? AND rejected=0),
		(SELECT count(*) FROM cves WHERE published>=? AND published<? AND rejected=0)`,
		day(30), day(60), day(30), day(0), day(-14), tz.Start(day(7)), tz.Start(day(14)), tz.Start(day(7))).
		Scan(&d.HighRisk, &d.HighRiskKEV, &d.KEV30, &d.KEVPrev30, &d.KEVDue14, &d.New7, &d.NewPrev7)
	if err != nil {
		return d, err
	}

	// Last 12 calendar months, zero-filled.
	first := time.Date(now.In(tz.Zone).Year(), now.In(tz.Zone).Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -11, 0)
	counts := map[string]int{}
	rows, err := s.DB.QueryContext(ctx, `SELECT substr(date_added,1,7),count(*) FROM kev WHERE date_added>=? GROUP BY 1`, first.Format("2006-01-02"))
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var m string
		var n int
		if rows.Scan(&m, &n) == nil {
			counts[m] = n
		}
	}
	rows.Close()
	for i := 0; i < 12; i++ {
		m := first.AddDate(0, i, 0).Format("2006-01")
		d.KEVMonths = append(d.KEVMonths, MonthCount{Month: m, Count: counts[m]})
	}

	var crit, high, med, low int
	err = s.DB.QueryRowContext(ctx, `SELECT
		COALESCE(sum(s.score>=80),0), COALESCE(sum(s.score>=60 AND s.score<80),0),
		COALESCE(sum(s.score>=40 AND s.score<60),0), COALESCE(sum(s.score<40),0)
		FROM risk r JOIN scores s ON s.cve_id=r.cve_id WHERE r.is_high_risk=1`).Scan(&crit, &high, &med, &low)
	if err != nil {
		return d, err
	}
	d.Tiers = []TierCount{{"crit", "Critical priority · 80–100", crit}, {"high", "High priority · 60–79", high}, {"med", "Medium priority · 40–59", med}, {"low", "Low priority · 0–39", low}}

	rows, err = s.DB.QueryContext(ctx, `SELECT vendor_project,count(*) FROM kev WHERE date_added>=? AND vendor_project<>'' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 6`, day(90))
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var v NameCount
		if rows.Scan(&v.Name, &v.Count) == nil {
			d.TopVendors = append(d.TopVendors, v)
		}
	}
	rows.Close()

	rows, err = s.DB.QueryContext(ctx, `SELECT source,url,title,COALESCE(NULLIF(published,''),first_seen) FROM news_items ORDER BY COALESCE(NULLIF(published,''),first_seen) DESC LIMIT 6`)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var v NewsLite
		if rows.Scan(&v.Source, &v.URL, &v.Title, &v.Seen) == nil {
			d.News = append(d.News, v)
		}
	}
	return d, rows.Err()
}
