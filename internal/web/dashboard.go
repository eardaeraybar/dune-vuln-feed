package web

import (
	"fmt"
	"net/http"
	"time"

	"dune/internal/store"
	"dune/internal/tz"
)

type kpi struct {
	Label, Value, Hint, Delta, Href string
	Up, Down                        bool // direction of Delta (up = more risk)
}

type bar struct {
	X, Y, W, H, LabelX int
	Label, Title       string
	Count              int
	Current            bool
}

type chartView struct {
	Width, Height, Base int
	Bars                []bar
	Grid                []gridLine
}

type gridLine struct {
	Y     int
	Label string
}

func delta(cur, prev int) (string, bool, bool) {
	switch {
	case prev == 0 && cur == 0:
		return "no change", false, false
	case prev == 0:
		return fmt.Sprintf("+%d", cur), true, false
	}
	pct := (cur - prev) * 100 / prev
	switch {
	case pct > 0:
		return fmt.Sprintf("+%d%%", pct), true, false
	case pct < 0:
		return fmt.Sprintf("%d%%", pct), false, true
	}
	return "no change", false, false
}

func niceMax(v int) int {
	for _, m := range []int{5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000} {
		if v <= m {
			return m
		}
	}
	return v
}

func kevChart(months []store.MonthCount) chartView {
	const w, h, left, top, bottom = 1000, 250, 40, 22, 30
	c := chartView{Width: w, Height: h, Base: h - bottom}
	max := 0
	for _, m := range months {
		if m.Count > max {
			max = m.Count
		}
	}
	max = niceMax(max)
	plotH := h - top - bottom
	for i := 0; i <= 4; i++ {
		v := max * i / 4
		c.Grid = append(c.Grid, gridLine{Y: c.Base - plotH*i/4, Label: fmt.Sprint(v)})
	}
	slot := (w - left) / len(months)
	bw := slot * 56 / 100
	for i, m := range months {
		bh := 0
		if max > 0 {
			bh = plotH * m.Count / max
		}
		if m.Count > 0 && bh < 2 {
			bh = 2
		}
		t, _ := time.Parse("2006-01", m.Month)
		x := left + i*slot + (slot-bw)/2
		c.Bars = append(c.Bars, bar{X: x, Y: c.Base - bh, W: bw, H: bh, LabelX: x + bw/2, Label: t.Format("Jan"),
			Title: fmt.Sprintf("%s: %d added", t.Format("January 2006"), m.Count), Count: m.Count, Current: i == len(months)-1})
	}
	return c
}

func (s Server) dashboard(w http.ResponseWriter, r *http.Request) {
	// Old list links (/?all=1&q=…) keep working.
	if r.URL.RawQuery != "" {
		q := r.URL.Query()
		path := "/high-risk"
		if q.Get("all") == "1" {
			path = "/cves"
			q.Del("all")
		}
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		http.Redirect(w, r, path, http.StatusMovedPermanently)
		return
	}
	now := s.now()
	o, err := s.overview(r.Context())
	if err != nil {
		s.dbError(w, r, "dashboard", err)
		return
	}
	d, t := o.dashboard, o.trending
	att := t.NeedsAttention
	if len(att) > 8 {
		att = att[:8]
	}
	kevDelta, kevUp, kevDown := delta(d.KEV30, d.KEVPrev30)
	newDelta, newUp, newDown := delta(d.New7, d.NewPrev7)
	// Each card opens the list it counts.
	day := func(n int) string { return now.AddDate(0, 0, -n).Format("2006-01-02") }
	kpis := []kpi{
		{Label: "High-Risk CVEs", Value: thousands(d.HighRisk), Hint: thousands(d.HighRiskKEV) + " of them in CISA KEV", Href: "/high-risk"},
		{Label: "Added to CISA KEV", Value: thousands(d.KEV30), Hint: "last 30 days vs previous 30", Delta: kevDelta, Up: kevUp, Down: kevDown, Href: "/high-risk?kev_since=" + day(30)},
		{Label: "KEV Deadlines", Value: thousands(d.KEVDue14), Hint: "CISA due dates in the next 14 days", Href: "/high-risk?kev_due=14"},
		{Label: "New CVEs", Value: thousands(d.New7), Hint: "published in the last 7 days", Delta: newDelta, Up: newUp, Down: newDown, Href: "/cves?since=" + day(7)},
	}
	tierMax, vendorMax := 1, 1
	for _, v := range d.Tiers {
		tierMax = max(tierMax, v.Count)
	}
	for _, v := range d.TopVendors {
		vendorMax = max(vendorMax, v.Count)
	}
	var inv *invSummary
	if st := state(r); st != nil && st.session != nil {
		inv = s.inventorySummary(r.Context(), st.session.Owner)
	}
	s.render(w, r, http.StatusOK, "dashboard.html", map[string]any{
		"Inv": inv, "PageTitle": "Overview", "KPIs": kpis, "Chart": kevChart(d.KEVMonths), "D": d, "Attention": att,
		"TierMax": tierMax, "VendorMax": vendorMax, "Updated": o.at.In(tz.Zone).Format("2 Jan 2006 15:04 ") + tz.Label(o.at),
	})
}
