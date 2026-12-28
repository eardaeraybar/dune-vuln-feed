package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"dune/internal/schedule"
	"dune/internal/store"
)

type sourceHealth struct {
	Source, LastStatus, LastStarted, LastSuccess, LastError string
	Records, FailuresDay                                    int
	Stale                                                   bool
	// Name and About describe the source; Every is its schedule ("1 h").
	Name, About, Every string
	// State is one of healthy, partial, failing, stale or running.
	State string
}

// sourceInfo gives each source a display name and a one-line description.
var sourceInfo = map[string][2]string{
	"kev":           {"CISA KEV", "Known exploited vulnerabilities"},
	"nvd":           {"NVD", "CVE records, CVSS, CPE"},
	"nvdhistory":    {"NVD change history", "CVSS and CPE changes"},
	"epss":          {"FIRST EPSS", "Exploit probability, daily"},
	"epsshistory":   {"EPSS history", "Score history for jump alerts"},
	"poc":           {"PoC-in-GitHub", "Public proof-of-concept repos"},
	"cveorg":        {"CVE.org + Vulnrichment", "CNA records and CISA SSVC"},
	"osv":           {"OSV", "Affected packages and fixed versions"},
	"malware":       {"OSV malicious packages", "Harmful packages and versions"},
	"advisoryfeeds": {"Advisory feeds", "JVN, CERT/CC, CERT-FR, MS-ISAC, Full Disclosure"},
	"psirt":         {"Vendor PSIRT", "Palo Alto Networks, Fortinet, Cisco"},
	"euvd":          {"ENISA EUVD", "EU vulnerability database"},
	"circl":         {"ENISA + CIRCL KEV", "Confirmed exploited, via CIRCL Vulnerability-Lookup"},
	"csaf":          {"CSAF / VEX", "Microsoft, Red Hat, SUSE, Ubuntu, Siemens, CISA ICS, NCSC-NL, BSI"},
	"p0itw":         {"Project Zero ITW", "0-days exploited in the wild"},
	"exploitdb":     {"Exploit-DB", "Public exploits"},
	"metasploit":    {"Metasploit", "Weaponized modules"},
	"nuclei":        {"Nuclei templates", "Mass-scannable checks"},
}

// scheduled reports whether source is still a scheduled source; retired ones
// (e.g. msrc, now read through csaf) keep old source_runs rows but are hidden.
func scheduled(source string) bool {
	for _, f := range schedule.Frequencies {
		if f.Name == source {
			return true
		}
	}
	return false
}

func scheduleEvery(source string) time.Duration {
	for _, f := range schedule.Frequencies {
		if f.Name == source {
			return f.Every
		}
	}
	return 24 * time.Hour
}

func humanEvery(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d d", d/(24*time.Hour))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d h", d/time.Hour)
	}
	return fmt.Sprintf("%d min", d/time.Minute)
}

// ago renders a timestamp as "5 min ago", "3 h ago", "2 d ago".
func ago(value string) string {
	var t time.Time
	var err error
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err = time.Parse(layout, value); err == nil {
			break
		}
	}
	if err != nil || value == "" {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d d ago", int(d.Hours()/24))
	}
}

// thousands renders 392774 as "392,774".
func thousands(n int) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return s
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

type manualView struct {
	CVEID, Reason, By, At string
}

// requireAdmin wraps requireUser and hides the page from non-admins (404).
func (s Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if state(r).session.User.Role != "admin" {
			s.message(w, r, http.StatusNotFound, "Page Not Found", "There is nothing at this address.")
			return
		}
		next(w, r)
	})
}

func (s Server) adminPage(w http.ResponseWriter, r *http.Request) {
	s.renderAdmin(w, r, http.StatusOK, "")
}

func (s Server) renderAdmin(w http.ResponseWriter, r *http.Request, status int, flash string) {
	s.renderAdminWith(w, r, status, flash, nil)
}

func (s Server) renderAdminWith(w http.ResponseWriter, r *http.Request, status int, flash string, extra map[string]any) {
	ctx := r.Context()
	var health []sourceHealth
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT r.source,r.status,r.started_at,COALESCE(r.records,0),COALESCE(r.error,''),
		COALESCE((SELECT max(started_at) FROM source_runs x WHERE x.source=r.source AND x.status='success'),''),
		(SELECT count(*) FROM source_runs x WHERE x.source=r.source AND x.status NOT IN ('success','running','interrupted')
			AND COALESCE(x.error,'') NOT LIKE '%context canceled%' AND COALESCE(x.error,'')<>'interrupted' AND x.started_at>?)
		FROM source_runs r WHERE r.id IN (SELECT max(id) FROM source_runs GROUP BY source) ORDER BY r.source`,
		s.now().UTC().Add(-24*time.Hour).Format(time.RFC3339Nano))
	if err != nil {
		s.message(w, r, http.StatusInternalServerError, "Something Went Wrong", err.Error())
		return
	}
	for rows.Next() {
		var h sourceHealth
		if rows.Scan(&h.Source, &h.LastStatus, &h.LastStarted, &h.Records, &h.LastError, &h.LastSuccess, &h.FailuresDay) == nil && scheduled(h.Source) {
			if len(h.LastError) > 300 {
				h.LastError = h.LastError[:300] + "…"
			}
			info := sourceInfo[h.Source]
			h.Name, h.About = info[0], info[1]
			if h.Name == "" {
				h.Name = h.Source
			}
			every := scheduleEvery(h.Source)
			h.Every = humanEvery(every)
			// Stale: no success for two schedule periods (at least 3 h).
			limit := 2*every + time.Hour
			if limit < 3*time.Hour {
				limit = 3 * time.Hour
			}
			if t, err := time.Parse(time.RFC3339Nano, h.LastSuccess); err != nil || s.now().Sub(t) > limit {
				h.Stale = true
			}
			switch {
			case h.LastStatus == "running":
				h.State = "running"
			case h.LastStatus == "error" && !strings.Contains(h.LastError, "context canceled"):
				// A run cut short by a restart is not a failure; it re-runs at once.
				h.State = "failing"
			case h.Stale:
				h.State = "stale"
			case h.LastStatus == "partial":
				h.State = "partial"
			default:
				h.State = "healthy"
			}
			health = append(health, h)
		}
	}
	rows.Close()
	// Problems first, then alphabetical by display name.
	rank := map[string]int{"failing": 0, "stale": 1, "partial": 2, "running": 3, "healthy": 4}
	sort.SliceStable(health, func(i, j int) bool {
		if rank[health[i].State] != rank[health[j].State] {
			return rank[health[i].State] < rank[health[j].State]
		}
		return strings.ToLower(health[i].Name) < strings.ToLower(health[j].Name)
	})
	var manual []manualView
	rows, err = s.Store.DB.QueryContext(ctx, `SELECT m.cve_id,m.reason,COALESCE(u.username,CASE WHEN m.created_by IS NULL THEN 'cli' ELSE 'deleted user' END),m.created_at FROM manual_risk m LEFT JOIN users u ON u.id=m.created_by ORDER BY m.created_at DESC LIMIT 500`)
	if err == nil {
		for rows.Next() {
			var v manualView
			if rows.Scan(&v.CVEID, &v.Reason, &v.By, &v.At) == nil {
				manual = append(manual, v)
			}
		}
		rows.Close()
	}
	var subs, pending, failed int
	_ = s.Store.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM subscriptions WHERE active=1),(SELECT count(*) FROM deliveries WHERE status='pending'),(SELECT count(*) FROM deliveries WHERE status='failed')`).Scan(&subs, &pending, &failed)
	healthy := 0
	for _, h := range health {
		if h.State == "healthy" || h.State == "running" {
			healthy++
		}
	}
	list := s.users(r)
	active, admins := 0, 0
	for _, u := range list {
		if !u.Disabled {
			active++
		}
		if u.Role == "admin" {
			admins++
		}
	}
	data := map[string]any{"PageTitle": "Admin", "Health": health, "Healthy": healthy, "Attention": len(health) - healthy, "Manual": manual, "Flash": flash,
		"ActiveUsers": active, "Admins": admins, "Subs": subs, "Pending": pending, "Failed": failed,
		"UserList": list, "Me": state(r).session.User.Username}
	for k, v := range extra {
		data[k] = v
	}
	if extra != nil {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	s.render(w, r, status, "admin.html", data)
}

func (s Server) adminMark(w http.ResponseWriter, r *http.Request) {
	defer s.Overview.forget()
	id := strings.ToUpper(strings.TrimSpace(r.PostFormValue("cve")))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if !store.ValidCVEID(id) || reason == "" || len(reason) > 500 {
		s.renderAdmin(w, r, http.StatusBadRequest, "Enter a valid CVE id and a reason (max 500 characters).")
		return
	}
	if _, err := s.Store.GetCVE(r.Context(), id); err != nil {
		s.renderAdmin(w, r, http.StatusBadRequest, id+" is not in the database yet.")
		return
	}
	uid := state(r).session.User.ID
	if err := s.writer().SetManualRisk(r.Context(), id, reason, &uid, time.Now()); err != nil {
		s.renderAdmin(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	s.renderAdmin(w, r, http.StatusOK, id+" marked. It becomes high risk at the next collection run.")
}

func (s Server) adminUnmark(w http.ResponseWriter, r *http.Request) {
	defer s.Overview.forget()
	id := strings.ToUpper(strings.TrimSpace(r.PostFormValue("cve")))
	if !store.ValidCVEID(id) || s.writer().ClearManualRisk(r.Context(), id) != nil {
		s.renderAdmin(w, r, http.StatusBadRequest, "No manual mark for that CVE.")
		return
	}
	s.renderAdmin(w, r, http.StatusOK, id+" unmarked. Risk is re-evaluated at the next collection run.")
}

// writer returns a store on the write connection (the web Store may be a
// read-only pool; Accounts always holds the writer).
func (s Server) writer() store.Store {
	if s.Accounts.DB != nil {
		return store.Store{DB: s.Accounts.DB}
	}
	return s.Store
}
