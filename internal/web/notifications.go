package web

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dune/internal/notify"
	"dune/internal/tz"
)

const notificationsPerPage = 50

// notificationFilter narrows the notification log; zero fields do not filter.
type notificationFilter struct {
	Query, Channel, Status string
	Since, Until           string // days in the display zone, both inclusive
	Alert                  int64
}

// notificationRow is one CVE event matched by one alert.
type notificationRow struct {
	At, CVEID, Title, Event  string
	AlertID                  int64
	Alert, Channel           string
	StatusKey, Status, Error string
	Attempts                 int
}

var channelLabels = map[string]string{"slack": "Slack", "teams": "Microsoft Teams", "webhook": "Webhook"}

// notifications lists the deliveries and held matches of all the user's
// alerts, newest first, with the total for paging. Both branches are scoped by
// the owner's user id.
func (s Server) notifications(ctx context.Context, userID int64, f notificationFilter, limit, offset int) ([]notificationRow, int, error) {
	from := ` FROM (
		SELECT COALESCE(d.sent_at,d.created_at) AS at,d.event_id,d.subscription_id,d.status,d.attempts,COALESCE(d.last_error,'') AS error
			FROM deliveries d JOIN subscriptions o ON o.id=d.subscription_id WHERE o.user_id=?
		UNION ALL
		SELECT h.created_at,h.event_id,h.subscription_id,'held',0,''
			FROM held_matches h JOIN subscriptions o ON o.id=h.subscription_id WHERE o.user_id=?
	) n JOIN events e ON e.id=n.event_id JOIN subscriptions s ON s.id=n.subscription_id LEFT JOIN cves c ON c.id=e.cve_id WHERE 1=1`
	args := []any{userID, userID}
	where := func(cond string, v ...any) {
		from += " AND " + cond
		args = append(args, v...)
	}
	if f.Query != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Query) + "%"
		where(`(e.cve_id LIKE ? ESCAPE '\' OR c.title LIKE ? ESCAPE '\')`, like, like)
	}
	if f.Alert != 0 {
		where("s.id=?", f.Alert)
	}
	if f.Channel != "" {
		where("s.channel=?", f.Channel)
	}
	if f.Status != "" {
		where("n.status=?", f.Status)
	}
	if f.Since != "" {
		where("n.at>=?", tz.Start(f.Since))
	}
	if f.Until != "" {
		where("n.at<?", tz.End(f.Until))
	}
	var total int
	if err := s.Store.DB.QueryRowContext(ctx, `SELECT count(*)`+from, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT n.at,e.cve_id,COALESCE(c.title,(SELECT group_concat(m.package,', ') FROM malware m WHERE m.id=e.cve_id),''),e.type,s.id,s.name,s.channel,n.status,n.attempts,n.error`+from+
		` ORDER BY n.at DESC,n.event_id DESC,s.id LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []notificationRow{}
	for rows.Next() {
		var n notificationRow
		var typ, channel string
		if err := rows.Scan(&n.At, &n.CVEID, &n.Title, &typ, &n.AlertID, &n.Alert, &channel, &n.StatusKey, &n.Attempts, &n.Error); err != nil {
			return nil, 0, err
		}
		n.Event = labelOr(notify.EventLabels, typ)
		n.Channel = labelOr(channelLabels, channel)
		n.Status = labelOr(statusLabels, n.StatusKey)
		out = append(out, n)
	}
	return out, total, rows.Err()
}

func labelOr(labels map[string]string, key string) string {
	if l := labels[key]; l != "" {
		return l
	}
	return key
}

func (s Server) notificationsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	owner := state(r).session.Owner
	// Unknown filter values are ignored rather than matching nothing.
	f := notificationFilter{Query: strings.TrimSpace(q.Get("q"))}
	if len(f.Query) > 200 {
		f.Query = strings.ToValidUTF8(f.Query[:200], "")
	}
	if channelLabels[q.Get("channel")] != "" {
		f.Channel = q.Get("channel")
	}
	if statusLabels[q.Get("status")] != "" {
		f.Status = q.Get("status")
	}
	day := func(v string) string {
		if _, err := time.Parse(time.DateOnly, v); err != nil {
			return ""
		}
		return v
	}
	f.Since, f.Until = day(q.Get("since")), day(q.Get("until"))

	fail := func(err error) {
		log.Printf("notifications: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Something Went Wrong", "Please try again later.")
	}
	subs, err := s.Accounts.ListSubscriptions(r.Context(), owner)
	if err != nil {
		fail(err)
		return
	}
	alertID, _ := strconv.ParseInt(q.Get("alert"), 10, 64)
	alerts := make([]option, 0, len(subs))
	for _, sub := range subs {
		if sub.ID == alertID {
			f.Alert = alertID
		}
		alerts = append(alerts, option{strconv.FormatInt(sub.ID, 10), sub.Name, sub.ID == alertID})
	}

	page, _ := strconv.Atoi(q.Get("page"))
	page = min(max(page, 1), 1_000_000)
	items, total, err := s.notifications(r.Context(), owner, f, notificationsPerPage, (page-1)*notificationsPerPage)
	if err != nil {
		fail(err)
		return
	}
	pageCount := max(1, (total+notificationsPerPage-1)/notificationsPerPage)

	link := url.Values{}
	for k, v := range map[string]string{"q": f.Query, "channel": f.Channel, "status": f.Status, "since": f.Since, "until": f.Until} {
		if v != "" {
			link.Set(k, v)
		}
	}
	if f.Alert != 0 {
		link.Set("alert", strconv.FormatInt(f.Alert, 10))
	}
	filtered := len(link) > 0
	pageURL := func(n int) string {
		link.Set("page", strconv.Itoa(n))
		return "/notifications?" + link.Encode()
	}
	data := map[string]any{"PageTitle": "Notifications", "Items": items, "Total": total, "Page": page, "Pages": pageCount,
		"F": f, "Filtered": filtered, "Alerts": alerts, "Prev": "", "Next": "",
		"Channels": []option{{"teams", channelLabels["teams"], f.Channel == "teams"}, {"slack", channelLabels["slack"], f.Channel == "slack"}, {"webhook", channelLabels["webhook"], f.Channel == "webhook"}},
		"Statuses": []option{{"sent", statusLabels["sent"], f.Status == "sent"}, {"pending", statusLabels["pending"], f.Status == "pending"}, {"failed", statusLabels["failed"], f.Status == "failed"}, {"held", statusLabels["held"], f.Status == "held"}},
	}
	if page > 1 {
		data["Prev"] = pageURL(min(page-1, pageCount))
	}
	if page < pageCount {
		data["Next"] = pageURL(page + 1)
	}
	s.render(w, r, http.StatusOK, "notifications.html", data)
}
