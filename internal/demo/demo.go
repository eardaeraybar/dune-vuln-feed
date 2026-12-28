// Package demo fills a new database with sample data: a small set of public
// CVE records as they stood on 21 December 2026, plus an invented software
// inventory, alerts and deliveries. See NOTICE for where the records come from.
package demo

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"dune/internal/account"
	"dune/internal/inventory"
	"dune/internal/store"
)

//go:embed data.json
var data []byte

// Username and Password sign in to the demo. They exist only in its
// throw-away database, which listens on this computer alone.
const (
	Username = "demo"
	Password = "spice-must-flow-2026"
)

// Now is the moment the sample was taken; the demo's clock starts here so
// "last 7 days" has something to show.
var Now = time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC)

// HTTP refuses every request, so the demo never reaches the network.
var HTTP = &http.Client{Transport: refuse{}}

type refuse struct{}

func (refuse) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("the demo does not send anything")
}

// Load fills an empty, migrated database.
func Load(ctx context.Context, d *sql.DB) error {
	var tables []struct {
		Table string
		Cols  []string
		Rows  [][]any
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&tables); err != nil {
		return fmt.Errorf("demo data: %w", err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range tables {
		q := `INSERT INTO ` + t.Table + `("` + strings.Join(t.Cols, `","`) + `") VALUES(?` + strings.Repeat(",?", len(t.Cols)-1) + `)`
		for _, row := range t.Rows {
			for i, v := range row {
				if n, ok := v.(json.Number); ok {
					if row[i], err = n.Int64(); err != nil {
						row[i], _ = n.Float64()
					}
				}
			}
			if _, err = tx.ExecContext(ctx, q, row...); err != nil {
				return fmt.Errorf("demo data: %s: %w", t.Table, err)
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if _, err = (store.Store{DB: d}).RescoreAll(ctx, 1000, Now, nil); err != nil {
		return err
	}
	if err = examples(ctx, d); err != nil {
		return err
	}
	return people(ctx, d)
}

// examples adds invented rows, all named "example", for the two pages whose
// real content is not ours to pass on, and dates the source runs just before
// Now: the sample was not taken in one go.
func examples(ctx context.Context, d *sql.DB) error {
	at := func(ago time.Duration) string { return Now.Add(-ago).Format(time.RFC3339Nano) }
	if _, err := d.ExecContext(ctx, `UPDATE source_runs SET started_at=?,finished_at=?`, at(4*time.Minute), at(3*time.Minute)); err != nil {
		return err
	}
	for i, p := range []struct{ eco, name, versions string }{
		{"npm", "example-colour-utils", `[]`}, {"PyPI", "example-requests-helper", `[]`}, {"npm", "example-date-picker", `["4.2.1","4.2.2"]`},
	} {
		whole := p.versions == `[]`
		if _, err := d.ExecContext(ctx, `INSERT INTO malware(pkg_key,id,ecosystem,package,whole,versions,published) VALUES(?,?,?,?,?,?,?)`,
			inventory.PackageKey(p.eco, p.name), fmt.Sprintf("MAL-0000-%d", i+1), p.eco, p.name, whole, p.versions, at(time.Duration(i*9+2)*time.Hour)); err != nil {
			return err
		}
	}
	for i, title := range []string{"Example VPN gateway: authentication bypass under investigation", "Example mail server: update available for three vulnerabilities", "Example router firmware: hard-coded credentials"} {
		if _, err := d.ExecContext(ctx, `INSERT INTO news_items(source,item_id,url,title,published,first_seen) VALUES(?,?,?,?,?,?)`,
			[]string{"certcc", "jvn", "fulldisclosure"}[i], fmt.Sprintf("example-%d", i+1), "https://example.com/advisory", title, at(time.Duration(i*7+3)*time.Hour), at(time.Duration(i*7+3)*time.Hour)); err != nil {
			return err
		}
	}
	return nil
}

// people adds the invented part: an admin, an inventory, alerts and what
// they sent.
func people(ctx context.Context, d *sql.DB) error {
	hash, err := account.HashPassword(Password)
	if err != nil {
		return err
	}
	stamp := Now.Format(time.RFC3339Nano)
	res, err := d.ExecContext(ctx, `INSERT INTO users(username,role,password_hash,must_change,created_at) VALUES(?,'admin',?,0,?)`, Username, hash, stamp)
	if err != nil {
		return err
	}
	uid, err := res.LastInsertId()
	if err != nil {
		return err
	}
	var items []inventory.Item
	for _, p := range [][2]string{{"Drupal", "Drupal"}, {"JetBrains", "TeamCity"}, {"OSGeo", "GeoServer"}, {"Apache", "Roller"}, {"Roundcube", "Webmail"}, {"Linux", "Linux Kernel"}} {
		items = append(items, inventory.Item{Kind: "product", Vendor: p[0], Name: p[1]})
	}
	for _, p := range [][3]string{{"npm", "axios", "1.6.0"}, {"npm", "tar", "6.1.0"}, {"PyPI", "django", "4.2.0"}, {"Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"}} {
		items = append(items, inventory.Item{Kind: "package", Ecosystem: p[0], Name: p[1], Version: p[2]})
	}
	if _, _, err = (inventory.Store{DB: d}).Add(ctx, uid, items, "example-inventory.csv", false); err != nil {
		return err
	}
	accounts := account.Store{DB: d, Now: func() time.Time { return Now }}
	var first int64
	for i, s := range []account.Subscription{
		{Name: "Exploited in the wild", Frequency: "instant", Filters: account.Filters{EventTypes: []string{"kev_added", "exploited_in_wild"}}},
		{Name: "Our software", Frequency: "daily", Filters: account.Filters{Inventory: true, MinCVSS: 7}},
		{Name: "Weekly review", Frequency: "weekly", Filters: account.Filters{MinCVSS: 9}},
	} {
		s.UserID, s.Channel, s.Target = uid, "webhook", "https://example.com/dune-hook"
		id, err := accounts.CreateSubscription(ctx, s)
		if err != nil {
			return err
		}
		if i == 0 {
			first = id
		}
	}
	_, err = d.ExecContext(ctx, `INSERT INTO deliveries(subscription_id,event_id,status,attempts,created_at,sent_at)
		SELECT ?,id,'sent',1,created_at,created_at FROM events WHERE type IN ('kev_added','exploited_in_wild')`, first)
	return err
}
