// Package account stores users (username + password), sessions and
// subscriptions. Session and feed tokens are 256 bits from crypto/rand and
// only their SHA-256 is stored; passwords are PBKDF2-SHA256 hashes.
package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"dune/internal/tz"
)

var ErrNotFound = errors.New("not found")

// SessionTTL: re-authenticate every 12 hours.
const SessionTTL = 12 * time.Hour

type Store struct {
	DB *sql.DB
	// Read is an optional read-only pool. DB has a single connection that the
	// collector holds during its transactions, so without Read every page
	// (session check) waits for them.
	Read *sql.DB
	Now  func() time.Time
}

func (s Store) reader() *sql.DB {
	if s.Read != nil {
		return s.Read
	}
	return s.DB
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// NewToken returns a random URL-safe token with an optional prefix.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Hash is the stored form of a token.
func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

type User struct {
	ID         int64
	Username   string
	Role       string // "admin" or "user"
	MustChange bool   // signed in with a one-time password; must set a new one
}

type Session struct {
	User User
	CSRF string
	// Owner is the account that holds the shared alerts and inventory: every
	// admin edits them and other users only see them. 0 without an admin.
	Owner int64
}

// SharedOwner is Session.Owner for work done outside a request.
func (s Store) SharedOwner(ctx context.Context) (int64, error) {
	var id int64
	err := s.reader().QueryRowContext(ctx, `SELECT COALESCE(`+ownerSQL+`,0)`).Scan(&id)
	return id, err
}

// CanEdit reports whether the user may change alerts and the inventory.
func (v Session) CanEdit() bool { return v.User.Role == "admin" }

// ownerSQL picks the admin whose rows are the shared ones. reassign keeps the
// rows with that account when admins come and go.
const ownerSQL = `(SELECT id FROM users WHERE role='admin' ORDER BY disabled,id LIMIT 1)`

// CreateSession returns the cookie value; the DB keeps only its hash.
func (s Store) CreateSession(ctx context.Context, userID int64) (string, error) {
	tok := NewToken("")
	now := s.now()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(id,user_id,expires_at,created_at,csrf) VALUES(?,?,?,?,?)`, Hash(tok), userID, ts(now.Add(SessionTTL)), ts(now), NewToken(""))
	return tok, err
}

func (s Store) GetSession(ctx context.Context, token string) (Session, error) {
	var v Session
	err := s.reader().QueryRowContext(ctx, `SELECT u.id,u.username,u.role,u.must_change,s.csrf,COALESCE(`+ownerSQL+`,0) FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=? AND s.expires_at>? AND u.disabled=0`, Hash(token), ts(s.now())).Scan(&v.User.ID, &v.User.Username, &v.User.Role, &v.User.MustChange, &v.CSRF, &v.Owner)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	return v, err
}

func (s Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, Hash(token))
	return err
}

// PurgeExpired removes expired sessions.
func (s Store) PurgeExpired(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<=?`, ts(s.now()))
	return err
}

// EqualCSRF compares in constant time.
func EqualCSRF(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Subscriptions.

type Filters struct {
	Vendors  []string `json:"vendors,omitempty"`
	Products []string `json:"products,omitempty"`
	Keywords []string `json:"keywords,omitempty"`
	// Exclude drops CVEs whose title contains one of these terms.
	Exclude        []string `json:"exclude,omitempty"`
	MinCVSS        float64  `json:"min_cvss,omitempty"`
	MinEPSS        float64  `json:"min_epss,omitempty"`
	KEVOnly        bool     `json:"kev_only,omitempty"`
	RequireExploit bool     `json:"require_exploit,omitempty"`
	EventTypes     []string `json:"event_types,omitempty"`
	// Inventory limits the alert to CVEs that touch the owner's software
	// inventory (internal/inventory).
	Inventory bool `json:"inventory,omitempty"`
}

type Subscription struct {
	ID            int64
	UserID        int64
	Name          string
	Filters       Filters
	Channel       string // slack | teams | webhook
	Target        string // webhook URL
	Frequency     string // instant | daily | weekly
	Active        bool
	WebhookSecret string
	CreatedAt     string
}

var (
	Channels    = []string{"slack", "teams", "webhook"}
	Frequencies = []string{"instant", "daily", "weekly"}
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (v Subscription) Validate() error {
	if strings.TrimSpace(v.Name) == "" || len(v.Name) > 100 {
		return errors.New("name is required (max 100 characters)")
	}
	if !contains(Channels, v.Channel) {
		return errors.New("unknown channel")
	}
	if !contains(Frequencies, v.Frequency) {
		return errors.New("unknown frequency")
	}
	f := v.Filters
	if f.MinCVSS < 0 || f.MinCVSS > 10 || f.MinEPSS < 0 || f.MinEPSS > 1 {
		return errors.New("minimum CVSS must be 0–10 and minimum EPSS 0–100%")
	}
	if len(f.Vendors)+len(f.Products)+len(f.Keywords)+len(f.Exclude) > 100 {
		return errors.New("too many filter terms")
	}
	return nil
}

const subCols = `id,user_id,name,filters,channel,target,frequency,active,COALESCE(webhook_secret,''),created_at`

func scanSub(row interface{ Scan(...any) error }) (Subscription, error) {
	var v Subscription
	var filters string
	var active int
	if err := row.Scan(&v.ID, &v.UserID, &v.Name, &filters, &v.Channel, &v.Target, &v.Frequency, &active, &v.WebhookSecret, &v.CreatedAt); err != nil {
		return v, err
	}
	v.Active = active != 0
	return v, json.Unmarshal([]byte(filters), &v.Filters)
}

// MaxSubscriptions caps subscriptions per user.
const MaxSubscriptions = 50

func (s Store) CreateSubscription(ctx context.Context, v Subscription) (int64, error) {
	if err := v.Validate(); err != nil {
		return 0, err
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM subscriptions WHERE user_id=?`, v.UserID).Scan(&n); err != nil {
		return 0, err
	}
	if n >= MaxSubscriptions {
		return 0, errors.New("subscription limit reached")
	}
	f, _ := json.Marshal(v.Filters)
	secret := ""
	if v.Channel == "webhook" {
		secret = NewToken("whsec_")
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO subscriptions(user_id,name,filters,channel,target,frequency,active,webhook_secret,created_at,updated_at) VALUES(?,?,?,?,?,?,1,NULLIF(?,''),?,?)`,
		v.UserID, v.Name, string(f), v.Channel, v.Target, v.Frequency, secret, ts(s.now()), ts(s.now()))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetSubscription is always scoped by user: another user's id is ErrNotFound.
func (s Store) GetSubscription(ctx context.Context, userID, id int64) (Subscription, error) {
	v, err := scanSub(s.reader().QueryRowContext(ctx, `SELECT `+subCols+` FROM subscriptions WHERE id=? AND user_id=?`, id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	return v, err
}

func (s Store) ListSubscriptions(ctx context.Context, userID int64) ([]Subscription, error) {
	return s.querySubs(ctx, `SELECT `+subCols+` FROM subscriptions WHERE user_id=? ORDER BY id`, userID)
}

// ActiveSubscriptions returns every active subscription (for the matcher).
func (s Store) ActiveSubscriptions(ctx context.Context) ([]Subscription, error) {
	return s.querySubs(ctx, `SELECT `+subCols+` FROM subscriptions WHERE active=1 ORDER BY id`)
}

func (s Store) querySubs(ctx context.Context, q string, args ...any) ([]Subscription, error) {
	rows, err := s.reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subscription
	for rows.Next() {
		v, err := scanSub(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// NextSend returns when a delivery created at now should go out.
func NextSend(freq string, now time.Time) time.Time {
	local := now.In(tz.Zone)
	at := time.Date(local.Year(), local.Month(), local.Day(), 8, 0, 0, 0, tz.Zone)
	switch freq {
	case "daily":
		if !at.After(local) {
			at = at.AddDate(0, 0, 1)
		}
	case "weekly":
		days := (int(time.Monday) - int(at.Weekday()) + 7) % 7
		at = at.AddDate(0, 0, days)
		if !at.After(local) {
			at = at.AddDate(0, 0, 7)
		}
	default:
		return now.UTC()
	}
	return at.UTC()
}

// UpdateSubscription saves an alert. When its frequency changes, deliveries
// still waiting for their first attempt move to the new schedule; retries keep
// their back-off time.
func (s Store) UpdateSubscription(ctx context.Context, v Subscription) error {
	if err := v.Validate(); err != nil {
		return err
	}
	old, err := s.GetSubscription(ctx, v.UserID, v.ID)
	if err != nil {
		return err
	}
	secret := old.WebhookSecret
	if v.Channel == "webhook" && secret == "" {
		secret = NewToken("whsec_")
	}
	if v.Channel != "webhook" {
		secret = ""
	}
	f, _ := json.Marshal(v.Filters)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE subscriptions SET name=?,filters=?,channel=?,target=?,frequency=?,active=?,webhook_secret=NULLIF(?,''),updated_at=? WHERE id=? AND user_id=?`,
		v.Name, string(f), v.Channel, v.Target, v.Frequency, boolInt(v.Active), secret, ts(s.now()), v.ID, v.UserID)
	if err != nil {
		return err
	}
	if v.Frequency != old.Frequency {
		if _, err = tx.ExecContext(ctx, `UPDATE deliveries SET next_attempt_at=? WHERE subscription_id=? AND status='pending' AND attempts=0`,
			ts(NextSend(v.Frequency, s.now())), v.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s Store) DeleteSubscription(ctx context.Context, userID, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM deliveries WHERE subscription_id IN (SELECT id FROM subscriptions WHERE id=? AND user_id=?)`, id, userID)
	if err != nil {
		return err
	}
	_ = res
	res, err = tx.ExecContext(ctx, `DELETE FROM subscriptions WHERE id=? AND user_id=?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
