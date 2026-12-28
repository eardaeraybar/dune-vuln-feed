package account

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Users are created by an administrator with a one-time password, which
// must be changed at first sign-in. There is no self-registration.

const (
	pbkdf2Iterations = 600_000 // OWASP 2023+ for PBKDF2-HMAC-SHA256
	maxFailures      = 10
	lockout          = 15 * time.Minute
)

var (
	ErrBadCredentials = errors.New("wrong username or password")
	ErrLocked         = errors.New("too many failed attempts; try again later")
	usernameRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	Roles             = []string{"user", "admin"}
)

// NormalizeUsername lower-cases and validates a username.
func NormalizeUsername(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	return v, usernameRe.MatchString(v)
}

// HashPassword returns "pbkdf2-sha256$iter$salt$hash" (base64, no padding).
func HashPassword(pw string) (string, error) {
	pw = normalizePassword(pw)
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// dummyHash keeps the timing of unknown usernames close to known ones.
var dummyHash, _ = HashPassword("timing-equaliser-not-a-password")

func checkPassword(stored, pw string) bool {
	n := normalizePassword(pw)
	// Hashes made before normalization hold the text as it was typed.
	return checkExact(stored, n) || n != pw && checkExact(stored, pw)
}

func checkExact(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 100_000 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// CreateUser adds a user with a one-time password and returns it.
func (s Store) CreateUser(ctx context.Context, username, role string) (string, error) {
	u, ok := NormalizeUsername(username)
	if !ok {
		return "", errors.New("username: 1–64 characters, a–z 0–9 . _ - (starting with a letter or digit)")
	}
	if !contains(Roles, role) {
		return "", errors.New("unknown role")
	}
	pw := TempPassword()
	h, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO users(username,role,password_hash,must_change,created_at) VALUES(?,?,?,1,?)`, u, role, h, ts(s.now()))
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return "", errors.New("that username already exists")
	}
	return pw, err
}

// ResetPassword issues a new one-time password and signs the user out everywhere.
func (s Store) ResetPassword(ctx context.Context, username string) (string, error) {
	pw := TempPassword()
	h, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	if err := s.updateUser(ctx, username, `password_hash=?,must_change=1,failed_logins=0,locked_until=''`, h); err != nil {
		return "", err
	}
	return pw, s.dropSessions(ctx, username)
}

func (s Store) SetDisabled(ctx context.Context, username string, disabled bool) error {
	if err := s.updateAdmins(ctx, username, `disabled=?`, boolInt(disabled)); err != nil {
		return err
	}
	if disabled {
		return s.dropSessions(ctx, username)
	}
	return nil
}

// updateAdmins changes a field that decides who the owner is, and hands the
// shared rows over in the same transaction.
func (s Store) updateAdmins(ctx context.Context, username, set string, arg any) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if err = tx.QueryRowContext(ctx, `UPDATE users SET `+set+` WHERE username=? RETURNING id`, arg, strings.ToLower(strings.TrimSpace(username))).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if err = reassign(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// reassign gives the alerts and inventory of the admins and of the account
// that just changed to the current owner. Items the owner already has stay
// where they are. Without an admin nothing moves.
func reassign(ctx context.Context, tx *sql.Tx, changed int64) error {
	for _, q := range []string{`UPDATE subscriptions`, `UPDATE OR IGNORE inventory`} {
		if _, err := tx.ExecContext(ctx, q+` SET user_id=`+ownerSQL+` WHERE `+ownerSQL+` IS NOT NULL AND user_id<>`+ownerSQL+`
			AND (user_id=? OR user_id IN (SELECT id FROM users WHERE role='admin'))`, changed); err != nil {
			return err
		}
	}
	return nil
}

// ErrLastAdmin refuses to remove the last active admin.
var ErrLastAdmin = errors.New("keep at least one active admin")

// DeleteUser removes an account and its sessions. An admin's alerts and
// inventory are shared, so they pass to the remaining admin; alerts returns how
// many alerts of its own a non-admin account took with it. The last active
// admin cannot be deleted. Manual risk marks the
// user made stay; the admin page shows them as made by a deleted user.
func (s Store) DeleteUser(ctx context.Context, username string) (alerts int, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	var role string
	var disabled int
	if err = tx.QueryRowContext(ctx, `SELECT id,role,disabled FROM users WHERE username=?`, username).Scan(&id, &role, &disabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if role == "admin" && disabled == 0 {
		var others int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?`, id).Scan(&others); err != nil {
			return 0, err
		}
		if others == 0 {
			return 0, ErrLastAdmin
		}
	}
	if role == "admin" {
		// No longer an admin, so the owner is one of the others.
		if _, err = tx.ExecContext(ctx, `UPDATE users SET role='user' WHERE id=?`, id); err != nil {
			return 0, err
		}
		if err = reassign(ctx, tx, id); err != nil {
			return 0, err
		}
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM subscriptions WHERE user_id=?`, id).Scan(&alerts); err != nil {
		return 0, err
	}
	for _, q := range []string{
		`DELETE FROM deliveries WHERE subscription_id IN (SELECT id FROM subscriptions WHERE user_id=?)`,
		`DELETE FROM subscriptions WHERE user_id=?`,
		`DELETE FROM inventory WHERE user_id=?`,
		`DELETE FROM sessions WHERE user_id=?`,
		`DELETE FROM users WHERE id=?`,
	} {
		if _, err = tx.ExecContext(ctx, q, id); err != nil {
			return 0, err
		}
	}
	return alerts, tx.Commit()
}

func (s Store) SetUserRole(ctx context.Context, username, role string) error {
	if !contains(Roles, role) {
		return errors.New("unknown role")
	}
	return s.updateAdmins(ctx, username, `role=?`, role)
}

func (s Store) updateUser(ctx context.Context, username, set string, arg any) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET `+set+` WHERE username=?`, arg, strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s Store) dropSessions(ctx context.Context, username string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)`, strings.ToLower(strings.TrimSpace(username)))
	return err
}

// ActiveAdmins counts enabled admins (the last one cannot be disabled or demoted).
func (s Store) ActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	return n, err
}

// Authenticate checks a username and password. After maxFailures wrong
// passwords the account is locked for a while; the error never says whether
// the username exists.
func (s Store) Authenticate(ctx context.Context, username, pw string) (User, error) {
	name, _ := NormalizeUsername(username)
	var u User
	var hash, lockedUntil string
	var disabled, failures int
	err := s.DB.QueryRowContext(ctx, `SELECT id,username,role,must_change,password_hash,disabled,failed_logins,locked_until FROM users WHERE username=?`, name).
		Scan(&u.ID, &u.Username, &u.Role, &u.MustChange, &hash, &disabled, &failures, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		checkPassword(dummyHash, pw)
		return User{}, ErrBadCredentials
	}
	if err != nil {
		return User{}, err
	}
	if lockedUntil != "" && lockedUntil > ts(s.now()) {
		return User{}, ErrLocked
	}
	if utf8.RuneCountInString(pw) > maxPassword || !checkPassword(hash, pw) || disabled != 0 {
		failures++
		locked := ""
		if failures >= maxFailures {
			locked, failures = ts(s.now().Add(lockout)), 0
		}
		_, _ = s.DB.ExecContext(ctx, `UPDATE users SET failed_logins=?,locked_until=? WHERE id=?`, failures, locked, u.ID)
		return User{}, ErrBadCredentials
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE users SET failed_logins=0,locked_until='',last_login_at=? WHERE id=?`, ts(s.now()), u.ID)
	return u, err
}

// ChangePassword sets a new password after checking the current one, and
// signs out the user's other sessions.
func (s Store) ChangePassword(ctx context.Context, u User, current, next, keepSession string) error {
	if _, err := s.Authenticate(ctx, u.Username, current); err != nil {
		return errors.New("the current password is wrong")
	}
	if normalizePassword(current) == normalizePassword(next) {
		return errors.New("choose a password different from the current one")
	}
	if err := ValidatePassword(u.Username, next); err != nil {
		return err
	}
	h, err := HashPassword(next)
	if err != nil {
		return err
	}
	if _, err = s.DB.ExecContext(ctx, `UPDATE users SET password_hash=?,must_change=0 WHERE id=?`, h, u.ID); err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id<>?`, u.ID, Hash(keepSession))
	return err
}

type UserInfo struct {
	Username, Role, CreatedAt, LastLogin string
	Disabled, MustChange, Locked         bool
}

func (s Store) ListUsers(ctx context.Context) ([]UserInfo, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT username,role,created_at,COALESCE(last_login_at,''),disabled,must_change,locked_until>? FROM users ORDER BY username`, ts(s.now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserInfo
	for rows.Next() {
		var v UserInfo
		if err := rows.Scan(&v.Username, &v.Role, &v.CreatedAt, &v.LastLogin, &v.Disabled, &v.MustChange, &v.Locked); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
