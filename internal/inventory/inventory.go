// Package inventory keeps each user's software inventory (products and
// language packages), imports it from SBOMs, lockfiles and CSV files, and
// matches CVEs against it for alerts with the inventory filter.
package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// MaxItems caps one user's inventory.
const MaxItems = 20000

// Item is one inventory entry. A package has an Ecosystem (OSV name: npm,
// PyPI, …); a product has an optional Vendor. Version may list several
// versions, comma-separated (a lockfile can hold more than one).
type Item struct {
	ID        int64
	Kind      string // product | package
	Ecosystem string
	Vendor    string
	Name      string
	Version   string
	Source    string
	CreatedAt string
}

// AnyProduct is the product name of an item that stands for every product
// of its vendor ("Zabbix, *").
const AnyProduct = "*"

// Label is how the item is shown: "npm:tar" or "microsoft exchange_server".
func (i Item) Label() string {
	if i.Kind == "package" {
		return i.Ecosystem + ":" + i.Name
	}
	if i.Name == AnyProduct {
		return i.Vendor + " (all products)"
	}
	if i.Vendor != "" && !i.NamesVendor() {
		return i.Vendor + " " + i.Name
	}
	return i.Name
}

// NamesVendor reports whether the product name already starts with the vendor
// ("apache" / "apache log4j", "axios" / "axios").
func (i Item) NamesVendor() bool {
	v, n := strings.ToLower(i.Vendor), strings.ToLower(i.Name)
	rest, ok := strings.CutPrefix(n, v)
	return v != "" && ok && (rest == "" || strings.ContainsRune(" _-", rune(rest[0])))
}

// key identifies an item for de-duplication.
func (i Item) key() string {
	if i.Kind == "package" {
		return "p\x00" + PackageKey(i.Ecosystem, i.Name)
	}
	return "s\x00" + strings.ToLower(i.Vendor) + "\x00" + strings.ToLower(i.Name)
}

// Ecosystems are the OSV language ecosystems a package may belong to.
var Ecosystems = []string{"npm", "PyPI", "NuGet", "Maven", "Go", "Packagist", "crates.io", "RubyGems", "Pub", "Hex"}

// Ecosystem returns the canonical OSV name for s ("pypi" → "PyPI"), or "".
func Ecosystem(s string) string {
	s = strings.TrimSpace(s)
	for _, e := range Ecosystems {
		if strings.EqualFold(e, s) {
			return e
		}
	}
	switch strings.ToLower(s) {
	case "cargo", "crates", "rust":
		return "crates.io"
	case "gem", "gems", "ruby":
		return "RubyGems"
	case "composer", "php":
		return "Packagist"
	case "golang":
		return "Go"
	case "python", "pip":
		return "PyPI"
	case "dotnet", ".net":
		return "NuGet"
	}
	return ""
}

// PackageKey is the comparison key of a package: ecosystem and name lower
// case, PyPI names normalised as PEP 503 does.
func PackageKey(eco, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if strings.EqualFold(eco, "PyPI") {
		n = strings.Join(strings.FieldsFunc(n, func(r rune) bool { return r == '-' || r == '_' || r == '.' }), "-")
	}
	return strings.ToLower(eco) + ":" + n
}

type Store struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s Store) now() string {
	t := time.Now()
	if s.Now != nil {
		t = s.Now()
	}
	return t.UTC().Format(time.RFC3339Nano)
}

const cols = `id,kind,ecosystem,vendor,name,version,source,created_at`

func scanItems(rows *sql.Rows) ([]Item, error) {
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var i Item
		if err := rows.Scan(&i.ID, &i.Kind, &i.Ecosystem, &i.Vendor, &i.Name, &i.Version, &i.Source, &i.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// List returns a user's inventory, packages first, by name.
func (s Store) List(ctx context.Context, userID int64) ([]Item, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+cols+` FROM inventory WHERE user_id=? ORDER BY kind DESC,ecosystem,vendor,name`, userID)
	if err != nil {
		return nil, err
	}
	return scanItems(rows)
}

func (s Store) Count(ctx context.Context, userID int64) (n int, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT count(*) FROM inventory WHERE user_id=?`, userID).Scan(&n)
	return
}

// SourceCount is how many items one import (file or manual entry) added.
type SourceCount struct {
	Source string
	Count  int
}

func (s Store) Sources(ctx context.Context, userID int64) ([]SourceCount, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT source,count(*) FROM inventory WHERE user_id=? GROUP BY source ORDER BY source`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceCount
	for rows.Next() {
		var c SourceCount
		if err := rows.Scan(&c.Source, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ErrLimit is returned when an import would exceed MaxItems.
var ErrLimit = fmt.Errorf("an inventory holds at most %d items", MaxItems)

// Add stores items under source. An item already in the inventory is
// updated (its versions are merged and it moves to source). With replace,
// what source held before is removed first, so a re-imported lockfile drops
// the packages it no longer lists.
func (s Store) Add(ctx context.Context, userID int64, items []Item, source string, replace bool) (added, updated int, err error) {
	items = Dedupe(items)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	if replace {
		if _, err = tx.ExecContext(ctx, `DELETE FROM inventory WHERE user_id=? AND source=?`, userID, source); err != nil {
			return 0, 0, err
		}
	}
	var have int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM inventory WHERE user_id=?`, userID).Scan(&have); err != nil {
		return 0, 0, err
	}
	now := s.now()
	for _, it := range items {
		var id int64
		var version string
		err = tx.QueryRowContext(ctx, `SELECT id,version FROM inventory WHERE user_id=? AND kind=? AND ecosystem=? AND vendor=? AND name=?`,
			userID, it.Kind, it.Ecosystem, it.Vendor, it.Name).Scan(&id, &version)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if have+added >= MaxItems {
				return 0, 0, ErrLimit
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO inventory(user_id,kind,ecosystem,vendor,name,version,source,created_at) VALUES(?,?,?,?,?,?,?,?)`,
				userID, it.Kind, it.Ecosystem, it.Vendor, it.Name, it.Version, source, now); err != nil {
				return 0, 0, err
			}
			added++
		case err != nil:
			return 0, 0, err
		default:
			if _, err = tx.ExecContext(ctx, `UPDATE inventory SET version=?,source=? WHERE id=?`, mergeVersions(version, it.Version), source, id); err != nil {
				return 0, 0, err
			}
			updated++
		}
	}
	return added, updated, tx.Commit()
}

func (s Store) Delete(ctx context.Context, userID, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM inventory WHERE id=? AND user_id=?`, id, userID)
	return err
}

// PackageKeys returns the keys of the packages in any user's inventory.
func (s Store) PackageKeys(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT ecosystem,name FROM inventory WHERE kind='package'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var eco, name string
		if err = rows.Scan(&eco, &name); err != nil {
			return nil, err
		}
		out[PackageKey(eco, name)] = true
	}
	return out, rows.Err()
}

// Sets returns every user's inventory, compiled for matching, by user id.
func (s Store) Sets(ctx context.Context) (map[int64]*Set, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user_id,`+cols+` FROM inventory`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[int64][]Item{}
	for rows.Next() {
		var u int64
		var i Item
		if err := rows.Scan(&u, &i.ID, &i.Kind, &i.Ecosystem, &i.Vendor, &i.Name, &i.Version, &i.Source, &i.CreatedAt); err != nil {
			return nil, err
		}
		by[u] = append(by[u], i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[int64]*Set{}
	for u, items := range by {
		out[u] = NewSet(items)
	}
	return out, nil
}

// Dedupe merges items with the same key, joining their versions.
func Dedupe(items []Item) []Item {
	idx := map[string]int{}
	var out []Item
	for _, it := range items {
		k := it.key()
		if i, ok := idx[k]; ok {
			out[i].Version = mergeVersions(out[i].Version, it.Version)
			continue
		}
		idx[k] = len(out)
		out = append(out, it)
	}
	return out
}

// maxVersions caps how many versions one item keeps.
const maxVersions = 20

func mergeVersions(a, b string) string {
	seen := map[string]bool{}
	var vs []string
	for _, v := range append(splitVersions(a), splitVersions(b)...) {
		if !seen[v] {
			seen[v] = true
			vs = append(vs, v)
		}
	}
	sort.Slice(vs, func(i, j int) bool { return Compare(vs[i], vs[j]) < 0 })
	if len(vs) > maxVersions {
		vs = vs[len(vs)-maxVersions:]
	}
	return strings.Join(vs, ", ")
}

func splitVersions(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" && len(v) <= 100 {
			out = append(out, v)
		}
	}
	return out
}
