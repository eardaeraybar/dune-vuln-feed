// Package db holds database access. The blank import registers the pure-Go
// SQLite driver ("sqlite") and keeps it in vendor/.
package db

import _ "modernc.org/sqlite"
