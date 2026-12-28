package source

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"dune/internal/db"
	"dune/internal/store"
)

func TestRunRecordsShutdownAsInterrupted(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "s.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx, cancel := context.WithCancel(context.Background())
	_ = Run(ctx, st, "csaf", func(ctx context.Context) (int, error) {
		cancel()
		return 3, Partial(errors.New("siemens: " + ctx.Err().Error()))
	})
	_ = Run(context.Background(), st, "kev", func(context.Context) (int, error) {
		return 0, errors.New("boom")
	})
	got := map[string]string{}
	rows, err := d.Query(`SELECT source, status FROM source_runs`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n, s string
		_ = rows.Scan(&n, &s)
		got[n] = s
	}
	if got["csaf"] != "interrupted" || got["kev"] != "error" {
		t.Fatalf("statuses=%v", got)
	}
}
