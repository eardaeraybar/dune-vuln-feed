package store

import (
	"context"
	"time"
)

// How long working data is kept. Nothing reads further back: a collector pass
// only looks at the runs it started, and EPSS history serves the 7-day jump
// rule and the "crossed 10%" date, which scores keeps once it is known.
const (
	KeepRunDetails  = 7 * 24 * time.Hour
	KeepEPSSHistory = 45 * 24 * time.Hour
)

// pruneBatch rows go per statement, so the single write connection is free
// for the collector in between.
var pruneBatch = 20000

// Prune deletes per-run bookkeeping and EPSS history that is past its
// retention. The newest EPSS row of a CVE always stays, however old it is.
func (s Store) Prune(ctx context.Context, now time.Time) (int64, error) {
	runs := now.UTC().Add(-KeepRunDetails).Format(time.RFC3339Nano)
	epss := now.UTC().Add(-KeepEPSSHistory).Format("2006-01-02")
	var total int64
	for _, p := range []struct{ query, before string }{
		{`DELETE FROM touched_cves WHERE rowid IN (SELECT t.rowid FROM touched_cves t JOIN source_runs r ON r.id=t.run_id WHERE r.started_at<? LIMIT ?)`, runs},
		{`DELETE FROM baselines WHERE rowid IN (SELECT b.rowid FROM baselines b JOIN source_runs r ON r.id=b.run_id WHERE r.started_at<? LIMIT ?)`, runs},
		{`DELETE FROM epss WHERE rowid IN (SELECT e.rowid FROM epss e WHERE e.date<? AND EXISTS(SELECT 1 FROM epss n WHERE n.cve_id=e.cve_id AND n.date>e.date) LIMIT ?)`, epss},
	} {
		for {
			res, err := s.DB.ExecContext(ctx, p.query, p.before, pruneBatch)
			if err != nil {
				return total, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return total, err
			}
			total += n
			if n < int64(pruneBatch) {
				break
			}
		}
	}
	return total, nil
}
