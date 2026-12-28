// Package source defines data ingestion sources.
package source

import (
	"context"
	"errors"
	"time"

	"dune/internal/store"
)

type Source interface {
	Name() string
	Fetch(ctx context.Context, since time.Time) error
}

// Run records one source execution and preserves its error in source_runs.
func Run(ctx context.Context, st store.Store, name string, fn func(context.Context) (int, error)) (err error) {
	started := time.Now().UTC()
	id, err := st.StartRun(ctx, name, started)
	if err != nil {
		return err
	}
	ctx = store.WithRunID(ctx, id)
	count := 0
	defer func() {
		status, message := "success", ""
		if ctx.Err() == context.Canceled {
			// Shutdown or restart cut the run short; the scheduler re-runs
			// it at once on the next start.
			status = "interrupted"
			if err != nil {
				message = err.Error()
			}
		} else if err != nil {
			status, message = "error", err.Error()
			var partial partialRunError
			if errors.As(err, &partial) {
				status = "partial"
			}
		}
		_ = st.FinishRun(context.Background(), id, status, message, count, time.Now().UTC())
	}()
	count, err = fn(ctx)
	return err
}

type partialRunError struct{ error }

func Partial(err error) error { return partialRunError{err} }
