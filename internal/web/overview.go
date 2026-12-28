package web

import (
	"context"
	"log"
	"sync"
	"time"

	"dune/internal/store"
)

// overviewDays is the trending window the overview shows.
const overviewDays = 7

// Sources are collected every 5 minutes at most, so numbers this old are
// still current. KeepWarm renews them well before a request has to.
const (
	overviewTTL   = 3 * time.Minute
	warmEvery     = time.Minute
	warmInventory = 5 * time.Minute // half of the inventory caches' lifetime
)

// overviewData is the part of the overview that is the same for everyone.
// It is shared between requests and must not be modified.
type overviewData struct {
	at        time.Time
	dashboard store.Dashboard
	trending  *trending
}

// OverviewCache holds the latest overviewData. A nil cache holds nothing.
type OverviewCache struct {
	mu  sync.Mutex
	gen int
	v   *overviewData
}

func (c *OverviewCache) get() (*overviewData, int) {
	if c == nil {
		return nil, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v, c.gen
}

// put keeps v unless the cache was cleared after gen was read.
func (c *OverviewCache) put(v *overviewData, gen int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen == c.gen {
		c.v = v
	}
}

// forget drops the numbers after an admin changes what they count.
func (c *OverviewCache) forget() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.v = nil
}

func (s Server) overview(ctx context.Context) (*overviewData, error) {
	// A new day moves every "last n days" window.
	if v, _ := s.Overview.get(); v != nil {
		now := s.now()
		if now.Sub(v.at) < overviewTTL && now.Format(time.DateOnly) == v.at.Format(time.DateOnly) {
			return v, nil
		}
	}
	return s.refreshOverview(ctx)
}

func (s Server) refreshOverview(ctx context.Context) (*overviewData, error) {
	_, gen := s.Overview.get()
	v := &overviewData{at: s.now()}
	var err error
	if v.dashboard, err = s.Store.Dashboard(ctx, v.at); err != nil {
		return nil, err
	}
	if v.trending, err = s.computeTrending(ctx, overviewDays, false, nil); err != nil {
		return nil, err
	}
	s.Overview.put(v, gen)
	return v, nil
}

// KeepWarm renews the overview and the shared inventory's matches in the
// background until ctx is done, so no page load has to compute them.
func (s Server) KeepWarm(ctx context.Context) {
	t := time.NewTicker(warmEvery)
	defer t.Stop()
	for {
		s.warm(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s Server) warm(ctx context.Context) {
	if _, err := s.refreshOverview(ctx); err != nil && ctx.Err() == nil {
		log.Printf("refresh overview: %v", err)
	}
	owner, err := s.Accounts.SharedOwner(ctx)
	if err == nil && owner != 0 {
		s.freshSummary(ctx, owner, warmInventory)
		_, err = s.freshMatches(ctx, owner, warmInventory)
	}
	if err != nil && ctx.Err() == nil {
		log.Printf("refresh inventory matches: %v", err)
	}
}
