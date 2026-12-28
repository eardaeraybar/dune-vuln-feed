package source

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// HTTPClient supports conditional requests and retries transient failures.
type HTTPClient struct {
	Client     *http.Client
	mu         sync.Mutex
	validators map[string]string
	Backoff    time.Duration
	// Retries is the number of retries for network errors, 429 and 5xx.
	// 0 selects the default (5); a negative value disables retries.
	Retries int
	MaxBody int64
	// Sleep waits between retries; nil uses a context-aware timer.
	Sleep func(context.Context, time.Duration) error
}

func (h *HTTPClient) sleep(ctx context.Context, d time.Duration) error {
	if h.Sleep != nil {
		return h.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RetryAfter parses a Retry-After header (seconds or HTTP date). ok is false
// when the header is absent or invalid.
func RetryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	v := h.Get("Retry-After")
	if v == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(v); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second, true
	}
	if when, err := http.ParseTime(v); err == nil {
		d := when.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

func (h *HTTPClient) SetValidators(url, etag, modified string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.validators == nil {
		h.validators = make(map[string]string)
	}
	h.validators[url+"\x00etag"] = etag
	h.validators[url+"\x00modified"] = modified
}

func (h *HTTPClient) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.Client == nil {
		h.Client = &http.Client{Timeout: 30 * time.Second}
	}
	client := h.Client
	if h.validators == nil {
		h.validators = make(map[string]string)
	}
	etag := h.validators[req.URL.String()+"\x00etag"]
	modified := h.validators[req.URL.String()+"\x00modified"]
	h.mu.Unlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	retries := h.Retries
	if retries == 0 {
		retries = 5
	} else if retries < 0 {
		retries = 0
	}
	delay := h.Backoff
	if delay <= 0 {
		delay = 2 * time.Second
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		retry := err != nil || resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500)
		if !retry {
			if resp.StatusCode != http.StatusNotModified {
				h.mu.Lock()
				if v := resp.Header.Get("ETag"); v != "" {
					h.validators[req.URL.String()+"\x00etag"] = v
				}
				if v := resp.Header.Get("Last-Modified"); v != "" {
					h.validators[req.URL.String()+"\x00modified"] = v
				}
				h.mu.Unlock()
			}
			if resp.Body != nil {
				limit := h.MaxBody
				if limit <= 0 {
					limit = 64 << 20
				}
				resp.Body = &limitedReadCloser{Reader: &maxReader{r: resp.Body, remaining: limit}, Closer: resp.Body}
			}
			return resp, nil
		}
		if attempt >= retries {
			// Return the last response unread so callers can report its status.
			return resp, err
		}
		if resp != nil {
			resp.Body.Close()
		}
		wait := delay
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			if d, ok := RetryAfter(resp.Header, time.Now()); ok {
				wait = d
			}
		}
		if wait > 5*time.Minute {
			wait = 5 * time.Minute
		}
		if err := h.sleep(ctx, wait); err != nil {
			return nil, err
		}
		delay *= 2
	}
}

type limitedReadCloser struct {
	io.Reader
	io.Closer
}
type maxReader struct {
	r         io.Reader
	remaining int64
}

func (r *maxReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		var probe [1]byte
		n, err := r.r.Read(probe[:])
		if n > 0 {
			return 0, errors.New("response body exceeds configured limit")
		}
		return 0, err
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.r.Read(p)
	r.remaining -= int64(n)
	return n, err
}
