package source

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestHTTPClientDoesNotRetryForbidden(t *testing.T) {
	tr := &sequenceTransport{responses: []*http.Response{response(http.StatusForbidden, http.Header{}, "denied")}}
	c := &HTTPClient{Client: &http.Client{Transport: tr}, Sleep: func(context.Context, time.Duration) error {
		t.Fatal("403 must not be retried by the generic client")
		return nil
	}}
	req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil || resp.StatusCode != http.StatusForbidden || tr.calls != 1 {
		t.Fatalf("status=%v err=%v calls=%d", resp, err, tr.calls)
	}
}

func TestHTTPClientExhaustedRetriesReturnReadableBody(t *testing.T) {
	tr := &sequenceTransport{responses: []*http.Response{
		response(http.StatusServiceUnavailable, http.Header{}, "a"),
		response(http.StatusServiceUnavailable, http.Header{}, "b"),
		response(http.StatusServiceUnavailable, http.Header{}, "last"),
	}}
	var waits []time.Duration
	c := &HTTPClient{Client: &http.Client{Transport: tr}, Retries: 2, Backoff: time.Second,
		Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }}
	req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "last" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if len(waits) != 2 || waits[0] != time.Second || waits[1] != 2*time.Second {
		t.Fatalf("waits=%v", waits)
	}
}

func TestHTTPClientNegativeRetriesDisablesRetry(t *testing.T) {
	tr := &sequenceTransport{responses: []*http.Response{response(http.StatusTooManyRequests, http.Header{}, "")}}
	c := &HTTPClient{Client: &http.Client{Transport: tr}, Retries: -1}
	req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	resp, err := c.Do(context.Background(), req)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests || tr.calls != 1 {
		t.Fatalf("resp=%v err=%v calls=%d", resp, err, tr.calls)
	}
}

func TestRetryAfterParsesSecondsAndDate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d, ok := RetryAfter(http.Header{"Retry-After": {"7"}}, now); !ok || d != 7*time.Second {
		t.Fatalf("seconds: %v %v", d, ok)
	}
	date := now.Add(90 * time.Second).Format(http.TimeFormat)
	if d, ok := RetryAfter(http.Header{"Retry-After": {date}}, now); !ok || d != 90*time.Second {
		t.Fatalf("date: %v %v", d, ok)
	}
	if _, ok := RetryAfter(http.Header{}, now); ok {
		t.Fatal("missing header reported ok")
	}
}
