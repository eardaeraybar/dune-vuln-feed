package source

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type sequenceTransport struct {
	responses []*http.Response
	calls     int
}

func (s *sequenceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls++
	resp := s.responses[0]
	s.responses = s.responses[1:]
	return resp, nil
}
func response(code int, headers http.Header, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: headers, Body: io.NopCloser(strings.NewReader(body)), Request: &http.Request{}}
}

func TestHTTPClientRetries429AndCapsBody(t *testing.T) {
	tr := &sequenceTransport{responses: []*http.Response{response(429, http.Header{"Retry-After": []string{"0"}}, ""), response(200, nil, "12345")}}
	h := &HTTPClient{Client: &http.Client{Transport: tr}, Retries: 1, MaxBody: 4}
	r, err := h.Do(context.Background(), mustRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err == nil || string(b) != "1234" {
		t.Fatalf("body=%q err=%v", b, err)
	}
	if tr.calls != 2 {
		t.Fatalf("calls=%d", tr.calls)
	}
}
func TestHTTPClientDoesNotRetryCancelledContext(t *testing.T) {
	tr := &sequenceTransport{responses: []*http.Response{response(429, nil, "")}}
	h := &HTTPClient{Client: &http.Client{Transport: tr}, Retries: 5}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := h.Do(ctx, mustRequest(t))
	if err == nil || tr.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, tr.calls)
	}
}
func mustRequest(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, "https://example.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
