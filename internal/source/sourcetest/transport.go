package sourcetest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Response is a deterministic in-memory HTTP response for source tests.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       string
	Requests   []*http.Request
}

func (r *Response) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	r.Requests = append(r.Requests, clone)
	status := r.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	header := r.Header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Body: io.NopCloser(strings.NewReader(r.Body)), Request: req}, nil
}

// Router serves fixed bodies by exact URL; unknown URLs get 404. It records
// every requested URL.
type Router struct {
	Bodies map[string]string
	Seen   []string
	mu     sync.Mutex
}

func (r *Router) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL.String()
	r.mu.Lock()
	r.Seen = append(r.Seen, u)
	r.mu.Unlock()
	body, ok := r.Bodies[u]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

// Client wraps a RoundTripper in an *http.Client.
func Client(rt http.RoundTripper) *http.Client { return &http.Client{Transport: rt} }

// Handler serves requests with an http.Handler in memory (no socket): the
// handler writes to an httptest.ResponseRecorder whose result is returned.
type Handler struct{ http.Handler }

func (h Handler) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body == nil {
		req.Body = http.NoBody
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	resp := w.Result()
	resp.Request = req
	return resp, nil
}
