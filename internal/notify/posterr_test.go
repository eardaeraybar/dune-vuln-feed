package notify

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// Delivery errors are stored and shown, so they must not carry the webhook URL.
func TestPostErrorHidesTheWebhookURL(t *testing.T) {
	n := Notifier{HTTP: &http.Client{Transport: failingTransport{}}}
	err := n.post(t.Context(), "https://hooks.example/secret-token?sig=abc", nil, map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error = %v", err)
	}
}
