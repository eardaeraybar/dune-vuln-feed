package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"dune/internal/source/sourcetest"
)

func TestAllowed(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.5.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1"} {
		if Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
}

func TestValidateURL(t *testing.T) {
	ctx := context.Background()
	bad := map[string]string{
		"http://example.com/h":                  "webhook",
		"https://127.0.0.1/h":                   "webhook",
		"https://10.0.0.1/h":                    "webhook",
		"https://[::1]/h":                       "webhook",
		"https://user:pw@example.com/h":         "webhook",
		"https://example.com:8443/h":            "webhook",
		"https://localhost/h":                   "webhook",
		"https://metadata.google.internal/":     "webhook",
		"https://example.com/services/x":        "slack",
		"https://evil.com/webhook.office.com":   "teams",
		"https://webhook.office.com.evil.com/x": "teams",
	}
	for u, ch := range bad {
		if err := ValidateURL(ctx, ch, u); err == nil {
			t.Errorf("%s (%s) accepted", u, ch)
		}
	}
	good := map[string]string{
		"https://example.com/hook":                           "webhook",
		"https://hooks.slack.com/services/T/B/x":             "slack",
		"https://contoso.webhook.office.com/webhookb2/x":     "teams",
		"https://prod-01.westus.logic.azure.com/workflows/x": "teams",
	}
	for u, ch := range good {
		if err := ValidateURL(ctx, ch, u); err != nil {
			t.Errorf("%s (%s) refused: %v", u, ch, err)
		}
	}
}

// The dial-time check refuses before connecting, so no listener is needed.
func TestClientRefusesLoopbackAtDialTime(t *testing.T) {
	_, err := Client().Get("http://127.0.0.1:9/h")
	if err == nil || !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
}

func TestClientRefusesNameResolvingToLoopback(t *testing.T) {
	// "localhost" resolves to 127.0.0.1/::1; the dial-time check must refuse
	// it even though ValidateURL was bypassed (the rebinding case).
	if _, err := Client().Get("http://localhost:9/h"); err == nil || !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	c := Client()
	hit := false
	c.Transport = sourcetest.Handler{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "target.example" {
			hit = true
			return
		}
		http.Redirect(w, r, "https://target.example/", http.StatusFound)
	})}
	resp, err := c.Get("https://hook.example/h")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hit {
		t.Fatalf("redirect followed: status %d hit %v", resp.StatusCode, hit)
	}
}
