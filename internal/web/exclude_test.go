package web

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// The exclude terms survive saving, are shown, and can be cleared.
func TestAlertExcludeField(t *testing.T) {
	s, mb := authServer(t)
	a := signIn(t, s, mb, "alice@example.com")
	form := url.Values{"name": {"x"}, "channel": {"webhook"}, "frequency": {"instant"}, "target": {"https://example.com/hook"}, "exclude": {"HID:, Bluetooth:"}, "active": {"1"}}
	form.Set("csrf", a.csrf("/subscriptions/new"))
	if w := a.do("POST", "/subscriptions", form); w.Code != 200 {
		t.Fatalf("create: %d", w.Code)
	}
	var id int64
	var filters string
	s.Store.DB.QueryRow(`SELECT id,filters FROM subscriptions`).Scan(&id, &filters)
	if !strings.Contains(filters, `"exclude":["HID:","Bluetooth:"]`) {
		t.Fatalf("filters = %s", filters)
	}
	path := fmt.Sprint("/subscriptions/", id)
	if b := a.do("GET", path, nil).Body.String(); !strings.Contains(b, `name="exclude" value="HID:, Bluetooth:"`) {
		t.Error("form lacks the saved terms")
	}
	if b := a.do("GET", "/account", nil).Body.String(); !strings.Contains(b, "Not “HID:”") {
		t.Error("alert card lacks the exclusion")
	}
	form.Set("exclude", "")
	form.Set("csrf", a.csrf(path))
	a.do("POST", path, form)
	s.Store.DB.QueryRow(`SELECT filters FROM subscriptions`).Scan(&filters)
	if strings.Contains(filters, "exclude") {
		t.Errorf("not cleared: %s", filters)
	}
}
