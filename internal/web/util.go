package web

import (
	"net"
	"net/http"
	"strings"
	"unicode"
)

var eventTypes = map[string]bool{"new_cve": true, "exploited_in_wild": true, "high_risk_added": true, "kev_added": true, "poc_published": true, "exp_published": true, "epss_jump": true, "cvss_changed": true, "patch_available": true, "malicious_package": true}

// clientIP returns the address used for rate limiting. When a trusted proxy
// header is configured and holds a valid IP, it wins.
func (s Server) clientIP(r *http.Request) string {
	if s.ClientIPHeader != "" {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get(s.ClientIPHeader))); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sentence turns a lower-case error message into a sentence for display:
// first letter capitalised, a full stop at the end.
func sentence(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return msg
	}
	r := []rune(msg)
	r[0] = unicode.ToUpper(r[0])
	msg = string(r)
	if !strings.HasSuffix(msg, ".") && !strings.HasSuffix(msg, "!") && !strings.HasSuffix(msg, "?") && !strings.HasSuffix(msg, ")") {
		msg += "."
	}
	return msg
}
