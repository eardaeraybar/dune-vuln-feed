// Package netguard builds an HTTP client for user-supplied webhook URLs that
// cannot reach loopback, private, link-local, CGNAT, metadata or other
// non-public addresses. The check runs at dial time on the resolved IP, so DNS
// rebinding cannot bypass it, and redirects are never followed.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("destination address is not allowed")

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "ff00::/8", "fd00:ec2::254/128",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Allowed reports whether ip is a public unicast address.
func Allowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !Allowed(ip) {
		return fmt.Errorf("%w: %s", ErrBlocked, host)
	}
	return nil
}

// Client returns an HTTP client with dial-time address checks, no proxy, no
// redirects and a 10 s timeout. Callers must cap how much body they read.
func Client() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: control}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Hosts allowed for each typed channel; generic webhooks accept any public host.
var channelHosts = map[string][]string{
	"slack": {"hooks.slack.com"},
	"teams": {".webhook.office.com", ".logic.azure.com", ".powerautomate.com", ".powerplatform.com"},
}

// ValidateURL checks a webhook URL before it is stored: https only, no
// credentials, default port, a host name or public IP, and the channel's host
// allowlist. Resolution-time checks still happen at dial time.
func ValidateURL(ctx context.Context, channel, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 2048 {
		return errors.New("webhook URL must be an https URL without credentials")
	}
	if p := u.Port(); p != "" && p != "443" {
		return errors.New("webhook URL must use the default https port")
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !Allowed(ip) {
			return ErrBlocked
		}
	} else if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || !strings.Contains(host, ".") {
		return ErrBlocked
	}
	if allow, ok := channelHosts[channel]; ok {
		match := false
		for _, a := range allow {
			if host == a || (strings.HasPrefix(a, ".") && strings.HasSuffix(host, a)) {
				match = true
			}
		}
		if !match {
			return fmt.Errorf("%s webhooks must point to %s", channel, strings.Join(allow, ", "))
		}
	}
	return nil
}
