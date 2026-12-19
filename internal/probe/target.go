package probe

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Target is one TLS listener.
type Target struct {
	Host string // DNS name or IP address, without brackets
	Port string
}

// Addr returns host:port for dialing, with IPv6 addresses in brackets.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, t.Port) }

func (t Target) String() string { return t.Addr() }

// serverName returns the name to send as SNI: empty for an IP address, which
// must not be sent (RFC 6066, section 3).
func (t Target) serverName() string {
	if net.ParseIP(t.Host) != nil {
		return ""
	}
	return t.Host
}

// ParseTarget accepts "host", "host:port", "[ipv6]:port", a bare IPv6 address,
// and an https URL. The port defaults to 443.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	t := Target{Port: "443"}

	switch {
	case strings.Contains(s, "://"):
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("target %q: %w", s, err)
		}
		if u.Scheme != "https" {
			return Target{}, fmt.Errorf("target %q: only https URLs are supported", s)
		}
		t.Host = u.Hostname()
		if p := u.Port(); p != "" {
			t.Port = p
		}
	case net.ParseIP(s) != nil:
		t.Host = s // a bare IPv6 address has colons but no port
	default:
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			// No port. Anything else that is wrong is caught below.
			host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			t.Port = port
		}
		t.Host = host
	}

	// A trailing dot is valid DNS but not valid SNI.
	t.Host = strings.TrimSuffix(t.Host, ".")
	if t.Host == "" || len(t.Host) > 253 || strings.ContainsAny(t.Host, " /\\@?#") {
		return Target{}, fmt.Errorf("target %q: invalid host", s)
	}
	if net.ParseIP(t.Host) == nil && strings.Contains(t.Host, ":") {
		return Target{}, fmt.Errorf("target %q: invalid host", s)
	}
	if n, err := strconv.Atoi(t.Port); err != nil || n < 1 || n > 65535 {
		return Target{}, fmt.Errorf("target %q: invalid port %q", s, t.Port)
	}
	return t, nil
}
