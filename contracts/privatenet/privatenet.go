// Package privatenet holds the rules of form of a private network
// (ARCHITECTURE.md 9), the same for the policy that gives one
// (contracts/policy) and for osixia-atoll-agent, which keeps it and applies
// it: a network the policy accepts is never refused later for its form.
package privatenet

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds of a private network.
const (
	MaxDestinations = 64
	MaxDNS          = 4
	MaxDomains      = 16
	MaxKeepalive    = 65535
)

// Name tells whether s may name a private network or its connection: 64
// characters at most, on one line, without space around.
func Name(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 64 && !strings.ContainsAny(s, "\r\n\x00")
}

// Destination tells whether s is a destination: an IPv4 prefix, neither
// multicast nor of the computer itself.
func Destination(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Addr().Is4() && !p.Addr().IsMulticast() && !p.Addr().IsLoopback()
}

// DNS tells whether s may answer the names of a network with these
// destinations: the address of a server within them.
func DNS(s string, destinations []string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && slices.ContainsFunc(destinations, func(d string) bool {
		p, err := netip.ParsePrefix(d)
		return err == nil && p.Contains(ip)
	})
}

// Domain tells whether s is a domain name of letters, digits and hyphens,
// in labels of at most 63 bytes, 253 in all.
func Domain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !letter(r) {
				return false
			}
		}
	}
	return true
}

func letter(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'
}

// SearchDomain tells whether s may be one of the domains of a network: a
// domain name, or « . » for all.
func SearchDomain(s string) bool { return s == "." || Domain(s) }

// Page tells whether s is the address of the page that recognises a
// network: http or https, a host that is an IPv4 address or a domain name,
// an optional port, a path and a query, nothing else (no user, no
// fragment), at most 512 bytes.
func Page(s string) bool {
	if len(s) > 512 || strings.ContainsAny(s, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	host := u.Hostname()
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Is4()
	}
	return Domain(host)
}

// PageText tells whether s may be the text that page contains: at most 256
// bytes of UTF-8, without control characters.
func PageText(s string) bool {
	return len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// Key tells whether s is a key of WireGuard, in base64 as WireGuard writes
// it, never null.
func Key(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && s == base64.StdEncoding.EncodeToString(b) && slices.ContainsFunc(b, func(v byte) bool { return v != 0 })
}

// What is wrong with a server.
var (
	ErrEndpoint = errors.New("not a server and its port")
	ErrAddress  = errors.New("not the address of a server")
	ErrHost     = errors.New("not the name of a server")
)

// Endpoint checks the server of a connection: its name or its address, and
// its port.
func Endpoint(s string) error {
	host, port, err := net.SplitHostPort(s)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || n < 1 || n > 65535 || len(host) > 253 || host == "" || strings.ContainsAny(host, " /\t\r\n\x00%") {
		return ErrEndpoint
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			return ErrAddress
		}
		return nil
	}
	for _, r := range host {
		if r != '.' && !letter(r) {
			return ErrHost
		}
	}
	return nil
}
