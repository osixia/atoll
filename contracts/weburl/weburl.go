// Package weburl accepts a single bounded web address, never surrounding text
// or an address for a local file, application, or command.
package weburl

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/clipboard/text"
)

const MaxBytes = 8192

var ErrInvalid = errors.New("Adresse web non reconnue.")

func Check(b []byte) error {
	_, err := parse(b)
	return err
}

// Host gives the host name of an address Check accepts, in lower case:
// never its scheme, port, path, query or fragment.
func Host(b []byte) (string, error) {
	u, err := parse(b)
	if err != nil {
		return "", err
	}
	return strings.ToLower(u.Hostname()), nil
}

// MaxHostBytes bounds a host name: a DNS name, or an IPv6 address written
// in full with an IPv4 end.
const MaxHostBytes = 253

// CheckHost accepts a host name alone, as Host gives it: ASCII labels of
// letters, digits and hyphens, or an IP address without zone.
func CheckHost(host string) error {
	if host == "" || len(host) > MaxHostBytes {
		return ErrInvalid
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return ErrInvalid
		}
		return nil
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ErrInvalid
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return ErrInvalid
			}
		}
	}
	return nil
}

func parse(b []byte) (*url.URL, error) {
	if len(b) > MaxBytes || (!bytes.HasPrefix(b, []byte("https://")) && !bytes.HasPrefix(b, []byte("http://"))) {
		return nil, ErrInvalid
	}
	if text.Check(b) != nil {
		return nil, ErrInvalid
	}
	s := string(b)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\\' {
			return nil, ErrInvalid
		}
	}
	decoded, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(decoded) {
		return nil, ErrInvalid
	}
	for _, r := range decoded {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\\' {
			return nil, ErrInvalid
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, ErrInvalid
	}
	if CheckHost(u.Hostname()) != nil {
		return nil, ErrInvalid
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, ErrInvalid
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrInvalid
		}
	}
	return u, nil
}
