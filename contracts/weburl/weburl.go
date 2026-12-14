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
	if len(b) > MaxBytes || (!bytes.HasPrefix(b, []byte("https://")) && !bytes.HasPrefix(b, []byte("http://"))) {
		return ErrInvalid
	}
	if text.Check(b) != nil {
		return ErrInvalid
	}
	s := string(b)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\\' {
			return ErrInvalid
		}
	}
	decoded, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(decoded) {
		return ErrInvalid
	}
	for _, r := range decoded {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\\' {
			return ErrInvalid
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ErrInvalid
	}
	host := u.Hostname()
	if host == "" {
		return ErrInvalid
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return ErrInvalid
		}
	} else {
		if len(host) > 253 {
			return ErrInvalid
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
	}
	if strings.HasSuffix(u.Host, ":") {
		return ErrInvalid
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return ErrInvalid
		}
	}
	return nil
}
