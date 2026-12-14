package fetch

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// atollLinks are the links of Atoll between this computer and its system
// VMs (10.203.N.0/30, the portal and the host among them): never reached.
var atollLinks = netip.MustParsePrefix("10.203.0.0/16")

// Reachable refuses an address of this computer, of its own links or of
// none: a catalog may name any server of Internet or of the organisation,
// never what only this computer reaches.
func Reachable(addr netip.Addr) error {
	addr = addr.Unmap()
	switch {
	case !addr.IsValid(), addr.IsUnspecified(), addr.IsLoopback(), addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast(),
		addr.IsMulticast(), addr.IsInterfaceLocalMulticast(), atollLinks.Contains(addr):
		return fmt.Errorf("address %s refused", addr)
	}
	return nil
}

// Client is the HTTPS client of osixia-atoll-fetch, with the certificates of
// roots: TLS 1.2 at least, no proxy, no cookie, no compression, redirects
// to HTTPS only, each address checked as it is connected to, after its
// name is resolved.
func Client(roots *x509.CertPool, auth *Auth) *http.Client {
	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if ap.Port() != 443 {
				return fmt.Errorf("port %d refused", ap.Port())
			}
			return Reachable(ap.Addr())
		},
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    30 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           2,
		IdleConnTimeout:        30 * time.Second,
	}
	var rt http.RoundTripper = transport
	if auth != nil {
		rt = authTransport{base: transport, auth: *auth}
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			// What a request carried goes with it to its own server alone.
			if auth == nil || r.URL.Host != auth.Host {
				r.Header.Del("Authorization")
			}
			return ValidURL(r.URL.String())
		},
	}
}

// authTransport gives the access of a private catalog to its server, and
// to no other: a redirect to an object storage goes there without it.
type authTransport struct {
	base http.RoundTripper
	auth Auth
}

func (t authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != t.auth.Host {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.SetBasicAuth(t.auth.User, t.auth.Secret)
	return t.base.RoundTrip(r)
}
