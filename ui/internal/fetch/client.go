package fetch

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/systemfetch"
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
	return downloadClient(roots, auth, nil)
}

type Peer struct {
	Host string `json:"host"`
	Pin  string `json:"pin,omitempty"`
}

var errIdentity = errors.New("catalog server identity")

func ValidPin(s string) bool { return sha256Pattern.MatchString(s) }

func serverPin(cert *x509.Certificate) string {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// Only the first anonymous request can omit the expected pin. Trust the
// leaf for this connection alone, still checking its name, dates and usage.
func (p Peer) verify(state tls.ConnectionState) error {
	u, err := url.Parse("https://" + p.Host)
	if err != nil || u.Hostname() == "" || len(state.PeerCertificates) == 0 {
		return errIdentity
	}
	leaf := state.PeerCertificates[0]
	if p.Pin != "" && p.Pin != serverPin(leaf) {
		return errIdentity
	}
	trust := x509.NewCertPool()
	trust.AddCert(leaf)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: trust, DNSName: u.Hostname()}); err != nil {
		return errIdentity
	}
	return nil
}

// Use separate connection pools so no mirror or redirect inherits a pin.
type peerTransport struct {
	host           string
	pinned, normal http.RoundTripper
}

func (t peerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == t.host {
		return t.pinned.RoundTrip(r)
	}
	return t.normal.RoundTrip(r)
}

const PublicationHost = "islets.atoll.osixia.net"

func PublicationURL(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Host == PublicationHost && u.User == nil
}

// CatalogClient validates the request and opens any system roots before
// confinement. The publication uses only the authorities from the agent.
func CatalogClient(r Request) (*http.Client, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if r.Authorities != nil {
		roots, err := systemfetch.Authorities(r.Authorities, time.Now())
		if err != nil {
			return nil, err
		}
		c := Client(roots, nil)
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return errIdentity }
		// Even when restoring the removed catalog, require the private chain
		// before checking the key seen in the preview.
		if r.Peer != nil {
			c.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = r.Peer.verify
		}
		return c, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	c := downloadClient(roots, r.Auth, r.Peer)
	if r.Peer != nil && r.Index != nil {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if req.URL.Host != r.Peer.Host || len(via) >= 5 {
				return errIdentity
			}
			return ValidURL(req.URL.String())
		}
	}
	return c, nil
}

func downloadClient(roots *x509.CertPool, auth *Auth, peer *Peer) *http.Client {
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
	if peer != nil {
		pinned := transport.Clone()
		// The scoped verifier above replaces chain validation for this host.
		pinned.TLSClientConfig.InsecureSkipVerify = true
		pinned.TLSClientConfig.VerifyConnection = peer.verify
		rt = peerTransport{peer.Host, pinned, transport}
	}
	if auth != nil {
		rt = authTransport{base: rt, auth: *auth}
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
