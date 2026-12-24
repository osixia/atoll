package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"

	"github.com/osixia/atoll/agent/internal/fwvm"
	officecheckv1 "github.com/osixia/atoll/agent/internal/officecheckproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/probesign"
)

// The exchanges of the proof of presence are made by an unprivileged task
// that systemd starts for each (ARCHITECTURE.md 5 and 9.2, office_task.go).
// Nothing it says is trusted: the agent checks the signature of its own
// challenge, or holds itself the TLS session whose bytes the task passes.

const (
	officeCheckSocket    = "/run/osixia-atoll-office-check.sock"
	officeCheckFrame     = 512
	officeCheckAddresses = 16
	// What the bytes passed may come to: from the server, its certificates
	// and the headers of its page; to it, the handshake and one request.
	officeCheckReceived = 128 << 10
	officeCheckSent     = 32 << 10
)

var errOfficeCheck = errors.New("invalid office check exchange")

// officeCheck reaches the task.
type officeCheck struct {
	// dial starts a task; nil for its socket.
	dial func(context.Context) (net.Conn, error)
}

func dialOfficeCheck(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", officeCheckSocket)
	if err != nil {
		return nil, err
	}
	if uid, err := agentipc.PeerUID(conn); err != nil || uid != 0 {
		conn.Close()
		return nil, errOfficeCheck
	}
	return conn, nil
}

// start gives request to a new task, hung up on once ctx ends.
func (o officeCheck) start(ctx context.Context, request *officecheckv1.Request) (net.Conn, error) {
	dial := o.dial
	if dial == nil {
		dial = dialOfficeCheck
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	if err := frame.Write(conn, request, officeCheckFrame); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// exchange has a new task make the exchange of request.
func (o officeCheck) exchange(ctx context.Context, request *officecheckv1.Request) (*officecheckv1.Answer, error) {
	conn, err := o.start(ctx, request)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	answer := &officecheckv1.Answer{}
	if err := frame.Read(conn, answer, officeCheckFrame, nil); err != nil {
		return nil, err
	}
	return answer, ctx.Err()
}

// proves tells whether the page of pr, at its private address and outside
// any tunnel, proves the presence.
func (o officeCheck) proves(ctx context.Context, pr proof) bool {
	if pr.signer != nil {
		return o.signed(ctx, pr)
	}
	return o.key(ctx, pr)
}

// signed tells whether the page of pr answers a fresh challenge with the
// signature of the organisation, which the agent checks itself.
func (o officeCheck) signed(ctx context.Context, pr proof) bool {
	address, err := netip.ParseAddrPort(pr.address)
	if err != nil {
		return false
	}
	challenge := make([]byte, probesign.ChallengeSize)
	if _, err := rand.Read(challenge); err != nil {
		return false
	}
	answer, err := o.exchange(ctx, &officecheckv1.Request{Exchange: &officecheckv1.Request_Page{Page: &officecheckv1.Page{
		Address: address.Addr().AsSlice(), Port: uint32(address.Port()), Https: pr.https, Challenge: challenge}}})
	return err == nil && len(answer.Ipv4) == 0 && probesign.Verify(pr.signer, pr.host, challenge, answer.Page)
}

// key tells whether the page of pr answers in TLS, without the name of the
// server in clear, its key as expected. The agent holds the session, the
// proof that the server has the key: the task passes its bytes, and can
// neither read them nor make them.
func (o officeCheck) key(ctx context.Context, pr proof) bool {
	address, err := netip.ParseAddrPort(pr.address)
	if err != nil || !pr.https || len(pr.pin) != sha256.Size {
		return false
	}
	raw, err := o.start(ctx, &officecheckv1.Request{Exchange: &officecheckv1.Request_Relay{Relay: &officecheckv1.Relay{
		Address: address.Addr().AsSlice(), Port: uint32(address.Port())}}})
	if err != nil {
		return false
	}
	defer raw.Close()
	conn := tls.Client(&boundedConn{Conn: raw, left: officeCheckReceived}, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if !bytes.Equal(sum[:], pr.pin) {
				return errors.New("another key")
			}
			return nil
		}})
	if err := conn.HandshakeContext(ctx); err != nil {
		return false
	}
	response, err := getPage(ctx, conn, pr.url, pr.host)
	if err != nil {
		return false
	}
	response.Body.Close()
	return ctx.Err() == nil
}

// boundedConn reads left bytes at most: the task may be compromised, and its
// own bound with it.
type boundedConn struct {
	net.Conn
	left int
}

func (c *boundedConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		return 0, errOfficeCheck
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

// resolve asks the address of the server of the page of pr to the DNS of its
// connection, directly by the network: a private IPv4 address, which proves
// nothing until its page does.
func (o officeCheck) resolve(ctx context.Context, pr proof) (string, error) {
	server, err := netip.ParseAddrPort(pr.resolver)
	if err != nil {
		return "", err
	}
	answer, err := o.exchange(ctx, &officecheckv1.Request{Exchange: &officecheckv1.Request_Lookup{Lookup: &officecheckv1.Lookup{
		Server: server.Addr().AsSlice(), Name: pr.name}}})
	if err != nil {
		return "", err
	}
	if len(answer.Page) != 0 || len(answer.Ipv4) > officeCheckAddresses {
		return "", errOfficeCheck
	}
	for _, raw := range answer.Ipv4 {
		a, ok := netip.AddrFromSlice(raw)
		if !ok || !a.Is4() {
			return "", errOfficeCheck
		}
		if fwvm.Private(netip.PrefixFrom(a, 32)) {
			return a.String(), nil
		}
	}
	return "", errors.New("no private address")
}

// getPage asks page on conn, TLS done, its host said as host if set.
func getPage(ctx context.Context, conn net.Conn, page, host string) (*http.Response, error) {
	given := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		if given {
			return nil, errOfficeCheck
		}
		given = true
		return conn, nil
	}
	client := &http.Client{
		Transport:     &http.Transport{DialContext: dial, DialTLSContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return nil, err
	}
	request.Host = host
	// Nothing of the software either.
	request.Header.Set("User-Agent", "")
	return client.Do(request)
}
