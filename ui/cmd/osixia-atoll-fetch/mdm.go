package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange/wire"
	"github.com/osixia/atoll/contracts/mdmfetch"
	"github.com/osixia/atoll/ui/internal/fetch"
)

// Descriptor 3 is a private channel in this mode, never a download file.
// The peer credentials alone cannot authorize use of the computer's identity.
func runMDM() error {
	const fd = 3
	if !agentChannel(fd) {
		return errors.New("missing private agent channel")
	}
	if os.Geteuid() == 0 {
		return errors.New("MDM transport must run unprivileged")
	}
	file := os.NewFile(fd, "agent")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		return err
	}
	defer conn.Close()
	return exchangeMDM(conn, mdmLimits{total: mdmfetch.Timeout, step: 30 * time.Second, answer: time.Minute, reachable: fetch.Reachable})
}

type mdmLimits struct {
	// total bounds the exchange, step the connection then the TLS
	// handshake, answer the wait once the message is sent.
	total, step, answer time.Duration
	reachable           func(netip.Addr) error
}

// exchangeMDM carries one exchange for the agent at the other end of conn.
// Its error is a fault of the channel; what became of the exchange is told
// to the agent.
func exchangeMDM(conn net.Conn, l mdmLimits) error {
	ctx, cancel := context.WithTimeout(context.Background(), l.total)
	defer cancel()
	// Beyond total, for the agent to learn it.
	if err := conn.SetDeadline(time.Now().Add(l.total + 5*time.Second)); err != nil {
		return err
	}
	// From the agent, the port has to be known to be the only one open.
	var start pb.Start
	if err := frame.Read(conn, &start, mdmfetch.StartSize, nil); err != nil {
		return err
	}
	origin, port, err := mdmfetch.Origin(start.Origin)
	if err != nil {
		return err
	}
	if err := fetch.ConfineMDM(port); err != nil {
		return err
	}
	roots, err := mdmfetch.Authority(start.Authority)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		return err
	}
	if err := frame.Write(conn, &pb.Key{Public: public}, mdmfetch.KeySize); err != nil {
		return err
	}
	var m pb.Message
	if err := frame.Read(conn, &m, mdmfetch.MessageSize, nil); err != nil {
		return err
	}
	if len(m.Sealed) == 0 || len(m.Sealed) > wire.Max || len(m.Certificate) > wire.MaxCertificate {
		return mdmfetch.ErrInvalid
	}
	certificate, err := x509.ParseCertificate(m.Certificate)
	if err != nil || !key.PublicKey.Equal(certificate.PublicKey) {
		return mdmfetch.ErrInvalid
	}
	// The agent says nothing more: it hung up, or is not the agent.
	go func() {
		conn.Read(make([]byte, 1))
		cancel()
	}()
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: origin.Hostname(), NextProtos: []string{"http/1.1"},
		// Given whatever authorities the server names.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{m.Certificate}, PrivateKey: key}, nil
		},
	}
	result, err := post(ctx, origin, port, config, m.Sealed, l)
	if err != nil {
		return err
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	return frame.Write(conn, result, mdmfetch.ResultSize)
}

func ended(o pb.Outcome) *pb.Result { return &pb.Result{Outcome: o} }

// post makes the only connection and the only request of the process.
func post(ctx context.Context, origin *url.URL, port uint16, config *tls.Config, sealed []byte, l mdmLimits) (*pb.Result, error) {
	dialer := &net.Dialer{Timeout: l.step, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Port() != port {
			return mdmfetch.ErrInvalid
		}
		return l.reachable(ap.Addr())
	}}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(origin.Hostname(), strconv.Itoa(int(port))))
	if err != nil {
		return ended(pb.Outcome_OUTCOME_UNREACHABLE), nil
	}
	defer raw.Close()
	// Before the first byte of the server: whatever it does to this process,
	// the kernel lets it reach nothing else.
	if err := fetch.KeepConnections(); err != nil {
		return nil, err
	}
	conn := tls.Client(raw, config)
	handshake, cancel := context.WithTimeout(ctx, l.step)
	defer cancel()
	if err := conn.HandshakeContext(handshake); err != nil {
		if clockBehind(err, config) {
			return ended(pb.Outcome_OUTCOME_CLOCK), nil
		}
		return ended(lost(err)), nil
	}
	given := false
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if given {
					return nil, mdmfetch.ErrInvalid
				}
				given = true
				return conn, nil
			},
			DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: l.answer, MaxResponseHeaderBytes: 16 << 10,
			ExpectContinueTimeout: 5 * time.Second,
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.JoinPath(wire.Path).String(), bytes.NewReader(sealed))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", wire.Media)
	// The message goes once the server wants it: a refusal of the computer,
	// which TLS 1.3 gives after the handshake, is read rather than lost in a
	// broken upload.
	request.Header.Set("Expect", "100-continue")
	// Not the name of the library.
	request.Header.Set("User-Agent", "")
	response, err := client.Do(request)
	if err != nil {
		return ended(lost(err)), nil
	}
	defer response.Body.Close()
	return read(response), nil
}

// clockBehind tells a server refused only because its certificate, vouched
// for, is not valid yet: the clock of the computer went back, as when its
// battery is empty. Past its end, nothing tells that clock from a certificate
// not renewed.
func clockBehind(err error, config *tls.Config) bool {
	var refused *tls.CertificateVerificationError
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &refused) || !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !time.Now().Before(invalid.Cert.NotBefore) ||
		len(refused.UnverifiedCertificates) == 0 {
		return false
	}
	between := x509.NewCertPool()
	for _, c := range refused.UnverifiedCertificates[1:] {
		between.AddCert(c)
	}
	_, err = refused.UnverifiedCertificates[0].Verify(x509.VerifyOptions{DNSName: config.ServerName, Roots: config.RootCAs, Intermediates: between, CurrentTime: invalid.Cert.NotBefore})
	return err == nil
}

// lost tells why the connection gave no answer.
func lost(err error) pb.Outcome {
	var certificate *tls.CertificateVerificationError
	var network *net.OpError
	switch {
	case errors.As(err, &certificate):
		return pb.Outcome_OUTCOME_SERVER
	case errors.As(err, &network) && network.Op == "remote error":
		// A TLS alert: the server refuses the version or the certificate of
		// the computer.
		return pb.Outcome_OUTCOME_REFUSED
	}
	return pb.Outcome_OUTCOME_UNREACHABLE
}

func read(r *http.Response) *pb.Result {
	switch r.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return ended(pb.Outcome_OUTCOME_CLOCK)
	case http.StatusRequestEntityTooLarge:
		return ended(pb.Outcome_OUTCOME_TOO_LARGE)
	case http.StatusServiceUnavailable:
		result := ended(pb.Outcome_OUTCOME_BUSY)
		// In seconds only: a date would depend on the clock.
		if after, err := strconv.ParseUint(r.Header.Get("Retry-After"), 10, 32); err == nil {
			result.AfterSeconds = uint32(min(after, uint64(mdmfetch.MaxAfter/time.Second)))
		}
		return result
	default:
		return ended(pb.Outcome_OUTCOME_REFUSED)
	}
	if r.Header.Get("Content-Type") != wire.Media {
		return ended(pb.Outcome_OUTCOME_REFUSED)
	}
	if r.ContentLength > wire.Max {
		return ended(pb.Outcome_OUTCOME_TOO_LARGE)
	}
	answer, err := io.ReadAll(io.LimitReader(r.Body, wire.Max+1))
	switch {
	case len(answer) > wire.Max:
		return ended(pb.Outcome_OUTCOME_TOO_LARGE)
	case err != nil:
		return ended(lost(err))
	case len(answer) == 0:
		return ended(pb.Outcome_OUTCOME_REFUSED)
	}
	return &pb.Result{Outcome: pb.Outcome_OUTCOME_ANSWERED, Answer: answer}
}
