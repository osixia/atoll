// Package mdmfetch carries one exchange with the MDM over a private stream
// between osixia-atoll-agent and osixia-atoll-fetch --mdm. Neither side of
// it reads the message, closed by contracts/mdmexchange.
package mdmfetch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange/wire"
)

const (
	Socket = "/run/osixia-atoll-mdm-fetch.sock"

	StartSize   = 32 << 10
	KeySize     = 128
	MessageSize = wire.Max + wire.MaxCertificate + 32
	ResultSize  = wire.Max + 32

	// Timeout bounds the exchange in osixia-atoll-fetch.
	Timeout = 5 * time.Minute
	// MaxAfter bounds the wait a busy MDM asks for.
	MaxAfter = time.Hour

	maxOrigin    = 512
	maxAuthority = 16 << 10
)

var ErrInvalid = errors.New("invalid MDM exchange")

// Origin reads the address of an MDM, as the organization file gives it,
// and its port.
func Origin(s string) (*url.URL, uint16, error) {
	u, err := url.Parse(s)
	if err != nil || len(s) > maxOrigin || u.Scheme != "https" || u.Hostname() == "" || "https://"+u.Host != s ||
		strings.HasSuffix(u.Host, ":") || strings.ContainsAny(s, "%\\") {
		return nil, 0, ErrInvalid
	}
	if u.Port() == "" {
		return u, 443, nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil, 0, ErrInvalid
	}
	return u, uint16(port), nil
}

// Authority is the pool of der alone, never of the system.
func Authority(der []byte) (*x509.CertPool, error) {
	if len(der) > maxAuthority {
		return nil, ErrInvalid
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || !c.BasicConstraintsValid || !c.IsCA {
		return nil, ErrInvalid
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool, nil
}

// Begin is the agent naming the MDM: it gives the key drawn for the
// exchange.
func Begin(rw io.ReadWriter, origin string, authority []byte) (*ecdsa.PublicKey, error) {
	if err := frame.Write(rw, &pb.Start{Origin: origin, Authority: authority}, StartSize); err != nil {
		return nil, err
	}
	var key pb.Key
	if err := frame.Read(rw, &key, KeySize, nil); err != nil {
		return nil, err
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.Public)
}

// Carry is the agent giving the message, then waiting for what became of it.
func Carry(rw io.ReadWriter, certificate, sealed []byte) (*pb.Result, error) {
	if err := frame.Write(rw, &pb.Message{Certificate: certificate, Sealed: sealed}, MessageSize); err != nil {
		return nil, err
	}
	r := new(pb.Result)
	if err := frame.Read(rw, r, ResultSize, nil); err != nil {
		return nil, err
	}
	if r.Outcome == pb.Outcome_OUTCOME_UNSPECIFIED || (r.Outcome == pb.Outcome_OUTCOME_ANSWERED) != (len(r.Answer) > 0) || len(r.Answer) > wire.Max ||
		r.AfterSeconds != 0 && r.Outcome != pb.Outcome_OUTCOME_BUSY || r.AfterSeconds > uint32(MaxAfter/time.Second) {
		return nil, ErrInvalid
	}
	return r, nil
}
