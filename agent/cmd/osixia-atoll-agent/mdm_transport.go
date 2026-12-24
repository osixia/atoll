package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/mdmfetch"
)

type mdmTransport interface {
	// Exchange carries sealed to the MDM at origin, whose certificate only
	// authority (DER) vouches for, and gives its answer, still sealed.
	// certificate makes the certificate of the computer for the key the
	// transport drew.
	Exchange(ctx context.Context, origin string, authority []byte, certificate func(*ecdsa.PublicKey) ([]byte, error), sealed []byte) ([]byte, error)
}

// Why an exchange gave no answer, as the transport says: it may be
// compromised, and none of them proves anything about the MDM.
var (
	errMDMUnreachable = errors.New("MDM unreachable")
	errMDMServer      = errors.New("certificate of the MDM refused")
	errMDMClock       = errors.New("clocks of the computer and of the MDM too far apart")
	errMDMBusy        = errors.New("MDM busy")
	errMDMRefused     = errors.New("exchange refused by the MDM")
)

// mdmBusyError is errMDMBusy with the wait the MDM asks for, 0 when it does
// not say, an hour at most.
type mdmBusyError struct{ After time.Duration }

func (e mdmBusyError) Error() string        { return fmt.Sprintf("%v, for %v", errMDMBusy, e.After) }
func (e mdmBusyError) Is(target error) bool { return target == errMDMBusy }

// fetchMDMTransport is osixia-atoll-fetch --mdm, that systemd starts for each
// exchange (osixia-atoll-mdm-fetch.socket).
type fetchMDMTransport struct {
	// dial replaces the socket of systemd in tests.
	dial func(context.Context) (net.Conn, error)
}

var _ mdmTransport = fetchMDMTransport{}

func (t fetchMDMTransport) Exchange(ctx context.Context, origin string, authority []byte, certificate func(*ecdsa.PublicKey) ([]byte, error), sealed []byte) ([]byte, error) {
	if _, _, err := mdmfetch.Origin(origin); err != nil {
		return nil, err
	}
	if _, err := mdmfetch.Authority(authority); err != nil {
		return nil, err
	}
	if len(sealed) == 0 || len(sealed) > mdmexchange.Max {
		return nil, mdmfetch.ErrInvalid
	}
	// The transport ends before, and says why.
	ctx, cancel := context.WithTimeout(ctx, mdmfetch.Timeout+10*time.Second)
	defer cancel()
	dial := t.dial
	if dial == nil {
		dial = dialMDMFetch
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, lostMDM(ctx, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	key, err := mdmfetch.Begin(conn, origin, authority)
	if err != nil {
		return nil, lostMDM(ctx, err)
	}
	der, err := certificate(key)
	if err != nil {
		return nil, err
	}
	r, err := mdmfetch.Carry(conn, der, sealed)
	if err != nil {
		return nil, lostMDM(ctx, err)
	}
	switch r.Outcome {
	case pb.Outcome_OUTCOME_ANSWERED:
		return r.Answer, nil
	case pb.Outcome_OUTCOME_SERVER:
		return nil, errMDMServer
	case pb.Outcome_OUTCOME_CLOCK:
		return nil, errMDMClock
	case pb.Outcome_OUTCOME_BUSY:
		return nil, mdmBusyError{After: time.Duration(r.AfterSeconds) * time.Second}
	case pb.Outcome_OUTCOME_TOO_LARGE:
		return nil, fmt.Errorf("%w: message or answer too large", errMDMRefused)
	case pb.Outcome_OUTCOME_REFUSED:
		return nil, errMDMRefused
	}
	return nil, errMDMUnreachable
}

func dialMDMFetch(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", mdmfetch.Socket)
	if err != nil {
		return nil, err
	}
	if uid, err := agentipc.PeerUID(conn); err != nil || uid != 0 {
		conn.Close()
		return nil, mdmfetch.ErrInvalid
	}
	return conn, nil
}

// lostMDM tells an exchange the agent gave up from one the transport lost.
func lostMDM(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	return fmt.Errorf("%w: %v", errMDMUnreachable, err)
}
