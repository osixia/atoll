package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"time"
)

// mdmTransport carries one exchange with the MDM at origin, whose TLS
// certificate is checked up to authority alone.
type mdmTransport interface {
	Exchange(ctx context.Context, origin string, authority []byte, certificate func(*ecdsa.PublicKey) ([]byte, error), sealed []byte) ([]byte, error)
}

var (
	errMDMUnreachable = errors.New("MDM unreachable")
	errMDMServer      = errors.New("certificate of the MDM refused")
	errMDMClock       = errors.New("clocks of the computer and of the MDM too far apart")
	errMDMBusy        = errors.New("MDM busy")
	errMDMRefused     = errors.New("exchange refused by the MDM")
)

// mdmBusyError is errMDMBusy with how long the MDM asks to wait.
type mdmBusyError struct{ After time.Duration }

func (e mdmBusyError) Error() string        { return errMDMBusy.Error() }
func (e mdmBusyError) Is(target error) bool { return target == errMDMBusy }

type fetchMDMTransport struct{}

func (fetchMDMTransport) Exchange(context.Context, string, []byte, func(*ecdsa.PublicKey) ([]byte, error), []byte) ([]byte, error) {
	return nil, errMDMUnreachable
}
