package vpn

import (
	"context"
	"errors"
	"log"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// Changing, while osixia-atoll-agent runs, what the firewall VM goes out by:
// the network VM given or taken back (ARCHITECTURE.md 11.6.5). The VPN VM
// and the firewall VM themselves never change hands.

var errStopped = errors.New("network service stopped")

// Reconfigure runs change with the gate closed, under the lock of the
// service, then applies everything again: no environment passes between the
// former VMs and the new ones. It returns the failure of change only: an
// Apply that fails, as while a VM just started has not answered yet, leaves
// the gate closed until a refresh applies everything again, every few
// seconds; the caller checks that the new holder answers.
func (s *Service) Reconfigure(ctx context.Context, change func(context.Context) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errStopped
	}
	if err := s.close(ctx); err != nil {
		return err
	}
	if err := change(ctx); err != nil {
		return err
	}
	// The computer behind the firewall VM, or no longer: the tunnels it
	// alone uses go up, or down.
	learned(s.state, s.effective)
	if err := s.derive(); err != nil {
		log.Printf("network: after a change of VM: %v", err)
	}
	if err := s.driver.Apply(ctx, s.vpns()); err != nil {
		log.Printf("network: after a change of VM: %v; closed until the next try", err)
		s.Wake()
	}
	return nil
}

// VMTunnels is the VPN VM, as Linux uses it.
type VMTunnels interface {
	Configure(context.Context, *vpnvmv1.Config) error
	Handshake(id string) int64
	// Failure is why a tunnel of IKEv2 is down, as the VM says it.
	Failure(id string) vpnvmv1.TunnelFailure
	Probe(id string) vpnvmv1.Probe
	ProbeKey(id string) []byte
	Challenge(context.Context, string, []byte) error
	SignedAnswer(id string) vpnvm.Answer
	ProbeAddress(id string) string
}

// Firewall is the firewall VM, as Linux uses it.
type Firewall interface {
	Apply(context.Context, *fwvmv1.Plan) error
	Block(context.Context) error
	// Withdraw ends the presences before number, cutting what goes directly
	// by the network without waiting for an Apply in progress.
	Withdraw(number uint64) error
}

// close closes the gate before a change of VM without stopping the firewall
// VM: a closed plan it confirms, rather than Block, which destroys it and
// takes it ten seconds or so to come back. Should the closed plan fail,
// Block still closes it, as on any failure.
func (s *Service) close(ctx context.Context) error {
	l, ok := s.driver.(*Linux)
	if !ok {
		return s.driver.Block(ctx)
	}
	if err := l.nft(ctx, l.Rules(nil)); err != nil {
		return errors.Join(err, l.Block(ctx))
	}
	if l.missing() {
		return nil
	}
	if err := l.Firewall.Apply(ctx, &fwvmv1.Plan{Closed: true}); err != nil {
		return errors.Join(err, l.Block(ctx))
	}
	return nil
}
