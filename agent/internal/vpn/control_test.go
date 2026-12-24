package vpn

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type delayedFirewall struct {
	entered chan struct{}
	ack     chan struct{}
	blocks  int
}

func (f *delayedFirewall) Apply(ctx context.Context, plan *fwvmv1.Plan) error {
	if plan.Closed && f.ack != nil {
		close(f.entered)
		select {
		case <-f.ack:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (*delayedFirewall) Withdraw(uint64) error         { return nil }
func (f *delayedFirewall) Block(context.Context) error { f.blocks++; return nil }

// Do not release a deleted connection's source, or configure any new tunnel,
// while the old firewall plan is still applied (R1). A missing confirmation
// takes the host closure path (R3), with no partial reassignment.
func TestSourceReassignmentWaitsForClosure(t *testing.T) {
	for _, ack := range []bool{true, false} {
		t.Run(map[bool]string{true: "confirmed", false: "missing"}[ack], func(t *testing.T) {
			fw, vm := &delayedFirewall{}, &fakeVM{handshakes: map[string]int64{}}
			l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw, NetworkVM: true,
				Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
				Resolve: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
				}}
			a, b := testVPN(), testVPN()
			a.Id, b.Id = "0a0000000000", "0b0000000000"
			a.Dns, b.Dns = []string{"10.9.0.53"}, []string{"10.9.0.53"}
			a.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
			b.Uses = []*agentv1.Use{{Environment: "ubuntu", Required: true}}
			if err := l.Apply(context.Background(), []*agentv1.Vpn{a}); err != nil {
				t.Fatal(err)
			}
			oldSource, oldConfig := l.sources[a.Id], vm.config
			fw.ack, fw.entered = make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- l.Apply(ctx, []*agentv1.Vpn{b}) }()
			select {
			case <-fw.entered:
			case <-time.After(time.Second):
				t.Fatal("closure not requested")
			}
			if got, ok := l.sources[a.Id]; !ok || got != oldSource {
				t.Fatal("source released before confirmation")
			}
			if _, ok := l.sources[b.Id]; ok || vm.config != oldConfig {
				t.Fatal("new tunnel prepared before confirmation")
			}
			if ack {
				close(fw.ack)
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if (err == nil) != ack {
					t.Fatalf("apply returned %v, ack=%v", err, ack)
				}
			case <-time.After(time.Second):
				t.Fatal("apply did not end")
			}
			if ack {
				if vm.config.Tunnels[0].Id != b.Id || l.sources[b.Id] != oldSource {
					t.Fatal("confirmed source not reassigned")
				}
			} else {
				if fw.blocks != 1 || vm.config != oldConfig {
					t.Fatal("failed closure did not preserve old tunnel and isolate host")
				}
				if _, ok := l.sources[a.Id]; !ok {
					t.Fatal("failed closure freed old source")
				}
				if !l.needsApply {
					t.Fatal("failed change not retried")
				}
			}
		})
	}
}

func TestBlockPropagatesUnconfirmedHostIsolation(t *testing.T) {
	fw := &failedClosure{}
	l := &Linux{Firewall: fw, Run: func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	if err := l.Block(context.Background()); !errors.Is(err, errClosure) {
		t.Fatalf("unconfirmed closure reported as success: %v", err)
	}
}

type bootingDriver struct {
	fakeDriver
	blocked  chan struct{}
	ready    chan struct{}
	blockErr error
}

func (d *bootingDriver) Apply(ctx context.Context, v []*agentv1.Vpn) error {
	d.applies++
	if d.applies == 1 {
		return errors.New("firewall still booting")
	}
	close(d.ready)
	return nil
}
func (d *bootingDriver) Refresh(context.Context, []*agentv1.Vpn) error { return errNeedsApply }
func (d *bootingDriver) Block(context.Context) error                   { close(d.blocked); return d.blockErr }

func TestServiceWaitsForBootWithHostClosed(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "waiting", true: "isolation failed"}[failure], func(t *testing.T) {
			d := &bootingDriver{blocked: make(chan struct{}), ready: make(chan struct{})}
			if failure {
				d.blockErr = errClosure
			}
			s, err := Open(filepath.Join(t.TempDir(), "vpn.pb"), []string{"debian"}, d)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Run(ctx) }()
			select {
			case <-d.blocked:
			case <-time.After(time.Second):
				t.Fatal("host closure not attempted")
			}
			if failure {
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("unsafe startup continued")
					}
				case <-time.After(time.Second):
					t.Fatal("startup did not stop")
				}
				return
			}
			s.Wake()
			select {
			case <-d.ready:
			case <-time.After(time.Second):
				t.Fatal("boot failure was not retried")
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("worker did not stop")
			}
		})
	}
}

var errClosure = errors.New("host closure failed")

type failedClosure struct{}

func (*failedClosure) Withdraw(uint64) error                     { return nil }
func (*failedClosure) Apply(context.Context, *fwvmv1.Plan) error { return errClosure }
func (*failedClosure) Block(context.Context) error               { return errClosure }
