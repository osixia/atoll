package environments

import (
	"context"
	"errors"
	"regexp"
	"runtime"
	"slices"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/islets"
)

var _ islets.Machines = (*Libvirt)(nil)

// Defined tells whether the VM of an islet is defined.
func (l *Libvirt) Defined(ctx context.Context, id string) (bool, error) {
	state, err := l.managedState(ctx, id)
	return state != StateUnknown && state != StateAbsent, err
}

// Define has osixia-atoll-agent define the VM of an islet from the model Atoll keeps,
// over the image it verified: nothing of it comes from the file here.
func (l *Libvirt) Define(ctx context.Context, r islets.Record, p islets.Paths) error {
	if r.Image == "" {
		return errors.New("L’image de cet îlot est indisponible.")
	}
	_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{
		Action: agentv1.Action_ACTION_MANAGED_ISLET_CREATE, Environment: r.ID, Id: r.Image,
	})
	return err
}

var validIslet = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

// limits is what this computer can give a VM.
type limits struct {
	memoryMiB, cpus int
}

// ReserveMiB is the memory kept for the computer, never given to an islet
// (ARCHITECTURE.md 11.1.1); osixia-atoll-agent bounds it the same way.
var ReserveMiB = func() int { return 2048 }

func machineLimits() limits {
	l := limits{memoryMiB: 2048, cpus: runtime.NumCPU()}
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err == nil {
		// What the host itself needs stays free.
		l.memoryMiB = max(int(info.Totalram*uint64(info.Unit)>>20)-ReserveMiB(), 512)
	}
	return l
}

// Using lists the islets, and among them those not shut off: the space of
// the person moving into their vault (internal/spacemove) needs them closed.
// They keep their files in the space of their person: osixia-atoll-agent carries
// them along, closed (ARCHITECTURE.md 2.1). dir is not read.
func (l *Libvirt) Using(ctx context.Context, dir string) (ids, open []string, err error) {
	r, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_STATES})
	if err != nil {
		return nil, nil, err
	}
	for id, state := range r.GetManagedIsletStates() {
		ids = append(ids, id)
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			open = append(open, id)
		}
	}
	slices.Sort(ids)
	slices.Sort(open)
	return ids, open, nil
}
