package environments

import (
	"context"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// CopyFirmware has osixia-atoll-agent give the islet to, defined and never started,
// the startup variables and the state of the TPM of from, stopped: an islet
// copied from another starts as it was, a disk its guest locks with its TPM
// opening as before (ARCHITECTURE.md 12.11).
func (l *Libvirt) CopyFirmware(ctx context.Context, from, to string) error {
	_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{
		Action: agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE, Environment: from, Id: to,
	})
	return err
}
