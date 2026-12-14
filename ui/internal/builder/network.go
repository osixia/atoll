package builder

import (
	"context"
	"os"
	"regexp"
	"sync/atomic"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

var builderTap = regexp.MustCompile(`^at-env(?:[0-9]|1[0-5])$`)

type networkDetector struct{ atoll atomic.Bool }

var station networkDetector

// Network detects a station even while its agent is stopped. Only an
// authenticated root agent can supply its network; no flag selects a user
// network on an Atoll station. The trusted environment list controls access.
func Network(ctx context.Context) (atoll bool, tap string, err error) {
	installed := os.Getenv("OSIXIA_ATOLL_SESSION") != "" || os.Getenv("OSIXIA_ATOLL_BAR_SOCKET") != "" || agentipc.Installed()
	return station.detect(installed, func() (*agentv1.Response, error) {
		return (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	})
}

func (d *networkDetector) detect(installed bool, snapshot func() (*agentv1.Response, error)) (bool, string, error) {
	if installed {
		d.atoll.Store(true)
	}
	// Removing or restarting the service cannot change the network mode of
	// a tool that already detected Atoll. A new standalone process is needed
	// after uninstalling and leaving the Atoll session.
	if !d.atoll.Load() {
		return false, "", nil
	}
	r, err := snapshot()
	if err != nil || r == nil || r.Error != "" || !builderTap.MatchString(r.EnvironmentTaps[agentipc.BuilderEnvironment]) {
		return true, "", ErrOnAtoll
	}
	return true, r.EnvironmentTaps[agentipc.BuilderEnvironment], nil
}
