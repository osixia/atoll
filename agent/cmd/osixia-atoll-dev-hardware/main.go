// osixia-atoll-dev-hardware is an installation helper, never a background service: it
// waits for the system VMs once osixia-atoll-agent is installed (make dev). The page
// Protection gives the hardware to them, never the installation
// (ARCHITECTURE.md 11.6.5).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/devhardware"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func main() {
	log.SetFlags(0)
	wait := flag.Duration("wait-ready", 0, "wait for system VM diagnostics after installation")
	flag.Parse()
	if flag.NArg() != 0 || *wait <= 0 {
		log.Fatal("usage: osixia-atoll-dev-hardware --wait-ready DURATION")
	}
	if os.Geteuid() == 0 {
		log.Fatal("readiness must run as the authorized session account, not root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	// No network VM is given at installation: none is required.
	err := devhardware.Wait(ctx, false, func(request context.Context) (*agentv1.Response, error) {
		return (agentipc.Client{}).Call(request, &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	})
	if err != nil {
		log.Fatalf("%v; inspect sudo journalctl -u osixia-atoll-agent -b -n 50 --no-pager, recovery: make recover-dev", err)
	}
	fmt.Println("System VMs are ready.")
}
