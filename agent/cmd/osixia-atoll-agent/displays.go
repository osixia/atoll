package main

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// maxDisplays bounds the layout of the screens kept (ARCHITECTURE.md 2.1).
const maxDisplays = 64 << 10

var (
	errDisplaysTooLarge = errors.New("La disposition des écrans est trop grande pour être gardée.")
	errDisplaysISO      = errors.New("La disposition des écrans est gardée par l’interface sur ce Linux.")
)

// displays keeps, on our ISO, the last layout of the screens of the computer
// outside the vaults (ARCHITECTURE.md 2.1): saved and read as it is, never
// read by osixia-atoll-agent, which only bounds it. A comfort without
// secret: a person can change it for the next one.
type displays struct {
	path string
	mu   sync.Mutex
}

func (d *displays) save(layout []byte) error {
	if len(layout) > maxDisplays {
		return errDisplaysTooLarge
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return writeAtomic(d.path, layout)
}

func (d *displays) read() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	layout, err := readSmall(d.path, maxDisplays)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return layout, agentipc.Explain("displays", "Le réglage des écrans ne peut pas être lu.", err)
}

// withDisplays serves ACTION_SAVE_DISPLAYS and ACTION_READ_DISPLAYS, on our
// ISO only: in an added session, the interface keeps the layout in the
// directory of the account.
func withDisplays(call func(context.Context, *agentv1.Request) *agentv1.Response, d *displays, iso bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SAVE_DISPLAYS && r.Action != agentv1.Action_ACTION_READ_DISPLAYS {
			return call(ctx, r)
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		var err error
		switch {
		case !iso:
			err = errDisplaysISO
		case r.Action == agentv1.Action_ACTION_SAVE_DISPLAYS:
			err = d.save(r.Displays)
		default:
			response.Displays, err = d.read()
		}
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}
