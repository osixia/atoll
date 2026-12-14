package main

import (
	"context"
	"log"

	"github.com/osixia/atoll/agent/internal/input"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// withInput adds to the local API how Osixia Atoll is installed, in every
// response, and on our ISO the keyboard and the mouse of the computer
// (ARCHITECTURE.md 10.5 and 10.6): ACTION_SET_INPUT checks and keeps them,
// and gives a new layout to the whole computer. In an added session the
// interface keeps them for the person, and the Linux its own layout. The
// accessibility of the window of the start is the computer's in every
// mode: no person is chosen there yet (ARCHITECTURE.md 10.8).
func withInput(call func(context.Context, *agentv1.Request) *agentv1.Response, store *input.Store, iso bool, system func(layout string) error, computer func() policy.Computer) func(context.Context, *agentv1.Request) *agentv1.Response {
	installation := agentv1.Installation_INSTALLATION_SESSION
	if iso {
		installation = agentv1.Installation_INSTALLATION_ISO
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		if r.Action != agentv1.Action_ACTION_SET_INPUT {
			response = call(ctx, r)
		} else {
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err := setInput(store, iso, system, computer(), r.Input); err != nil {
				response.Error = err.Error()
			}
		}
		response.Installation = installation
		kept := store.Get()
		if iso {
			response.Input = kept
		} else {
			response.Input = &agentv1.InputSettings{}
		}
		response.Input.Accessibility = input.Applied(kept.Accessibility, computer())
		return response
	}
}

type inputError string

func (e inputError) Error() string { return string(e) }

func setInput(store *input.Store, iso bool, system func(string) error, computer policy.Computer, settings *agentv1.InputSettings) error {
	if !iso && (settings.GetKeyboard() != nil || settings.GetPointer() != nil) {
		return inputError("Sur cet ordinateur, la session garde elle-même le clavier et la souris.")
	}
	// The accessibility of the start: what changes becomes chosen, what the
	// configuration of the computer imposes refused.
	if asked := settings.GetAccessibility(); asked != nil {
		next, err := input.Merge(store.Get().Accessibility, asked, computer)
		if err != nil {
			return err
		}
		settings = &agentv1.InputSettings{Keyboard: settings.Keyboard, Pointer: settings.Pointer, Accessibility: next}
	}
	before, after, err := store.Set(settings)
	if err != nil {
		return err
	}
	if after == before {
		return nil
	}
	if err := system(after); err != nil {
		log.Printf("input: layout of the computer: %v", err)
		return inputError("Disposition gardée pour Atoll, mais l’ordinateur n’a pas pu la prendre pour la saisie avant la session.")
	}
	log.Printf("input: layout of the computer changed")
	return nil
}
