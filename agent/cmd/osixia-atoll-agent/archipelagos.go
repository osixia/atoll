package main

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// maxArchipelagos bounds the islets named and the archipelagos open.
const maxArchipelagos = policy.MaxArchipelagos

// archipelagos keeps the archipelagos of the person (ARCHITECTURE.md 10.2,
// 11.7): osixia-atoll-agent, not the interface, refuses a send between two islets
// that may not stay open together. Before the interface tells them, those
// kept from the last time apply; without any, every islet is in the first.
// The policy bounds them (policy.ArchipelagoOf, CohabitationOf): what it
// imposes, and the archipelagos it fixes, apply whatever the person chose.
type archipelagos struct {
	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open
	// (ARCHITECTURE.md 2.1), Closed before it opens.
	files personaldir.Files
	state *agentv1.Archipelagos
	// changed follows a change: the sends it no longer allows stop.
	changed func()
	// applied is the policy that applies, names how it names each islet;
	// nil without.
	applied func() policy.Policy
	names   func() func(id string) policy.Named
}

// archipelagosFile is their file in the folder of osixia-atoll-agent.
const archipelagosFile = "archipelagos.pb"

func openArchipelagos(files personaldir.Files) *archipelagos {
	s := &archipelagos{files: files, state: readArchipelagos(files)}
	return s
}

// readArchipelagos reads those of the person; missing or not valid, none:
// the folder is theirs to change.
func readArchipelagos(files personaldir.Files) *agentv1.Archipelagos {
	state := &agentv1.Archipelagos{}
	data, err := files.Read(archipelagosFile, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return state
	}
	if err == nil {
		err = strict.Unmarshal(data, state)
	}
	if err == nil {
		err = checkArchipelagos(state)
	}
	if err != nil {
		log.Printf("archipelagos of the person not read: %v", err)
		return &agentv1.Archipelagos{}
	}
	return state
}

// reload takes those of the space now open, or none, then stops what they
// no longer allow.
func (s *archipelagos) reload(files personaldir.Files) {
	state := readArchipelagos(files)
	s.mu.Lock()
	s.files, s.state = files, state
	s.mu.Unlock()
	if s.changed != nil {
		s.changed()
	}
}

// checkArchipelagos bounds them: few islets, archipelagos by identifier.
func checkArchipelagos(a *agentv1.Archipelagos) error {
	if len(a.Islets) > maxArchipelagos || len(a.Open) > maxArchipelagos {
		return errors.New("Archipels invalides.")
	}
	for id, n := range a.Islets {
		if id == "" || len(id) > 64 || !policy.ValidArchipelago(n) {
			return errors.New("Archipels invalides.")
		}
	}
	for _, n := range a.Open {
		if !policy.ValidArchipelago(n) {
			return errors.New("Archipels invalides.")
		}
	}
	return nil
}

// cohabit tells whether two islets may send to each other: in the same
// archipelago, or in two open ones, as the policy bounds them.
func (s *archipelagos) cohabit(a, b string) bool {
	var p policy.Policy
	name := func(string) policy.Named { return policy.Named{} }
	if s.applied != nil && s.names != nil {
		p, name = s.applied(), s.names()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	of := func(id string) string { return p.ArchipelagoOf(name(id), s.state.Islets[id]) }
	open := func(g string) bool {
		chosen := policy.CohabitationStandby
		if slices.Contains(s.state.Open, g) {
			chosen = policy.CohabitationNone
		}
		return p.CohabitationOf(g, chosen) == policy.CohabitationNone
	}
	first, second := of(a), of(b)
	return first == second || open(first) && open(second)
}

func (s *archipelagos) current() *agentv1.Archipelagos {
	s.mu.Lock()
	defer s.mu.Unlock()
	return proto.Clone(s.state).(*agentv1.Archipelagos)
}

// set keeps new archipelagos, then stops what they no longer allow.
func (s *archipelagos) set(next *agentv1.Archipelagos) error {
	if next == nil {
		next = &agentv1.Archipelagos{}
	}
	next = proto.Clone(next).(*agentv1.Archipelagos)
	slices.Sort(next.Open)
	next.Open = slices.Compact(next.Open)
	if err := checkArchipelagos(next); err != nil {
		return err
	}
	s.mu.Lock()
	if proto.Equal(next, s.state) {
		s.mu.Unlock()
		return nil
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(next)
	if err == nil {
		err = s.files.Write(archipelagosFile, data)
	}
	if errors.Is(err, personaldir.ErrClosed) {
		s.mu.Unlock()
		return err
	}
	if err != nil {
		s.mu.Unlock()
		return errors.New("Les archipels n’ont pas pu être enregistrés.")
	}
	s.state = next
	s.mu.Unlock()
	if s.changed != nil {
		s.changed()
	}
	return nil
}

// withArchipelagos adds the archipelagos to the local API, call:
// ACTION_SET_ARCHIPELAGOS keeps them, every response gives them.
func withArchipelagos(call func(context.Context, *agentv1.Request) *agentv1.Response, s *archipelagos) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		if r.Action == agentv1.Action_ACTION_SET_ARCHIPELAGOS {
			err = s.set(r.Archipelagos)
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		response.Archipelagos = s.current()
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}
