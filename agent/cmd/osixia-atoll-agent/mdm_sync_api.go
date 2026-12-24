package main

import (
	"context"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

var errNoMDM = errors.New("Aucune organisation ne gère cet ordinateur.")

var mdmLinkProblems = map[mdmSyncProblem]agentv1.MdmLinkProblem{
	mdmSyncNone:        agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_UNSPECIFIED,
	mdmSyncUnreachable: agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_UNREACHABLE,
	mdmSyncServer:      agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_SERVER,
	mdmSyncClock:       agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_CLOCK,
	mdmSyncEnrollment:  agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_ENROLLMENT,
	mdmSyncRemoved:     agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_REMOVED,
	mdmSyncVersion:     agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_VERSION,
}

// withMDMSync gives the exchanges with the MDM to the interface, for
// « À propos » (ARCHITECTURE.md 7.3), in every response while a space is
// open, and « Synchroniser maintenant », which lockedActions refuses
// otherwise. sync is nil without a client: nothing is said.
func withMDMSync(call func(context.Context, *agentv1.Request) *agentv1.Response, sync mdmSyncer, spaceOpen func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		if r.Action == agentv1.Action_ACTION_SYNCHRONIZE_MDM {
			if sync != nil && sync.Status().Managed {
				sync.Sync()
			} else {
				err = errNoMDM
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		if err != nil {
			response.Error = err.Error()
		}
		if sync != nil && spaceOpen() {
			response.MdmLink = mdmLink(sync.Status())
		}
		return response
	}
}

func mdmLink(s mdmSyncStatus) *agentv1.MdmLink {
	if !s.Managed {
		return nil
	}
	problem, known := mdmLinkProblems[s.Problem]
	if !known {
		problem = agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_SERVER
	}
	link := &agentv1.MdmLink{Running: s.Running, Problem: problem}
	if !s.Last.IsZero() {
		link.LastExchangeUnix = s.Last.Unix()
	}
	return link
}
