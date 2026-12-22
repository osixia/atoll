package main

import (
	"context"
	"log"

	"github.com/osixia/atoll/agent/internal/osrelease"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withDistribution adds to every response, in a session added to an
// existing Linux only, whether its distribution is one this version of
// Atoll declares (ARCHITECTURE.md 13.3): read once, at the start, a new
// version of the distribution taking effect at the next start. Never on our
// ISO, whose system is Atoll's. A notice: nothing is refused from it.
func withDistribution(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return distributionNotice(call, iso, osrelease.Check)
}

func distributionNotice(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, check func(string) (bool, osrelease.Release, error)) func(context.Context, *agentv1.Request) *agentv1.Response {
	if iso {
		return call
	}
	undeclared, rel, err := check(osrelease.Path)
	switch {
	case err != nil:
		log.Printf("distribution: %v: not declared by this version", err)
	case undeclared:
		log.Printf("distribution: %s %s %s not declared by this version", rel.ID, rel.Codename, rel.Version)
	}
	if !undeclared {
		return call
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil {
			response.DistributionUndeclared = true
		}
		return response
	}
}
