package main

import (
	"context"
	"errors"
	"testing"

	"github.com/osixia/atoll/agent/internal/osrelease"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDistributionNotice(t *testing.T) {
	inner := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	undeclared := func(string) (bool, osrelease.Release, error) {
		return true, osrelease.Release{ID: "debian", Codename: "forky"}, nil
	}
	unreadable := func(string) (bool, osrelease.Release, error) {
		return true, osrelease.Release{}, errors.New("malformed")
	}
	declared := func(string) (bool, osrelease.Release, error) {
		return false, osrelease.Release{ID: "debian", Codename: "trixie"}, nil
	}
	for _, tc := range []struct {
		name  string
		iso   bool
		check func(string) (bool, osrelease.Release, error)
		want  bool
	}{
		{"added session, undeclared", false, undeclared, true},
		{"added session, unreadable", false, unreadable, true},
		{"added session, declared", false, declared, false},
		{"our ISO", true, undeclared, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checked := false
			check := func(path string) (bool, osrelease.Release, error) { checked = true; return tc.check(path) }
			call := distributionNotice(inner, tc.iso, check)
			if tc.iso && checked {
				t.Fatal("os-release read on our ISO")
			}
			if got := call(context.Background(), &agentv1.Request{}).DistributionUndeclared; got != tc.want {
				t.Fatalf("DistributionUndeclared = %v, want %v", got, tc.want)
			}
		})
	}
	// Without declaration, as this test is built, nothing is said.
	if got := withDistribution(inner, false)(context.Background(), &agentv1.Request{}).DistributionUndeclared; got {
		t.Fatal("notice without declaration")
	}
}
