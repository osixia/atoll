package builder

import (
	"errors"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestNetworkNeverFallsBackOnAStation(t *testing.T) {
	var detector networkDetector
	called := false
	atoll, tap, err := detector.detect(false, func() (*agentv1.Response, error) { called = true; return nil, nil })
	if called || atoll || tap != "" || err != nil {
		t.Fatalf("standalone: %v %q %v", atoll, tap, err)
	}
	for _, response := range []*agentv1.Response{
		nil, {}, {EnvironmentTaps: map[string]string{"debian": "at-env0"}},
		{EnvironmentTaps: map[string]string{agentipc.BuilderEnvironment: "at-env16"}},
		{EnvironmentTaps: map[string]string{agentipc.BuilderEnvironment: "at-portal"}},
		{EnvironmentTaps: map[string]string{agentipc.BuilderEnvironment: "x,script=/tmp/test"}},
		{Error: "not allowed", EnvironmentTaps: map[string]string{agentipc.BuilderEnvironment: "at-env12"}},
	} {
		atoll, tap, err := detector.detect(true, func() (*agentv1.Response, error) { return response, nil })
		if !atoll || tap != "" || !errors.Is(err, ErrOnAtoll) {
			t.Fatalf("unsafe fallback for %+v: %v %q %v", response, atoll, tap, err)
		}
	}
	atoll, tap, err = detector.detect(true, func() (*agentv1.Response, error) { return nil, errors.New("agent stopped") })
	if !atoll || tap != "" || !errors.Is(err, ErrOnAtoll) {
		t.Fatal("stopped agent became standalone")
	}
	atoll, tap, err = detector.detect(true, func() (*agentv1.Response, error) {
		return &agentv1.Response{EnvironmentTaps: map[string]string{agentipc.BuilderEnvironment: "at-env12"}}, nil
	})
	if !atoll || tap != "at-env12" || err != nil {
		t.Fatalf("protected mode: %v %q %v", atoll, tap, err)
	}
	atoll, tap, err = detector.detect(false, func() (*agentv1.Response, error) { return nil, errors.New("agent removed") })
	if !atoll || tap != "" || !errors.Is(err, ErrOnAtoll) {
		t.Fatal("removing the service enabled a standalone fallback")
	}
}

func TestProtectedGuestHasOnlyTheAgentNetwork(t *testing.T) {
	args := protectedArguments(arguments(Project{Name: "Test", System: "linux", CPUs: 1, MemoryMiB: 512}, "/disk", "/run", nil, "", "", true), "at-env12")
	joined := strings.Join(args, " ")
	if strings.Count(joined, "-nic ") != 1 || !strings.Contains(joined, "-nic tap,model=virtio-net-pci,ifname=at-env12,script=no,downscript=no") {
		t.Fatal(joined)
	}
	for _, forbidden := range []string{"-nic user", "hostfwd", "-audiodev", "virtfs", "9p", "-netdev user"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("%q bypasses protected creation: %s", forbidden, joined)
		}
	}
}

func TestCreationReservationSpansStandaloneAndProtectedGuests(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	a, err := reserveNetwork(false)
	if err != nil {
		t.Fatal(err)
	}
	defer a()
	b, err := reserveNetwork(false)
	if err != nil {
		t.Fatal("standalone guests could not share reservation", err)
	}
	defer b()
	if release, err := reserveNetwork(true); err == nil {
		release()
		t.Fatal("service transition bypassed active standalone guests")
	}
	a()
	b()
	protected, err := reserveNetwork(true)
	if err != nil {
		t.Fatal(err)
	}
	defer protected()
	for _, exclusive := range []bool{false, true} {
		if release, err := reserveNetwork(exclusive); err == nil {
			release()
			t.Fatal("second creation bypassed protected reservation")
		}
	}
}
