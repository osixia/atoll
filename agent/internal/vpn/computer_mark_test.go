package vpn

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// marked opens the service again, as a restart of osixia-atoll-agent, over
// the same files.
func marked(t *testing.T, former *Service, net **ComputerNet) *Service {
	t.Helper()
	s, err := Open(former.path, []string{"debian", HostEnvironment}, &policyDriver{})
	if err != nil {
		t.Fatal(err)
	}
	s.personal = personaldir.Closed{}
	s.HostBehind, s.Given = true, former.Given
	s.Computer = func() *ComputerNet { return *net }
	if err := s.TakeComputer(); err != nil {
		t.Fatal(err)
	}
	return s
}

// period gives the computer its own network, then takes it away.
func period(t *testing.T, s *Service, net **ComputerNet) {
	t.Helper()
	for _, n := range []*ComputerNet{ownNetwork(), nil} {
		*net = n
		if err := s.PolicyChanged(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func open(t *testing.T, s *Service, f personaldir.Files) {
	t.Helper()
	if err := s.Reload(t.Context(), f); err != nil {
		t.Fatal(err)
	}
}

func give(t *testing.T, s *Service, place string) {
	t.Helper()
	uses := []*agentv1.Use{{Environment: HostEnvironment, On: true}, {Environment: "debian", On: true}}
	if e := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: uses}).Error; e != "" || !carried(s) {
		t.Fatalf("not given: %q", e)
	}
}

func gone(t *testing.T, s *Service, space personaldir.Files, when string) {
	t.Helper()
	if host, debian := computerUses(t, space); host != 0 || debian != 2 || carried(s) {
		t.Fatalf("%s: %d %d, carried %v", when, host, debian, carried(s))
	}
}

// A space closed throughout loses the uses of the computer when it opens,
// restarts included; a choice made since stays, until the next network; an
// old copy of the space brings nothing back.
func TestComputerUsesOfBeforeNeverBack(t *testing.T) {
	s, _, space, place, net := withGivenComputer(t)
	old, err := space.Read(personalFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, turn := range []string{"first", "second"} {
		open(t, s, personaldir.Closed{})
		period(t, s, net)
		s = marked(t, s, net)
		if host, _ := computerUses(t, space); host == 0 {
			t.Fatal("a closed space written")
		}
		open(t, s, space)
		gone(t, s, space, turn)
		give(t, s, place)
		s = marked(t, s, net)
		open(t, s, space)
		if host, _ := computerUses(t, space); host != 1 || !carried(s) {
			t.Fatalf("%s: a new choice lost", turn)
		}
	}
	// Two networks in a row, the space closed.
	open(t, s, personaldir.Closed{})
	period(t, s, net)
	period(t, s, net)
	open(t, s, space)
	gone(t, s, space, "two in a row")
	if err := space.Write(personalFile, old); err != nil {
		t.Fatal(err)
	}
	open(t, s, space)
	gone(t, s, space, "old copy")
}

// Not saved before the space closes, the erasure is without effect lost: it
// is done again at the next opening, the network of the computer gone.
func TestComputerUsesNotSavedThenClosed(t *testing.T) {
	s, _, space, _, net := withGivenComputer(t)
	space.full = true
	period(t, s, net)
	open(t, s, personaldir.Closed{})
	s = marked(t, s, net)
	open(t, s, space)
	if host, _ := computerUses(t, space); host != 2 || carried(s) || !s.dropUnsaved {
		t.Fatalf("still full: %d, carried %v", host, carried(s))
	}
	open(t, s, personaldir.Closed{})
	space.full = false
	open(t, s, space)
	gone(t, s, space, "opened again")
}

// A computer that never had its own network loses nothing, and writes
// nothing in a space at its opening, one brought by an import included.
func TestComputerWithoutNetworkKeepsUses(t *testing.T) {
	s, _, space, _, net := withGivenComputer(t)
	for range 3 {
		s = marked(t, s, net)
		space.full = true
		open(t, s, space)
		if host, _ := computerUses(t, space); host != 2 || !carried(s) || s.dropUnsaved || s.ComputerMark() != "" {
			t.Fatalf("lost: %d %q", host, s.ComputerMark())
		}
	}
	// Imported with the mark of another computer, erased only by a network
	// of this one.
	space.full = false
	s.state.ComputerMark = newComputerMark()
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	open(t, s, space)
	if !carried(s) {
		t.Fatal("an import loses its choice")
	}
	open(t, s, personaldir.Closed{})
	period(t, s, net)
	open(t, s, space)
	gone(t, s, space, "import")
}

// Missing or unreadable, the mark of the computer erases; written again, it
// keeps the next choice.
func TestComputerMarkLost(t *testing.T) {
	for name, damage := range map[string]func(string) error{
		"missing":  os.Remove,
		"garbage":  func(p string) error { return os.WriteFile(p, []byte("{"), 0o600) },
		"bad mark": func(p string) error { return os.WriteFile(p, []byte(`{"version":1,"mark":"aa"}`), 0o600) },
	} {
		s, _, space, place, net := withGivenComputer(t)
		if err := damage(filepath.Join(filepath.Dir(s.path), computerMarkFile)); err != nil {
			t.Fatal(err)
		}
		s = marked(t, s, net)
		open(t, s, space)
		gone(t, s, space, name)
		give(t, s, place)
		s = marked(t, s, net)
		open(t, s, space)
		if !carried(s) {
			t.Fatalf("%s: a new choice lost", name)
		}
	}
}

// A mark that cannot be written is tried again, at the latest when the
// network of the computer goes.
func TestComputerMarkWrittenLater(t *testing.T) {
	s, _, space, _, net := withGivenComputer(t)
	open(t, s, personaldir.Closed{})
	path := s.markPath()
	// A folder in its place: no file goes there.
	if err := errors.Join(os.Remove(path), os.Mkdir(path, 0o700), os.WriteFile(filepath.Join(path, "x"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	*net = ownNetwork()
	if err := s.PolicyChanged(t.Context()); err != nil || !s.markUnsaved || s.find(ComputerVPNID) == nil {
		t.Fatalf("the network of the computer waits: %v", err)
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	*net = nil
	if err := s.PolicyChanged(t.Context()); err != nil || s.markUnsaved {
		t.Fatalf("not written: %v", err)
	}
	s = marked(t, s, net)
	open(t, s, space)
	gone(t, s, space, "later")
}
