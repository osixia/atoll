package environments

import (
	"errors"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

func TestPortalBanner(t *testing.T) {
	if got, want := portalBanner("Hôtel Lumière"), "Page de connexion du réseau « Hôtel Lumière » — elle vient de ce lieu. N’y saisissez que ce qu’il vous a donné, jamais le mot de passe de vos comptes."; got != want {
		t.Errorf("portalBanner = %q, want %q", got, want)
	}
	if got := portalBanner(""); got[:len("Page de connexion de ce réseau")] != "Page de connexion de ce réseau" {
		t.Errorf("portalBanner without network = %q", got)
	}
}

// With the agent, its address alone counts: none opens nothing, even with an
// address of the interface.
func TestPortalFollowsTheAgent(t *testing.T) {
	p := &Portal{URL: "http://interface.example/", AgentURL: func() (string, bool) { return "", true }}
	if err := p.Open("Gare", "titre", 800, 600, 1); !errors.Is(err, errUnavailable) {
		t.Fatal(err)
	}
}

// A page that cannot open is said once checked, in the background, and
// checked again for another tap of the agent or after Forget.
func TestPortalUnavailable(t *testing.T) {
	changed := make(chan struct{}, 4)
	tap := "at-portal"
	p := &Portal{Tap: func() (string, bool) { return tap, true }, Changed: func() { changed <- struct{}{} }}
	if p.Unavailable() {
		t.Fatal("unavailable before its check")
	}
	<-changed
	if !p.Unavailable() {
		t.Fatal("no address to open: the page cannot open")
	}
	tap = ""
	if !p.Unavailable() {
		t.Fatal("the last answer holds while another tap is checked")
	}
	<-changed
	if !p.Unavailable() {
		t.Fatal("still unavailable")
	}
	p.Forget()
	if p.Unavailable() {
		t.Fatal("forgotten, checked again")
	}
	<-changed
}

// Refused by the policy, the page does not open, whatever else is ready.
func TestPortalRefused(t *testing.T) {
	p := &Portal{URL: "http://interface.example/", Refused: func() bool { return true }}
	if err := p.Open("Gare", "titre", 800, 600, 1); !errors.Is(err, errRefused) || !p.IsRefused() || p.IsOpen() {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lock policy.Lock
		want string
	}{
		{policy.LockPerson, "par votre organisation"},
		{policy.LockAll, "par votre organisation"},
		{"", "par l’administrateur"},
	} {
		p.RefusedBy = func() string {
			return policy.SetBy(map[string]policy.Lock{"portalPages": tc.lock}, "portalPages")
		}
		err := p.Open("Gare", "titre", 800, 600, 1)
		want := "La page de connexion de ce réseau n’est pas autorisée " + tc.want + ". Choisissez un autre réseau si vous le pouvez."
		if !errors.Is(err, errRefused) || err.Error() != want || p.IsOpen() {
			t.Fatalf("lock %q: %v", tc.lock, err)
		}
	}
}

func TestPortalWindowTimeout(t *testing.T) {
	p := &Portal{}
	if got := p.windowTimeout(); got != 10*time.Minute {
		t.Fatalf("default window timeout: %v", got)
	}
	p.Computer = func() policy.Computer {
		return policy.Computer{PortalMinutes: &policy.Setting[int]{Value: 2, Imposed: true}}
	}
	if got := p.windowTimeout(); got != 2*time.Minute {
		t.Fatalf("configured window timeout: %v", got)
	}
}
