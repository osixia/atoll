package policystore

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func TestTimeServersOfComputer(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Computer{AdminCodeRequired: &policy.Setting[bool]{Value: true, Imposed: true}}
	if _, err = s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	names := []string{"clock.example.org"}
	if ok, err := s.SetTimeServers(policy.TimeServers{Names: names}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c = s.ShownComputer()
	if !c.AdminCodeRequiredOn() || !slices.Equal(names, c.TimeSources().Names) {
		t.Fatal(c)
	}
	if _, err = s.SetTimeServers(policy.TimeServers{Names: []string{"evil.example\nserver other.example"}}); err == nil {
		t.Fatal("invalid source accepted")
	}
	c.TimeServers.Imposed = true
	if _, err = s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetTimeServers(policy.TimeServers{}); err == nil {
		t.Fatal("unlocked by the person")
	}
	c.TimeServers.Imposed = false
	if _, err = s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetTimeServers(policy.TimeServers{}); err != nil || !slices.Equal(s.Computer().TimeSources().Names, policy.DefaultTimeServers()) {
		t.Fatal(err)
	}
}
