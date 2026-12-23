package policy

import (
	"slices"
	"testing"
)

func TestTimeServers(t *testing.T) {
	if err := ValidateTimeServers(DefaultTimeServers()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {}, {"192.0.2.1"}, {"server"}, {"time.example.org nts"}, {"time.example.org\nserver example.org"}, {"time.example.org:123"}, {"a.example", "a.example"}, {"a.example", "b.example", "c.example", "d.example", "e.example"}} {
		if ValidateTimeServers(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	local, err := ParseComputer([]byte(`{"timeServers":{"value":["local.example.org"],"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	remote := Computer{TimeServers: &Setting[[]string]{Value: []string{"remote.example.org"}}}
	m := &MDMLayer[Computer]{Document: remote, Locks: map[string]Lock{"timeServers": LockPerson}}
	if got := ResolveComputer(Computer{}, m); !got.TimeServersImposed() || !slices.Equal(got.TimeServerNames(), remote.TimeServerNames()) {
		t.Fatal(got)
	}
	if got := ResolveComputer(local, m); !slices.Equal(got.TimeServerNames(), local.TimeServerNames()) {
		t.Fatal(got)
	}
	m.Locks["timeServers"] = LockAll
	if got := ResolveComputer(local, m); !got.TimeServersImposed() || !slices.Equal(got.TimeServerNames(), remote.TimeServerNames()) {
		t.Fatal(got)
	}
	if _, err := LocalizeComputer(local, local, m, Administer); err == nil {
		t.Fatal("administrator overrode the MDM")
	}
}
