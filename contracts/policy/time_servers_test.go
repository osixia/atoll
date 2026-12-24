package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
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
	local, err := ParseComputer([]byte(`{"timeServers":{"value":{"names":["local.example.org"]},"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	remote := Computer{TimeServers: &Setting[TimeServers]{Value: TimeServers{Names: []string{"remote.example.org"}}}}
	m := &MDMLayer[Computer]{Document: remote, Locks: map[string]Lock{"timeServers": LockPerson}}
	if got := ResolveComputer(Computer{}, m); !got.TimeServersImposed() || !slices.Equal(got.TimeSources().Names, remote.TimeSources().Names) {
		t.Fatal(got)
	}
	if got := ResolveComputer(local, m); !slices.Equal(got.TimeSources().Names, local.TimeSources().Names) {
		t.Fatal(got)
	}
	m.Locks["timeServers"] = LockAll
	if got := ResolveComputer(local, m); !got.TimeServersImposed() || !slices.Equal(got.TimeSources().Names, remote.TimeSources().Names) {
		t.Fatal(got)
	}
	if _, err := LocalizeComputer(local, local, m, Administer); err == nil {
		t.Fatal("administrator overrode the MDM")
	}
}

func TestTimeAuthority(t *testing.T) {
	// The certificate Atoll gives is one root, and stays it.
	usual := TimeServers{Names: DefaultTimeServers()}
	if err := (EnterpriseAuth{CA: usual.Root()}).validateAuthority(); err != nil {
		t.Fatal(err)
	}
	// Its print as its publisher gives it.
	block, _ := pem.Decode([]byte(usual.Root()))
	const print = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
	if sum := sha256.Sum256(block.Bytes); hex.EncodeToString(sum[:]) != print {
		t.Fatal("another certificate for the time servers")
	}
	own := TimeServers{Names: []string{"clock.example.org"}, Authority: usual.Root()}
	if err := own.Validate(); err != nil || own.Root() != own.Authority {
		t.Fatal(err)
	}
	for _, bad := range []string{"nosystemcert", own.Authority + "server evil.example\n", own.Authority + own.Authority} {
		if (TimeServers{Names: own.Names, Authority: bad}).Validate() == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
