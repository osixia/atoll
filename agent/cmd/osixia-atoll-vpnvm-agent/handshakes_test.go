package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

func TestGroupedHandshakeReports(t *testing.T) {
	var tunnels []*vpnvmv1.Tunnel
	var out strings.Builder
	for i := 0; i < vpnvm.MaxTunnels; i++ {
		v := &vpnvmv1.Tunnel{Id: fmt.Sprintf("%012x", i), PeerKey: make([]byte, 32)}
		v.PeerKey[0] = byte(i)
		tunnels = append(tunnels, v)
		fmt.Fprintf(&out, "%s\t%s\t%d\n", vpnvm.Interface(v.Id), base64.StdEncoding.EncodeToString(v.PeerKey), 1000+i)
	}
	calls := 0
	query := func(path, input string, args ...string) (string, error) {
		calls++
		if path != wg || input != "" || !slices.Equal(args, []string{"show", "all", "latest-handshakes"}) {
			t.Fatalf("unexpected command: %s %v", path, args)
		}
		return out.String(), nil
	}
	if got := tunnelStatuses(nil, query); got != nil || calls != 0 {
		t.Fatal("empty configuration launched a command")
	}
	states := tunnelStatuses(tunnels, query)
	if calls != 1 || len(states) != vpnvm.MaxTunnels {
		t.Fatalf("%d commands for %d tunnels", calls, len(states))
	}
	for i, s := range states {
		if s.Id != tunnels[i].Id || s.LatestHandshake != int64(1000+i) {
			t.Fatalf("mixed up peer/interface: %v", s)
		}
	}
	for _, read := range []func(string, string, ...string) (string, error){
		func(string, string, ...string) (string, error) { return "", errors.New("read failed") },
		func(string, string, ...string) (string, error) { return "", nil },
		func(string, string, ...string) (string, error) { return "malformed", nil },
	} {
		for _, s := range tunnelStatuses(tunnels, read) {
			if s.LatestHandshake != 0 {
				t.Fatal("an old handshake survived a failed/missing reading")
			}
		}
	}
}

// A handshake later than now, the clock having gone back, does not make a
// tunnel look up until then.
func TestHandshakeAfterClockWentBack(t *testing.T) {
	v := &vpnvmv1.Tunnel{Id: "0123456789ab", PeerKey: make([]byte, 32)}
	out := vpnvm.Interface(v.Id) + "\t" + base64.StdEncoding.EncodeToString(v.PeerKey) + "\t10000\n"
	for now, want := range map[int64]int64{10100: 10000, 9990: 9990, 6400: 0} {
		if got, err := parseHandshakes(out, []*vpnvmv1.Tunnel{v}, now); err != nil || got[v.Id] != want {
			t.Errorf("at %d: %v, %v", now, got, err)
		}
	}
}

func TestHandshakeReportRejectsAmbiguity(t *testing.T) {
	v := &vpnvmv1.Tunnel{Id: "0123456789ab", PeerKey: make([]byte, 32)}
	key := base64.StdEncoding.EncodeToString(v.PeerKey)
	line := vpnvm.Interface(v.Id) + "\t" + key + "\t1000\n"
	for _, out := range []string{
		line + line,
		strings.Replace(line, key, "another-peer", 1),
		strings.Replace(line, "1000", "-1", 1),
		strings.Replace(line, "1000", "9223372036854775808", 1),
		line + "incomplete\n",
		strings.Repeat("x", 8<<10+1),
		strings.Repeat("foreign\tpeer\t0\n", vpnvm.MaxTunnels+1),
	} {
		if got, err := parseHandshakes(out, []*vpnvmv1.Tunnel{v}, 1000); err == nil || got != nil {
			t.Fatalf("ambiguous handshake accepted: %v, %v", got, err)
		}
	}
	got, err := parseHandshakes("foreign\tpeer\t1000\n", []*vpnvmv1.Tunnel{v}, 1000)
	if err != nil || len(got) != 0 {
		t.Fatal("foreign interface supplied a handshake")
	}
}
