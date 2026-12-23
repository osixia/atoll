package main

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// One fresh command per report, with no key material in its output. In
// particular do not use wg dump: that would also read private/shared keys.
func tunnelStatuses(tunnels []*vpnvmv1.Tunnel, query func(string, string, ...string) (string, error)) []*vpnvmv1.TunnelStatus {
	if len(tunnels) == 0 {
		return nil
	}
	out, err := query(wg, "", "show", "all", "latest-handshakes")
	var latest map[string]int64
	if err == nil {
		latest, _ = parseHandshakes(out, tunnels, time.Now().Unix())
	}
	states := make([]*vpnvmv1.TunnelStatus, 0, len(tunnels))
	for _, tunnel := range tunnels {
		// A failed/missing read always reports zero, never the last success.
		states = append(states, &vpnvmv1.TunnelStatus{Id: tunnel.Id, LatestHandshake: latest[tunnel.Id]})
	}
	return states
}

// handshakeAhead is how far ahead of the clock, in seconds, a handshake
// counts as just made.
const handshakeAhead = 60

func parseHandshakes(out string, tunnels []*vpnvmv1.Tunnel, now int64) (map[string]int64, error) {
	invalid := errors.New("invalid WireGuard handshake report")
	if len(out) > 8<<10 {
		return nil, invalid
	}
	byInterface := make(map[string]*vpnvmv1.Tunnel, len(tunnels))
	for _, tunnel := range tunnels {
		byInterface[vpnvm.Interface(tunnel.Id)] = tunnel
	}
	latest := make(map[string]int64, len(tunnels))
	rows := 0
	for line := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		rows++
		fields := strings.Fields(line)
		if rows > vpnvm.MaxTunnels || len(fields) != 3 {
			return nil, invalid
		}
		tunnel := byInterface[fields[0]]
		if tunnel == nil {
			continue // A leftover/foreign interface never supplies a known tunnel.
		}
		if _, duplicate := latest[tunnel.Id]; duplicate || fields[1] != base64.StdEncoding.EncodeToString(tunnel.PeerKey) {
			return nil, invalid
		}
		at, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || at < 0 {
			return nil, invalid
		}
		// Later than now: the clock went back since. Just now if it is by
		// little, unknown otherwise: a tunnel must not look up for as long
		// as the clock went back.
		if ahead := at - now; ahead > handshakeAhead {
			at = 0
		} else if ahead > 0 {
			at = now
		}
		latest[tunnel.Id] = at
	}
	return latest, nil
}
