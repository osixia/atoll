package vpn

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/gate"
)

// The time of the computer behind the firewall VM (ARCHITECTURE.md
// 11.6.3): the servers the network gives by DHCP, otherwise those of the
// system (the fallback servers of systemd-timesyncd), until the MDM gives
// its own. osixia-atoll-agent resolves their names outside the tunnels, then gives
// the same addresses to the firewall VM, which opens them by UDP 123 only,
// and to systemd-timesyncd, which asks those alone.

// timesyncdConf is where osixia-atoll-agent gives systemd-timesyncd its servers; in
// /run, gone at the next start of the computer.
var timesyncdConf = "/run/systemd/timesyncd.conf.d/90-osixia-atoll.conf"

// Bounds: the servers asked, and how often their names are resolved again.
const (
	maxTimeServers = 4
	resolveTime    = 10 * time.Minute
	retryTime      = 30 * time.Second
)

// clock are the time servers of the computer.
type clock struct {
	// fallback are the servers of the system, read once.
	fallback []string
	// names are resolved outside the tunnels, into addresses, the only
	// servers opened; at, when last resolved.
	names     []string
	addresses []netip.Addr
	at        time.Time
	// given is what systemd-timesyncd was given.
	given string
}

// tick chooses the time servers, resolves their names when due, and gives
// their addresses to systemd-timesyncd when they change.
func (l *Linux) tick(ctx context.Context) {
	_, ntp := l.Upstream()
	c := &l.clock
	var addresses []netip.Addr
	if len(ntp) > 0 {
		c.names = nil
		for _, s := range ntp {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() && len(addresses) < maxTimeServers {
				addresses = append(addresses, a)
			}
		}
	} else {
		if c.fallback == nil {
			c.fallback = l.fallbackServers(ctx)
		}
		if !slices.Equal(c.names, c.fallback) {
			c.names, c.at = c.fallback, time.Time{}
		}
		addresses = c.addresses
		due := time.Since(c.at) >= resolveTime || len(c.addresses) == 0 && time.Since(c.at) >= retryTime
		if due && len(c.names) > 0 {
			c.at = time.Now()
			if resolved := l.resolveServers(ctx, c.names); len(resolved) > 0 {
				addresses = resolved
			}
		}
	}
	c.addresses = addresses
	l.giveTimesyncd(ctx, addresses)
}

// fallbackServers are the time servers the system chose, by name, those of
// its distribution; none if systemd-timesyncd does not answer.
func (l *Linux) fallbackServers(ctx context.Context) []string {
	out, err := l.run(ctx, "/usr/bin/timedatectl", "", "show-timesync", "--property=FallbackNTPServers", "--value")
	if err != nil {
		log.Printf("time: servers of the system: %v", err)
		return []string{}
	}
	names := []string{}
	for _, n := range strings.Fields(out) {
		if _, err := netip.ParseAddr(n); err != nil && gate.ValidDomain(n) && len(n) <= 253 && len(names) < maxTimeServers {
			names = append(names, n)
		}
	}
	return names
}

// resolveServers gives the first IPv4 address of each name, asked through
// the firewall VM, which sends these names outside the tunnels.
func (l *Linux) resolveServers(ctx context.Context, names []string) []netip.Addr {
	resolve := l.resolver()
	var addresses []netip.Addr
	for _, n := range names {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		found, err := resolve(ctx, n)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range found {
			if a = a.Unmap(); a.Is4() && !slices.Contains(addresses, a) {
				addresses = append(addresses, a)
				break
			}
		}
	}
	return addresses
}

// giveTimesyncd writes the addresses for systemd-timesyncd and restarts it,
// only when they change.
func (l *Linux) giveTimesyncd(ctx context.Context, addresses []netip.Addr) {
	if len(addresses) == 0 {
		return
	}
	servers := make([]string, len(addresses))
	for i, a := range addresses {
		servers[i] = a.String()
	}
	content := "# osixia-atoll-agent: the time servers opened by the firewall VM\n[Time]\nNTP=" + strings.Join(servers, " ") + "\n"
	if content == l.clock.given {
		return
	}
	if err := os.MkdirAll(filepath.Dir(timesyncdConf), 0o755); err != nil {
		log.Printf("time: %v", err)
		return
	}
	// Readable by systemd-timesyncd, under its own account, whatever the
	// UMask of the agent.
	err := os.WriteFile(timesyncdConf, []byte(content), 0o644)
	if err == nil {
		err = os.Chmod(timesyncdConf, 0o644)
	}
	if err != nil {
		log.Printf("time: %v", err)
		return
	}
	if _, err := l.run(ctx, "/usr/bin/systemctl", "", "try-restart", "systemd-timesyncd.service"); err != nil {
		log.Printf("time: restarting systemd-timesyncd: %v", err)
	}
	l.clock.given = content
}

// ForgetTimeServers gives systemd-timesyncd its own servers back, at a start
// of osixia-atoll-agent without the computer behind the firewall VM.
func ForgetTimeServers(ctx context.Context) {
	forgetTimeServers(ctx, Command)
}

// forgetTimeServers removes the servers osixia-atoll-agent gave
// systemd-timesyncd, which it then restarts.
func forgetTimeServers(ctx context.Context, run func(ctx context.Context, path, input string, args ...string) (string, error)) {
	if err := os.Remove(timesyncdConf); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("time: %v", err)
		}
		return
	}
	if _, err := run(ctx, "/usr/bin/systemctl", "", "try-restart", "systemd-timesyncd.service"); err != nil {
		log.Printf("time: restarting systemd-timesyncd: %v", err)
	}
}
