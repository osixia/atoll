package vpn

import (
	"context"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// ISO only. The session added to another distribution keeps clock.go.
const timeUnit = "osixia-atoll-time.service"

var timeDir = "/run/osixia-atoll/time"

type ntsState struct {
	// chosen is the address in use for each name.
	chosen      map[string]netip.Addr
	hosts, conf string
	started     bool
	retry       time.Time
}

// otherTimeServers tells whether selectTimeServers has a list to retire.
func (l *Linux) otherTimeServers() bool {
	return l.TimeServers != nil && !slices.Equal(l.clock.names, l.TimeServers())
}

// Retire the former list before opening even the bootstrap plan. At agent
// start the service may still be using an earlier configuration.
func (l *Linux) selectTimeServers(ctx context.Context) error {
	names := l.TimeServers()
	if err := policy.ValidateTimeServers(names); err != nil {
		return err
	}
	if slices.Equal(l.clock.names, names) {
		return nil
	}
	if _, err := l.run(ctx, "/usr/bin/systemctl", "", "stop", timeUnit); err != nil {
		return err
	}
	l.clock = clock{names: slices.Clone(names)}
	return nil
}

// Resolve once for both the firewall and chrony's private hosts file.
// Keep the original names for certificate verification. Never turn a
// failed lookup into a different source or a plain NTP request. Chrony only
// restarts when an address really changes: a name keeps its address while the
// DNS still gives it, whatever the order, and when its lookup fails.
func (l *Linux) resolveTime(ctx context.Context, dns *serverDNS) error {
	c := &l.clock
	wait := resolveTime
	if len(c.addresses) == 0 {
		wait = retryTime
	}
	if time.Since(c.at) < wait {
		return nil
	}
	// Bound the whole batch as well as each query. A silent resolver must
	// not hold the network service lock for four full timeouts.
	lookupCtx, cancel := context.WithTimeout(ctx, dnsTime)
	defer cancel()
	chosen := map[string]netip.Addr{}
	moved := map[string][]netip.Addr{}
	for _, name := range c.names {
		var usable []netip.Addr
		// A failed lookup finds nothing.
		found, _ := dns.lookup(lookupCtx, name)
		for _, a := range found {
			if a = a.Unmap(); a.Is4() && a.IsGlobalUnicast() {
				usable = append(usable, a)
			}
		}
		if old, ok := c.nts.chosen[name]; ok && (len(usable) == 0 || slices.Contains(usable, old)) {
			chosen[name] = old
		} else {
			moved[name] = usable
		}
	}
	// New addresses come after those kept, which they must not take.
	used := slices.Collect(maps.Values(chosen))
	for _, name := range c.names {
		for _, a := range moved[name] {
			if !slices.Contains(used, a) {
				chosen[name] = a
				used = append(used, a)
				break
			}
		}
	}
	var addresses []netip.Addr
	var hosts, conf strings.Builder
	conf.WriteString("port 0\ncmdport 0\nrtcsync\nmakestep 1 3\ndriftfile /var/lib/chrony/chrony.drift\n")
	for _, name := range c.names {
		if a, ok := chosen[name]; ok {
			addresses = append(addresses, a)
			fmt.Fprintf(&hosts, "%s %s\n", a, name)
			fmt.Fprintf(&conf, "server %s nts iburst\n", name)
		}
	}
	if !slices.Equal(c.names, l.TimeServers()) {
		return errNeedsApply
	}
	if c.nts.hosts != hosts.String() {
		if c.nts.started || !c.nts.retry.IsZero() {
			if _, err := l.run(ctx, "/usr/bin/systemctl", "", "stop", timeUnit); err != nil {
				return err
			}
		}
		c.addresses = addresses
		c.nts = ntsState{chosen: chosen, hosts: hosts.String(), conf: conf.String()}
	}
	c.at = time.Now()
	return nil
}

// Only start once the matching firewall plan is in effect. An unavailable
// time source does not tear down the network needed to recover it.
func (l *Linux) startTime(ctx context.Context) {
	n := &l.clock.nts
	if n.started || n.hosts == "" || time.Now().Before(n.retry) {
		return
	}
	n.retry = time.Now().Add(retryTime)
	if err := writeTimeFiles(*n); err != nil {
		log.Printf("time: configuration: %v", err)
		return
	}
	if _, err := l.run(ctx, "/usr/bin/systemctl", "", "--no-block", "restart", timeUnit); err != nil {
		log.Printf("time: starting chrony: %v", err)
		return
	}
	n.started = true
}

func writeTimeFiles(n ntsState) error {
	if err := os.MkdirAll(timeDir, 0700); err != nil {
		return err
	}
	// systemd binds these two files into the service, without giving it
	// access to their directory. No source or path comes from DHCP.
	for name, text := range map[string]string{"hosts": n.hosts, "chrony.conf": n.conf} {
		path := filepath.Join(timeDir, name)
		f, err := os.CreateTemp(timeDir, ".new-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(text)
		if err == nil {
			err = f.Chmod(0644)
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Rename(f.Name(), path); err != nil {
			return err
		}
	}
	return nil
}

// A separate earlier chain also constrains NTS-KE redirects on an open
// network. Only chrony may use the two exceptions on the selected addresses.
func (l *Linux) timeRules(open bool) string {
	var b strings.Builder
	b.WriteString("add chain inet osixia-atoll time_out { type filter hook output priority -15; policy accept; }\n")
	if open {
		for _, a := range l.clock.addresses {
			for _, port := range []string{"tcp dport 4460", "udp dport 123"} {
				fmt.Fprintf(&b, "add rule inet osixia-atoll time_out ip daddr %s %s meta skuid \"_chrony\" accept\n", a, port)
				fmt.Fprintf(&b, "add rule inet osixia-atoll time_out ip daddr %s %s drop\n", a, port)
			}
		}
	}
	b.WriteString("add rule inet osixia-atoll time_out meta skuid \"_chrony\" drop\n")
	return b.String()
}
