package vpn

import (
	"net/netip"
	"os"
	"strings"
)

// upstreamResolvers are the resolvers of the host that a VM can reach, for
// the names of the firewall VM: those systemd-resolved asks, which listens
// itself on the loopback of the host, or those of resolv.conf, IPv4 only.
func upstreamResolvers() []string {
	var resolvers []string
	for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			a, err := netip.ParseAddr(f[1])
			if err == nil && a.Is4() && !a.IsLoopback() && !strings.HasPrefix(f[1], "10.203.") && len(resolvers) < 4 {
				resolvers = append(resolvers, a.String())
			}
		}
		if len(resolvers) > 0 {
			break
		}
	}
	return resolvers
}
