package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
)

// ip and nft, of iproute2 and nftables (scripts/build-netvm.sh).
const (
	ip  = "/usr/sbin/ip"
	nft = "/usr/sbin/nft"
)

// rules mask the firewall VM toward the cards, and let nothing reach the
// VM itself: it serves nothing. In IPv6, toward the cards alone, the VM
// only takes its address. The cards are those NetworkManager drives, all
// the interfaces but the loopback and the link to the firewall VM.
var rules = fmt.Sprintf(`flush ruleset
table ip netvm {
	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		ct state established,related accept
		# DHCP answers of the network to the client of NetworkManager.
		iifname != %[1]q udp sport 67 udp dport 68 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		# Room for the header of IPv6 when tayga translates (nat64.go).
		oifname %[2]q tcp flags syn tcp option maxseg size set rt mtu
		ct state established,related accept
		iifname %[1]q oifname != %[1]q accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat;
		iifname %[1]q oifname != %[1]q masquerade
	}
}
table ip6 netvm {
	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		ct state established,related accept
		# What NetworkManager needs of the network on the cards, from the
		# link itself: neighbours, router advertisements, DHCPv6 answers.
		iifname != %[1]q icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
		iifname != %[1]q ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		# Only what tayga translated, toward the cards, and its answers.
		ct state established,related accept
		iifname %[2]q oifname != { %[1]q, %[2]q } ip6 saddr %[3]s accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat;
		iifname %[2]q oifname != { %[1]q, %[2]q } masquerade
	}
}
`, netvm.Firewall, clatDev, clatPrefix)

// setUp names the link to the firewall VM as the host names it, gives it
// its address and applies the rules; NetworkManager leaves it alone
// (nmConfig).
func setUp() error {
	if err := run(nft, rules, "-f", "-"); err != nil {
		return err
	}
	dev, err := byMAC(netvm.FirewallMAC)
	if err != nil {
		return err
	}
	if err := run(ip, "", "link", "set", "dev", dev, "name", netvm.Firewall); err != nil {
		return err
	}
	// The link stays in IPv4, as the rest of Osixia Atoll: without even a
	// link-local address (ARCHITECTURE.md 11.6.3).
	if err := os.WriteFile(filepath.Join("/proc/sys/net/ipv6/conf", netvm.Firewall, "disable_ipv6"), []byte("1"), 0); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"address", "add", fmt.Sprintf("%s/%d", netvm.FirewallVM, netvm.LinkBits), "dev", netvm.Firewall},
		{"link", "set", "dev", netvm.Firewall, "up"},
	} {
		if err := run(ip, "", args...); err != nil {
			return err
		}
	}
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0)
}

// byMAC finds the interface of address mac.
func byMAC(mac string) (string, error) {
	names, _ := filepath.Glob("/sys/class/net/*/address")
	for _, n := range names {
		if b, err := os.ReadFile(n); err == nil && strings.TrimSpace(string(b)) == mac {
			return filepath.Base(filepath.Dir(n)), nil
		}
	}
	return "", fmt.Errorf("no interface %s", mac)
}

// run runs a tool of the image with input as its standard input.
func run(path, input string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("%s %s: %s", filepath.Base(path), strings.Join(args, " "), strings.TrimSpace(string(out)))
		}
		return err
	}
	return nil
}
