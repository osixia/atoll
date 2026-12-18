package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
	"golang.org/x/sys/unix"
)

const (
	routerAdvert = 134
	pref64Option = 38
)

// Linux only delivers RTM_NEWNDUSEROPT when the kernel handles router
// advertisements. NetworkManager can handle them itself. Listen in the
// network VM independently, before the first connection, with the kernel
// checking the ICMPv6 checksum and filtering out all other message types.
func (c *pref64Cache) run(ctx context.Context) {
	conn, err := net.ListenIP("ip6:58", &net.IPAddr{IP: net.IPv6unspecified})
	if err != nil {
		log.Printf("pref64: %v", err)
		return
	}
	defer conn.Close()
	if err := filterRA(conn); err != nil {
		log.Printf("pref64: %v", err)
		return
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	var buf [16384]byte
	var control [128]byte
	for ctx.Err() == nil {
		n, m, flags, from, err := conn.ReadMsgIP(buf[:], control[:])
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("pref64: %v", err)
			}
			return
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || from == nil {
			continue
		}
		router, ok := netip.AddrFromSlice(from.IP)
		if !ok || !router.Is6() || !router.IsLinkLocalUnicast() {
			continue
		}
		index := raInterface(control[:m])
		if index == 0 || !hasPREF64(buf[:n]) {
			continue
		}
		iface, err := net.InterfaceByIndex(index)
		if err == nil && iface.Flags&net.FlagLoopback == 0 {
			c.remember(iface.Name, router, buf[:n], time.Now())
		}
	}
}

func filterRA(conn *net.IPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setup error
	err = raw.Control(func(fd uintptr) {
		const icmp6Filter = 1 // ICMP6_FILTER on Linux
		var filter unix.ICMPv6Filter
		for i := range filter.Data {
			filter.Data[i] = ^uint32(0)
		}
		filter.Data[routerAdvert/32] &^= 1 << (routerAdvert % 32)
		setup = unix.SetsockoptICMPv6Filter(int(fd), unix.IPPROTO_ICMPV6, icmp6Filter, &filter)
		if setup == nil {
			setup = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
		}
		if setup == nil {
			setup = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
	})
	if err != nil {
		return err
	}
	return setup
}

// Only advertisements from this link (RFC 4861, section 6.1.2).
func raInterface(control []byte) int {
	msgs, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return 0
	}
	var index, hops uint32
	for _, msg := range msgs {
		if msg.Header.Level != unix.IPPROTO_IPV6 {
			continue
		}
		switch msg.Header.Type {
		case unix.IPV6_HOPLIMIT:
			if len(msg.Data) == 4 {
				hops = binary.NativeEndian.Uint32(msg.Data)
			}
		case unix.IPV6_PKTINFO:
			if len(msg.Data) == 20 {
				index = binary.NativeEndian.Uint32(msg.Data[16:])
			}
		}
	}
	if hops != 255 || index > 1<<31-1 {
		return 0
	}
	return int(index)
}

// Check the entire option framing before applying any updates.
func hasPREF64(packet []byte) bool {
	if len(packet) < 16 || packet[0] != routerAdvert || packet[1] != 0 {
		return false
	}
	found := false
	for opts := packet[16:]; len(opts) > 0; {
		if len(opts) < 2 || opts[1] == 0 || int(opts[1])*8 > len(opts) {
			return false
		}
		if opts[0] == pref64Option && opts[1] == 2 {
			found = true
		}
		opts = opts[int(opts[1])*8:]
	}
	return found
}

type pref64Entry struct {
	iface   string
	router  netip.Addr
	prefix  netip.Prefix
	expires time.Time
}

// Fixed space even if a link floods us with prefixes or fake routers.
// Keep multiple prefixes for renumbering, preferring the first until
// withdrawn or expired so periodic announcements don't restart tayga.
type pref64Cache struct {
	mu      sync.Mutex
	entries [32]pref64Entry
}

func (c *pref64Cache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries[:])
}

func (c *pref64Cache) lookup(iface string, router netip.Addr) netip.Prefix {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for _, e := range c.entries {
		if e.iface == iface && e.router == router.WithZone("") && now.Before(e.expires) {
			return e.prefix
		}
	}
	return netip.Prefix{}
}

func (c *pref64Cache) remember(iface string, router netip.Addr, packet []byte, now time.Time) {
	if iface == "" || iface == netvm.Firewall || iface == clatDev || iface == "lo" ||
		!router.Is6() || !router.IsLinkLocalUnicast() || !hasPREF64(packet) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for opts := packet[16:]; len(opts) > 0; opts = opts[int(opts[1])*8:] {
		if opts[0] != pref64Option || opts[1] != 2 {
			continue
		}
		// RFC 8781: lifetime in units of 8 seconds, followed by
		// three bits of prefix length code.
		field := binary.BigEndian.Uint16(opts[2:])
		lengths := [...]int{96, 64, 56, 48, 40, 32}
		code := field & 7
		if int(code) >= len(lengths) {
			continue
		}
		var b [16]byte
		copy(b[:], opts[4:16])
		p := netip.PrefixFrom(netip.AddrFrom16(b), lengths[code]).Masked()
		if !validNAT64Prefix(p) {
			continue
		}
		lifetime := time.Duration(field&^7) * time.Second
		slot := -1
		for i, e := range c.entries {
			if e.iface == iface && e.router == router && e.prefix == p {
				slot = i
				break
			}
			if slot == -1 && !now.Before(e.expires) {
				slot = i
			}
		}
		if slot >= 0 {
			c.entries[slot] = pref64Entry{iface, router, p, now.Add(lifetime)}
		}
	}
}
