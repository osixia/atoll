package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
	"golang.org/x/sys/unix"
)

func pref64RA(address string, field uint16) []byte {
	packet := make([]byte, 32)
	packet[0], packet[16], packet[17] = routerAdvert, pref64Option, 2
	binary.BigEndian.PutUint16(packet[18:], field)
	b := netip.MustParseAddr(address).As16()
	copy(packet[20:], b[:12])
	return packet
}

func TestPREF64Lengths(t *testing.T) {
	router := netip.MustParseAddr("fe80::1")
	const address = "2001:db8:1234:5678::"
	for code, bits := range []int{96, 64, 56, 48, 40, 32} {
		var c pref64Cache
		now := time.Now()
		c.remember("eth0", router, pref64RA(address, 8|uint16(code)), now)
		want := netip.PrefixFrom(netip.MustParseAddr(address), bits).Masked()
		if got := c.lookup("eth0", router); got != want || c.entries[0].expires != now.Add(8*time.Second) {
			t.Errorf("code %d: got %v, want %v for 8s", code, got, want)
		}
	}
}

func TestPREF64LinkAndWithdrawal(t *testing.T) {
	var c pref64Cache
	now := time.Now()
	router := netip.MustParseAddr("fe80::1")
	a := pref64RA("64:ff9b::", 8)
	b := pref64RA("2001:db8::", 9)
	c.remember("eth0", router, a, now.Add(-9*time.Second))
	if c.lookup("eth0", router).IsValid() {
		t.Fatal("expired prefix")
	}
	c.remember("eth0", router, append(a, b[16:]...), now)
	if c.lookup("eth1", router).IsValid() || c.lookup("eth0", netip.MustParseAddr("fe80::2")).IsValid() {
		t.Fatal("crossed network")
	}
	if got := c.lookup("eth0", router); got.String() != "64:ff9b::/96" {
		t.Fatal(got)
	}
	c.remember("eth0", router, pref64RA("64:ff9b::", 0), now)
	if got := c.lookup("eth0", router); got.String() != "2001:db8::/64" {
		t.Fatal(got)
	}
	c.clear()
	if c.lookup("eth0", router).IsValid() {
		t.Fatal("old connection")
	}
}

func TestPREF64Untrusted(t *testing.T) {
	var c pref64Cache
	now := time.Now()
	router := netip.MustParseAddr("fe80::1")
	a := pref64RA("64:ff9b::", 8)
	for n := range a {
		c.remember("eth0", router, a[:n], now)
	}
	for _, packet := range [][]byte{
		append(a, 0, 0), append(a, 1, 2), append(a, 0),
		pref64RA("64:ff9b::", 14), pref64RA("64:ff9b::", 15),
		pref64RA("fd61:746f:6c6c::", 8),
	} {
		c.remember("eth0", router, packet, now)
	}
	for _, iface := range []string{"", "lo", netvm.Firewall, clatDev} {
		c.remember(iface, router, a, now)
	}
	c.remember("eth0", netip.MustParseAddr("2001:db8::1"), a, now)
	if c.entries[0].prefix.IsValid() {
		t.Fatal("accepted invalid advertisement")
	}
}

func TestPREF64HopLimit(t *testing.T) {
	info := unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: 7})
	hop := make([]byte, unix.CmsgSpace(4))
	header := unix.Cmsghdr{Level: unix.IPPROTO_IPV6, Type: unix.IPV6_HOPLIMIT}
	header.SetLen(unix.CmsgLen(4))
	if _, err := binary.Encode(hop, binary.NativeEndian, header); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []uint32{1, 254, 255} {
		binary.NativeEndian.PutUint32(hop[unix.CmsgLen(0):], limit)
		want := 0
		if limit == 255 {
			want = 7
		}
		if got := raInterface(append(info, hop...)); got != want {
			t.Errorf("limit %d: got index %d, want %d", limit, got, want)
		}
	}
}
