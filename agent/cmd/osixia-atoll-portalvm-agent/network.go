package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/sys/unix"
)

const (
	ipTool = "/usr/bin/ip"
	// dhcpTry bounds the wait of an answer, dhcpPause the time between two
	// attempts without one.
	dhcpTry   = 2 * time.Second
	dhcpPause = 2 * time.Second
	// The renewal is at half the lease, within these bounds.
	renewMin = time.Minute
	renewMax = 12 * time.Hour
)

// lease is what the network of the VM gives it.
type lease struct {
	address netip.Prefix
	gateway netip.Addr
	dns     []netip.Addr
	renew   time.Duration
}

// network keeps the address of the one card of the VM, asked again at half
// its lease and at each opening: that of the snapshot may no longer hold.
func network(renew <-chan struct{}) {
	card, err := findCard("/sys", 10*time.Second)
	if err != nil {
		log.Printf("network: %v", err)
		return
	}
	if err := ip("link", "set", "dev", card, "up"); err != nil {
		log.Printf("network: %v", err)
	}
	var current lease
	told := false
	for {
		l, err := askLease(card)
		wait := dhcpPause
		if err == nil && (l.address != current.address || l.gateway != current.gateway || !equalAddresses(l.dns, current.dns)) {
			if err = applyLease(card, l); err == nil {
				current = l
				log.Print("network: address given")
			}
		}
		if err == nil {
			wait, told = l.renew, false
		} else if !told {
			// Once: the snapshot is made where nothing may answer.
			log.Printf("network: %v", err)
			told = true
		}
		select {
		case <-renew:
		case <-time.After(wait):
		}
	}
}

// findCard gives the network card of the VM, not its loopback.
func findCard(sys string, wait time.Duration) (string, error) {
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		names, _ := filepath.Glob(filepath.Join(sys, "class/net/*/device"))
		if len(names) > 0 {
			return filepath.Base(filepath.Dir(names[0])), nil
		}
		if time.Now().After(deadline) {
			return "", errors.New("no network card")
		}
	}
}

func equalAddresses(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func ip(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ipTool, args...)
	cmd.Env = []string{}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w: %.200s", strings.Join(args, " "), err, out)
	}
	return nil
}

func applyLease(card string, l lease) error {
	if err := errors.Join(
		ip("-4", "address", "flush", "dev", card),
		ip("-4", "address", "add", l.address.String(), "dev", card),
		ip("-4", "route", "replace", "default", "via", l.gateway.String(), "dev", card),
	); err != nil {
		return err
	}
	return os.WriteFile(resolvConf, []byte(resolvText(l)), 0o644)
}

func resolvText(l lease) string {
	var b strings.Builder
	for _, a := range l.dns {
		b.WriteString("nameserver " + a.String() + "\n")
	}
	return b.String()
}

// askLease asks an address by DHCP on card. It goes through an ordinary
// socket held to the card, the answers being asked in broadcast: the VM
// needs none that reads every frame.
func askLease(card string) (lease, error) {
	hw, err := net.InterfaceByName(card)
	if err != nil {
		return lease{}, err
	}
	conn, err := dhcpSocket(card)
	if err != nil {
		return lease{}, err
	}
	defer conn.Close()
	discover, err := dhcpv4.NewDiscovery(hw.HardwareAddr, dhcpv4.WithBroadcast(true))
	if err != nil {
		return lease{}, err
	}
	offer, err := exchange(conn, discover, dhcpv4.MessageTypeOffer)
	if err != nil {
		return lease{}, err
	}
	request, err := dhcpv4.NewRequestFromOffer(offer, dhcpv4.WithBroadcast(true))
	if err != nil {
		return lease{}, err
	}
	ack, err := exchange(conn, request, dhcpv4.MessageTypeAck)
	if err != nil {
		return lease{}, err
	}
	return readLease(ack)
}

func dhcpSocket(card string) (*net.UDPConn, error) {
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var set error
		if err := raw.Control(func(fd uintptr) {
			set = errors.Join(unix.BindToDevice(int(fd), card), unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1))
		}); err != nil {
			return err
		}
		return set
	}}
	conn, err := config.ListenPacket(context.Background(), "udp4", fmt.Sprintf(":%d", dhcpv4.ClientPort))
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// exchange sends a message, and reads until its answer of the type wanted.
func exchange(conn *net.UDPConn, message *dhcpv4.DHCPv4, want dhcpv4.MessageType) (*dhcpv4.DHCPv4, error) {
	if _, err := conn.WriteToUDP(message.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ServerPort}); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(dhcpTry)); err != nil {
		return nil, err
	}
	b := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFromUDP(b)
		if err != nil {
			return nil, fmt.Errorf("no DHCP %s: %w", want, err)
		}
		answer, err := dhcpv4.FromBytes(b[:n])
		if err != nil || answer.OpCode != dhcpv4.OpcodeBootReply || answer.TransactionID != message.TransactionID {
			continue
		}
		switch answer.MessageType() {
		case want:
			return answer, nil
		case dhcpv4.MessageTypeNak:
			return nil, errors.New("DHCP refused the address")
		}
	}
}

// readLease reads what the network gives, strictly: it reaches commands and
// the configuration of the names.
func readLease(ack *dhcpv4.DHCPv4) (lease, error) {
	var l lease
	address, ok := netip.AddrFromSlice(ack.YourIPAddr.To4())
	ones, bits := ack.SubnetMask().Size()
	if !ok || !address.IsGlobalUnicast() || bits != 32 || ones == 0 {
		return l, errors.New("DHCP without a valid address")
	}
	l.address = netip.PrefixFrom(address, ones)
	routers := ack.Router()
	if len(routers) == 0 {
		return l, errors.New("DHCP without a gateway")
	}
	if l.gateway, ok = netip.AddrFromSlice(routers[0].To4()); !ok || !l.gateway.IsGlobalUnicast() || !l.address.Contains(l.gateway) {
		return l, errors.New("DHCP without a valid gateway")
	}
	for _, server := range ack.DNS() {
		// The resolver of the libc reads three.
		if a, ok := netip.AddrFromSlice(server.To4()); ok && a.IsGlobalUnicast() && len(l.dns) < 3 {
			l.dns = append(l.dns, a)
		}
	}
	if len(l.dns) == 0 {
		l.dns = []netip.Addr{l.gateway}
	}
	l.renew = min(max(ack.IPAddressLeaseTime(2*renewMin)/2, renewMin), renewMax)
	return l, nil
}
