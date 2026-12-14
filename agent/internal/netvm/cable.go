package netvm

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The link of the VM to a relayed card (relay.go) is a virtual card, which
// the VM always sees plugged: without a cable in the card, its
// NetworkManager would wait for an address that never comes, and the
// interface would offer to give one (ARCHITECTURE.md 11.6.3). The host,
// which keeps the card, gives the VM its cable: the link starts unplugged
// (DomainXML), then follows the card, at each change the kernel tells of
// the cards of the host, without polling.

// cableOf reads the cable of card in sysfs: a card down, or unreadable,
// has none.
func cableOf(card string) bool {
	if !interfaceName.MatchString(card) {
		return false
	}
	b, err := os.ReadFile(filepath.Join("/sys/class/net", card, "carrier"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// rtmgrpLink is the netlink group of the links (RTMGRP_LINK of
// linux/rtnetlink.h), which syscall does not name.
const rtmgrpLink = 1

// linkEvents tells, coalesced, each change of the links of the host, read
// from the kernel (netlink, group of the links); the messages themselves
// are not read, the cable being read again in sysfs. The channel closes
// when the socket fails or ctx ends.
func linkEvents(ctx context.Context) (<-chan struct{}, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmgrpLink}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// Non-blocking, the file waits in the poller of Go and Close ends a
	// read under way.
	f := os.NewFile(uintptr(fd), "netlink")
	stop := context.AfterFunc(ctx, func() { f.Close() })
	events := make(chan struct{}, 1)
	go func() {
		defer close(events)
		defer stop()
		defer f.Close()
		buf := make([]byte, 16<<10)
		for {
			if _, err := f.Read(buf); err != nil && !errors.Is(err, syscall.ENOBUFS) {
				// ENOBUFS: messages lost, the cable is read again all the same.
				if ctx.Err() == nil {
					log.Printf("netvm: link events: %v", err)
				}
				return
			}
			select {
			case events <- struct{}{}:
			default:
			}
		}
	}()
	return events, nil
}

// followCables gives the VM the cable of each relayed card, after each
// start (started) and at each change of the links of the host, until ctx
// ends. Without the events of the kernel, the links are left plugged, as
// before this follow: the card keeps working, the interface may then
// offer settings without a cable.
func (m *Manager) followCables(ctx context.Context, started <-chan struct{}) {
	cable, events := m.Cable, m.LinkEvents
	if cable == nil {
		cable = cableOf
	}
	if events == nil {
		events = linkEvents
	}
	changes, err := events(ctx)
	if err != nil {
		log.Printf("netvm: link events: %v; relayed cards left plugged", err)
	}
	blind := err != nil
	running := false
	// given is what each link of the VM was set to since its start.
	given := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-started:
			running = true
			clear(given)
		case _, ok := <-changes:
			if !ok {
				if ctx.Err() != nil {
					return
				}
				log.Printf("netvm: link events ended; relayed cards left plugged")
				changes, blind = nil, true
			}
		}
		if !running {
			continue
		}
		links := map[string]string{}
		for i, r := range m.Config.Relayed {
			links[RelayTap(i)] = r.Card
		}
		for _, l := range m.lentCards() {
			links[l.Tap] = l.Card
		}
		for tap := range given {
			if links[tap] == "" {
				delete(given, tap)
			}
		}
		for tap, card := range links {
			plugged := blind || cable(card)
			if was, ok := given[tap]; ok && was == plugged {
				continue
			}
			state := "down"
			if plugged {
				state = "up"
			}
			if _, err := m.Virsh(ctx, nil, "domif-setlink", m.Config.Name, tap, state); err != nil {
				// The VM may be stopping, or a card lent not added yet:
				// tried again at the next change or start.
				if ctx.Err() == nil {
					log.Printf("netvm: cable of %s: %v", card, err)
				}
				delete(given, tap)
				continue
			}
			given[tap] = plugged
		}
	}
}
