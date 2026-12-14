package main

import (
	"log"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Whether the network of an Ethernet card asks it to sign in (802.1X): a
// switch that protects its ports sends requests (EAPOL, EAP Request) to
// each card plugged in, regularly, until it signs in. osixia-atoll-agent then asks
// the person for an account rather than for a fixed address (ARCHITECTURE.md
// 11.6.3). What the network sends is not trusted: only the first bytes of
// a frame are looked at, and it only chooses a question; the reading of a
// card pauses after each request, so that a flood of frames costs little.

const (
	ethPAE = 0x888e
	// eapolFor is how long a request counts, switches sending one every 30 s
	// or so.
	eapolFor = 90 * time.Second
	// eapolPause bounds the frames read on a card.
	eapolPause = 2 * time.Second
	// eapolPoll is how often a reading looks whether it must stop.
	eapolPoll = 5 * time.Second
)

// The group address 802.1X uses toward the card (« nearest non-TPMR
// bridge »), which a card only receives once it joins it.
var paeGroup = [8]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x03}

// eapolWatch reads the requests on each Ethernet card, by interface name.
type eapolWatch struct {
	mu sync.Mutex
	// cards being read, with their stop, and when each last got a request,
	// by MAC address.
	cards map[string]chan struct{}
	seen  map[string]time.Time
}

// follow reads the cards of ifaces, interface name to MAC address, and
// stops reading those gone.
func (w *eapolWatch) follow(ifaces map[string]string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cards == nil {
		w.cards, w.seen = map[string]chan struct{}{}, map[string]time.Time{}
	}
	for name, stop := range w.cards {
		if _, ok := ifaces[name]; !ok {
			close(stop)
			delete(w.cards, name)
		}
	}
	for name, mac := range ifaces {
		if _, ok := w.cards[name]; ok {
			continue
		}
		stop := make(chan struct{})
		w.cards[name] = stop
		go w.read(name, mac, stop)
	}
}

// asked tells whether the card mac got a request lately.
func (w *eapolWatch) asked(mac string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.seen[mac]
	return ok && now.Sub(t) < eapolFor
}

// read reads the requests of the card name until stop.
func (w *eapolWatch) read(name, mac string, stop chan struct{}) {
	fd, err := open(name)
	if err != nil {
		log.Printf("802.1X %s: %v", name, err)
		return
	}
	defer unix.Close(fd)
	buf := make([]byte, 64)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			log.Printf("802.1X %s: %v", name, err)
			return
		}
		// EAPOL version, type 0 (EAP packet), length; EAP code 1 (Request).
		if n < 5 || buf[1] != 0 || buf[4] != 1 {
			continue
		}
		w.mu.Lock()
		w.seen[mac] = time.Now()
		w.mu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(eapolPause):
		}
	}
}

// open opens a socket reading the 802.1X frames of the card name alone.
func open(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return -1, err
	}
	protocol := int(htons(ethPAE))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return -1, err
	}
	timeout := unix.NsecToTimeval(eapolPoll.Nanoseconds())
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethPAE), Ifindex: iface.Index})
	}
	if err == nil {
		err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
			&unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_MULTICAST, Alen: 6, Address: paeGroup})
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
