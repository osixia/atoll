package usbvm

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Directions of the sound of a sound card, as the sockets name them.
const (
	audioPlay   = "play"
	audioRecord = "record"
)

// syncAudio opens to the session a socket for each sound card of the VM and
// direction, where the session plays and records raw sound, the card
// becoming a speaker and a microphone of the computer (ARCHITECTURE.md
// 10.1, 11.6.1), and closes those of the cards that left. The caller holds
// m.mu.
func (m *Manager) syncAudio() {
	wanted := map[string]bool{}
	devices := m.devices
	if !m.passes().Open {
		devices = nil
	}
	for _, d := range devices {
		if d.Playback {
			wanted[d.BusId+"."+audioPlay] = true
		}
		if d.Capture {
			wanted[d.BusId+"."+audioRecord] = true
		}
	}
	for key, r := range m.audio {
		if !wanted[key] {
			r.close()
			delete(m.audio, key)
		}
	}
	for key := range wanted {
		if m.audio[key] != nil {
			continue
		}
		l, err := m.listenAt(m.Config.AudioSockets, key+".sock")
		if err != nil {
			log.Printf("usbvm: sound %s: %v", key, err)
			continue
		}
		if m.audio == nil {
			m.audio = map[string]*relay{}
		}
		r := &relay{listener: l}
		m.audio[key] = r
		go m.acceptAudio(key, r)
	}
}

// acceptAudio relays each connection of the session to a new stream to the
// VM, which plays or records on the sound card.
func (m *Manager) acceptAudio(key string, r *relay) {
	busID, direction := strings.TrimSuffix(key, "."+audioPlay), audioPlay
	if b, ok := strings.CutSuffix(key, "."+audioRecord); ok {
		busID, direction = b, audioRecord
	}
	request := &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Play{Play: &usbvmv1.AudioPlay{BusId: busID}}}
	if direction == audioRecord {
		request = &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Record{Record: &usbvmv1.AudioRecord{BusId: busID}}}
	}
	for {
		session, err := r.listener.Accept()
		if err != nil {
			return
		}
		if err := m.fromSession(session); err != nil {
			log.Printf("usbvm: sound %s: refused: %v", key, err)
			session.Close()
			continue
		}
		vm, err := m.dial(busID, proto.CloneOf(request))
		if err != nil {
			log.Printf("usbvm: sound %s: %v", key, err)
			session.Close()
			continue
		}
		if !r.track(session, vm) {
			session.Close()
			vm.Close()
			return
		}
		go func() {
			splice(session, vm, nil)
			r.untrack(session, vm)
		}()
	}
}

// fromSession checks that c comes from the account of the session.
func (m *Manager) fromSession(c net.Conn) error {
	unixConn, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if int(cred.Uid) != m.sessionUID() {
		return fmt.Errorf("account %d", cred.Uid)
	}
	return nil
}
