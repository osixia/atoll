package btvm

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// The sound of the audio devices of the Bluetooth VM (ARCHITECTURE.md
// 11.6.4): each connected one gets a socket of the session, where the
// session plays raw sound, the device becoming a speaker of the computer as
// a USB headset does; osixia-atoll-agent relays it to the VM without reading it.
// The islets use it with their permissions, applied on the host (10.1).

// AudioKey names the socket of the device of address: "bt-" and its
// address without colons, as the interface names the device.
func AudioKey(address string) string { return "bt-" + strings.ReplaceAll(address, ":", "") }

type audioRelay struct {
	listener net.Listener
	mu       sync.Mutex
	open     []io.Closer
	closed   bool
}

func (r *audioRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.listener.Close()
	for _, c := range r.open {
		c.Close()
	}
}

// syncAudio opens the sockets of the audio devices connected and closes
// those of the others. The caller holds m.mu.
func (m *Manager) syncAudio(s *btvmv1.Status) {
	if m.Config.AudioSockets == "" {
		return
	}
	wanted := map[string]string{}
	if !m.forbidden && (!m.loaded || m.enabled) && s != nil && s.Ready && s.Adapter {
		for _, d := range s.Devices {
			if d.Connected && strings.HasPrefix(d.Icon, "audio-") && !m.refused(d.Address, s) {
				wanted[AudioKey(d.Address)] = d.Address
			}
		}
	}
	for key, r := range m.audio {
		if _, ok := wanted[key]; !ok {
			r.close()
			delete(m.audio, key)
		}
	}
	for key, address := range wanted {
		if m.audio[key] != nil {
			continue
		}
		l, err := m.listen(key + ".play.sock")
		if err != nil {
			log.Printf("btvm: sound %s: %v", key, err)
			continue
		}
		if m.audio == nil {
			m.audio = map[string]*audioRelay{}
		}
		r := &audioRelay{listener: l}
		m.audio[key] = r
		go m.acceptAudio(address, r)
	}
}

// listen opens a socket of the session in AudioSockets.
func (m *Manager) listen(name string) (net.Listener, error) {
	dir := m.Config.AudioSockets
	path := filepath.Join(dir, name)
	// The umask of the service would close the directory to the session.
	if err := errors.Join(os.MkdirAll(dir, 0o755), os.Chmod(dir, 0o755)); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Root may change the mode of the socket only while it owns it.
	if err := errors.Join(os.Chmod(path, 0o600), os.Chown(path, m.sessionUID(), -1)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// acceptAudio relays each connection of the session to a new stream to the
// VM, which plays it on the device.
func (m *Manager) acceptAudio(address string, r *audioRelay) {
	for {
		session, err := r.listener.Accept()
		if err != nil {
			return
		}
		if err := m.fromSession(session); err != nil {
			log.Printf("btvm: sound %s: refused: %v", address, err)
			session.Close()
			continue
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			session.Close()
			return
		}
		r.open = append(r.open, session)
		r.mu.Unlock()
		// A stream to the VM, opened when sound comes and closed after a
		// silence; closing the relay closes the session, which ends it.
		open := func() (io.WriteCloser, error) {
			vm, err := m.dial(AudioPort)
			if err == nil {
				err = frame.Write(vm, &btvmv1.AudioStream{Address: address}, MaxFrame)
			}
			if err != nil {
				if vm != nil {
					vm.Close()
				}
				return nil, err
			}
			if !r.track(vm) {
				vm.Close()
				return nil, errNotRunning
			}
			return &trackedAudio{WriteCloser: vm, relay: r}, nil
		}
		go func() {
			// The session plays: the sound goes to the VM only.
			if err := relaySound(session, open, silenceAfter); err != nil {
				log.Printf("btvm: sound %s: %v", address, err)
			}
			session.Close()
			r.untrack(session)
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

// closeAudio closes every socket, when the VM stops. The caller holds m.mu.
func (m *Manager) closeAudio() {
	for key, r := range m.audio {
		r.close()
		delete(m.audio, key)
	}
}

// silenceAfter is how long the sound may be silent before the stream to the
// VM closes: an islet keeps its output open and sends silence, with which
// the speaker would never let its radio rest (ARCHITECTURE.md 11.6.4).
const silenceAfter = 5 * time.Second

// relaySound copies the sound of the session to a stream to the VM that
// open opens, closing it after silence seconds of silence, all its samples
// zero, and opening another once sound comes again: the playing in the VM
// stops meanwhile, and the speaker rests. A chunk is relayed whole.
func relaySound(session io.Reader, open func() (io.WriteCloser, error), silence time.Duration) error {
	// Bytes a second: 16-bit samples, AudioChannels channels.
	perSecond := AudioRate * AudioChannels * 2
	limit := int(silence.Seconds() * float64(perSecond))
	buf := make([]byte, 16<<10)
	var vm io.WriteCloser
	defer func() {
		if vm != nil {
			vm.Close()
		}
	}()
	silent := 0
	for {
		n, err := session.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			quiet := allZero(chunk)
			if quiet {
				silent += n
			} else {
				silent = 0
			}
			switch {
			case quiet && silent >= limit:
				if vm != nil {
					vm.Close()
					vm = nil
				}
			default:
				if vm == nil {
					if vm, err = open(); err != nil {
						return err
					}
				}
				if _, err := vm.Write(chunk); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func (r *audioRelay) track(c io.Closer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.open = append(r.open, c)
	return true
}
func (r *audioRelay) untrack(c io.Closer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, v := range r.open {
		if v == c {
			r.open = append(r.open[:i], r.open[i+1:]...)
			return
		}
	}
}

type trackedAudio struct {
	io.WriteCloser
	relay *audioRelay
}

func (w *trackedAudio) Close() error {
	err := w.WriteCloser.Close()
	w.relay.untrack(w.WriteCloser)
	return err
}
