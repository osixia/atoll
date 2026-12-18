package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

func (s *deviceAccess) speakerAvailable() bool {
	_, closed := s.files.(personaldir.Closed)
	return !closed && s.files != nil && s.owns != nil && s.islets != nil && s.admitted != nil && s.admitted()
}

func (s *deviceAccess) canPlay(id string, d *managedIslet) bool {
	if !d.ready.Load() || !s.speakerAvailable() || !s.owns(id) || !d.display.allow() || s.effective().SpeakersDisabled {
		return false
	}
	enabled, chosen := s.state.IsletSpeakers[id]
	off, _ := switchOff(chosen && !enabled, chosen, s.islets()(id).Speakers)
	return !off
}

func (s *deviceAccess) setSpeaker(id string, on bool) error {
	if !managedIsletID.MatchString(id) || !s.speakerAvailable() || !s.owns(id) || s.effective().SpeakersDisabled {
		return errors.New("Le son de cet îlot est indisponible.")
	}
	if _, imposed := switchOff(false, true, s.islets()(id).Speakers); imposed {
		var p policy.Policy
		if s.given != nil {
			p = s.given()
		}
		return errors.New("Le son de cet îlot est désactivé " + policy.SetBy(p.Locked, "islets") + ".")
	}
	next := proto.Clone(s.state).(*agentv1.DeviceAccess)
	if next.IsletSpeakers == nil {
		next.IsletSpeakers = make(map[string]bool)
	}
	for key := range next.IsletSpeakers {
		if !s.owns(key) {
			delete(next.IsletSpeakers, key)
		}
	}
	next.IsletSpeakers[id] = on
	return s.save(next, nil)
}

// The domain can stop independently of a request holding deviceAccess.mu.
// Only take these locks in order, deviceAccess then speakerOutput.
type speakerOutput struct {
	mu      sync.Mutex
	stopped bool
	stream  *speakerStream
}
type speakerStream struct {
	client *net.UnixConn
	pipe   *os.File
}

func (o *speakerOutput) stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopped = true
	o.closeLocked()
}

func (o *speakerOutput) start() {
	o.mu.Lock()
	o.stopped = false
	o.mu.Unlock()
}

func (o *speakerOutput) closeStream() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked()
}

func (o *speakerOutput) closeLocked() {
	if v := o.stream; v != nil {
		v.client.Close()
		v.pipe.Close()
		o.stream = nil
	}
}

func (s *deviceAccess) listenSpeaker(id string, d *managedIslet, gid int) (*net.UnixListener, error) {
	group, err := managedIsletGroup(int(d.display.hypervisorUID))
	if err != nil {
		return nil, err
	}
	path := agentipc.ManagedSpeakerSocket(id)
	pipePath := filepath.Join(filepath.Dir(path), "speaker.pcm")
	// Retire a session-owned pipe left by an older agent. Only a fresh
	// start can create the private pipe and discard old descriptors.
	var st unix.Stat_t
	if unix.Lstat(pipePath, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFIFO && st.Uid != 0 {
		if err := os.Remove(pipePath); err != nil {
			return nil, err
		}
	}
	listener, err := listenManagedSocket(path, gid)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			client, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			uid, err := agentipc.PeerUID(client)
			if err != nil || uid != d.display.sessionUID || client.SetWriteBuffer(4096) != nil || !s.connectSpeaker(id, d, client, pipePath, 0, group) {
				client.Close()
			}
		}
	}()
	return listener, nil
}

func (s *deviceAccess) connectSpeaker(id string, d *managedIslet, client *net.UnixConn, path string, owner, group uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := &d.speaker
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopped || !s.canPlay(id, d) {
		return false
	}
	o.closeLocked()
	pipe, err := openSpeakerPipe(path, owner, group)
	if err != nil {
		return false
	}
	v := &speakerStream{client, pipe}
	o.stream = v
	if s.playing == nil {
		s.playing = make(map[string]*managedIslet)
	}
	s.playing[id] = d
	go func() {
		v.forward()
		s.mu.Lock()
		defer s.mu.Unlock()
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.stream == v {
			o.closeLocked()
		}
		if o.stream == nil && s.playing[id] == d {
			delete(s.playing, id)
		}
	}()
	return true
}

func (v *speakerStream) forward() {
	// The session only reads. Its departure also interrupts a silent pipe.
	go func() {
		var b [1]byte
		v.client.Read(b[:])
		v.client.Close()
		v.pipe.Close()
	}()
	if _, err := v.client.Write([]byte{agentipc.SpeakerReady}); err != nil {
		return
	}
	var buf [4096]byte
	for {
		n, err := v.pipe.Read(buf[:])
		if err != nil || n == 0 {
			return
		}
		if _, err = v.client.Write(buf[:n]); err != nil {
			return
		}
	}
}

func openSpeakerPipe(path string, owner, group uint32) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFIFO|0660 || st.Uid != owner || st.Gid != group {
		unix.Close(fd)
		return nil, errors.New("invalid speaker FIFO")
	}
	// Discard at most one pipe's capacity, even with a continuous writer.
	capacity, err := unix.FcntlInt(uintptr(fd), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	var buf [4096]byte
	for left := capacity; left > 0; {
		n, err := unix.Read(fd, buf[:min(left, len(buf))])
		if err == unix.EAGAIN {
			break
		}
		if err != nil || n == 0 {
			unix.Close(fd)
			return nil, errors.New("speaker unavailable")
		}
		left -= n
	}
	return os.NewFile(uintptr(fd), path), nil
}
