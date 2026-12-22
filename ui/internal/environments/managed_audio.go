package environments

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/capture"
	"github.com/osixia/atoll/ui/internal/speaker"
	"golang.org/x/sys/unix"
)

type audioDirection struct {
	id  string
	mic bool
}

type audioProcess struct {
	cmd   *exec.Cmd
	done  chan struct{}
	usage *usage
}

func (s *Sound) syncManagedStreams(wanted map[audioDirection]bool) (outputFailed bool) {
	for direction, command := range s.streams {
		if !wanted[direction] {
			_ = command.cmd.Process.Kill()
			<-command.done
			delete(s.streams, direction)
		}
	}
	if s.streams == nil {
		s.streams = make(map[audioDirection]*audioProcess)
	}
	for direction := range wanted {
		if old := s.streams[direction]; old != nil {
			select {
			case <-old.done:
				delete(s.streams, direction)
			default:
				continue
			}
		}
		process, err := direction.open(&usage{changed: s.usageChanged})
		if err == nil {
			s.streams[direction] = process
		} else if !direction.mic {
			log.Printf("sound: output of %s: %v", direction.id, err)
			outputFailed = true
		}
	}
	return outputFailed
}

// Used tells whether the islet id plays sound on the speakers and takes the
// microphone now, as its relays see it (ARCHITECTURE.md 10.7).
func (s *Sound) Used(id string) (speakers, microphone bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.streams[audioDirection{id: id}]; p != nil {
		speakers = p.usage.used()
	}
	if p := s.streams[audioDirection{id: id, mic: true}]; p != nil {
		microphone = p.usage.used()
	}
	return speakers, microphone
}

// usageChanged tells UsageChanged, off the caller: a relay may turn its mark
// off while Sound holds its lock.
func (s *Sound) usageChanged() {
	if s.UsageChanged != nil {
		go s.UsageChanged()
	}
}

// micRate is the bytes per second of the microphone of an islet: 48 kHz,
// one channel of 16 bits.
const micRate = 48000 * 2

// relayStart bounds the wait for the relay osixia-atoll-agent starts for a
// direction (ARCHITECTURE.md 10.1).
const relayStart = 3 * time.Second

// stream connects d to the relay osixia-atoll-agent starts for it, if it
// allows it: the agent itself, by its socket, then the relay, by its ready
// byte. For the microphone, it also gives how much may wait between this
// process and the islet: the connection, then the pipe of the islet.
func (d audioDirection) stream() (io.ReadWriteCloser, int, error) {
	path, want := agentipc.ManagedSpeakerSocket(d.id), agentipc.SpeakerReady
	if d.mic {
		path, want = agentipc.ManagedMicrophoneSocket(d.id), agentipc.MicrophoneReady
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return nil, 0, err
	}
	unixConn := conn.(*net.UnixConn)
	uid, err := agentipc.PeerUID(unixConn)
	// A few tens of milliseconds of the microphone wait here, never more.
	if err == nil && uid == 0 && (!d.mic || unixConn.SetWriteBuffer(4096) == nil) && conn.SetReadDeadline(time.Now().Add(relayStart)) == nil {
		var ready [1]byte
		if _, err = io.ReadFull(conn, ready[:]); err == nil && ready[0] == want && conn.SetReadDeadline(time.Time{}) == nil {
			if !d.mic {
				return conn, 0, nil
			}
			if raw, err := unixConn.SyscallConn(); err == nil {
				buffered := 0
				_ = raw.Control(func(fd uintptr) {
					buffered, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
				})
				return conn, buffered + isletPipeSize, nil
			}
		}
	}
	conn.Close()
	return nil, 0, errors.New("sound relay unavailable")
}

// isletPipeSize is what the pipe of the microphone of an islet holds, as
// Linux makes it.
const isletPipeSize = 64 << 10

// open starts the side of d in the session: pw-cat, and between it and the
// relay of the islet a copy that notes in u whether sound passes, without
// keeping any. The copy stops with pw-cat, and pw-cat with the relay.
func (d audioDirection) open(u *usage) (*audioProcess, error) {
	mode, target, channels := "--playback", speaker.Prefix+d.id, 2
	if d.mic {
		mode, target, channels = "--record", capture.Prefix+d.id, 1
	}
	pipe, capacity, err := d.stream()
	if err != nil {
		return nil, err
	}
	local, remote, err := os.Pipe()
	if err != nil {
		pipe.Close()
		return nil, err
	}
	if d.mic {
		local, remote = remote, local // pw-cat writes, the copy reads
	}
	props := fmt.Sprintf("{ node.dont-fallback = true node.dont-move = true target.object = %q }", target)
	cmd := exec.Command("/usr/bin/pw-cat", mode, "--raw", "--target", target, "--properties", props, "--format", "s16", "--channels", strconv.Itoa(channels), "--rate", "48000", "-")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if d.mic {
		cmd.Stdout = local
	} else {
		cmd.Stdin = local
	}
	err = cmd.Start()
	local.Close()
	if err != nil {
		remote.Close()
		pipe.Close()
		return nil, err
	}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		defer remote.Close()
		if d.mic {
			relayMicrophone(remote, pipe, newDrain(capacity, micRate), u)
		} else {
			relaySpeakers(pipe, remote, u)
		}
	}()
	process := &audioProcess{cmd: cmd, done: make(chan struct{}), usage: u}
	go func() {
		_ = cmd.Wait()
		pipe.Close()
		<-copied
		u.stop()
		close(process.done)
	}()
	return process, nil
}

// relaySpeakers copies the sound of the islet to pw-cat, marking u while it
// is more than silence.
func relaySpeakers(from io.Reader, to io.Writer, u *usage) {
	var buffer [4096]byte
	var marked time.Time
	for {
		n, err := from.Read(buffer[:])
		if n > 0 {
			// One look a second is enough to keep the mark on.
			if now := time.Now(); now.Sub(marked) >= time.Second && audible(buffer[:n]) {
				marked = now
				u.mark(now)
			}
			if _, err := to.Write(buffer[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// relayMicrophone copies the microphone from pw-cat to the relay of the
// islet, marking u while the islet takes it.
func relayMicrophone(from io.Reader, to io.Writer, d *drain, u *usage) {
	var buffer [4096]byte
	for {
		n, err := from.Read(buffer[:])
		if n > 0 {
			if _, err := to.Write(buffer[:n]); err != nil {
				return
			}
			if now := time.Now(); d.wrote(n, now) {
				u.mark(now)
			}
		}
		if err != nil {
			return
		}
	}
}
