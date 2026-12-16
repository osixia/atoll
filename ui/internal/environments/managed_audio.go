package environments

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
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
			direction.discardQueued()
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
		direction.discardQueued()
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

// Drop samples queued under the previous permission before linking a new
// stream. Bound the read even when a guest continuously writes to its sink.
func (d audioDirection) discardQueued() {
	name := "speaker.pcm"
	if d.mic {
		name = "microphone.pcm"
	}
	path := filepath.Join(filepath.Dir(agentipc.ManagedDisplaySocket(d.id)), name)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode != unix.S_IFIFO|0660 || stat.Uid != uint32(os.Getuid()) {
		return
	}
	capacity, err := unix.FcntlInt(uintptr(fd), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		return
	}
	var buffer [4096]byte
	for remaining := capacity; remaining > 0; {
		n, err := unix.Read(fd, buffer[:min(len(buffer), remaining)])
		if err != nil || n == 0 {
			return
		}
		remaining -= n
	}
}

// micRate is the bytes per second of the microphone of an islet: 48 kHz,
// one channel of 16 bits.
const micRate = 48000 * 2

// open starts the relay of d: pw-cat in the session, and between it and the
// pipe of the islet a copy that notes in u whether sound passes, without
// keeping any. The copy stops with pw-cat, and pw-cat with the pipe.
func (d audioDirection) open(u *usage) (*audioProcess, error) {
	mode, name, target, channels, flags := "--playback", "speaker.pcm", speaker.Prefix+d.id, 2, unix.O_RDONLY
	if d.mic {
		mode, name, target, channels, flags = "--record", "microphone.pcm", capture.Prefix+d.id, 1, unix.O_WRONLY
	}
	path := filepath.Join(filepath.Dir(agentipc.ManagedDisplaySocket(d.id)), name)
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// Non-blocking, the pipe goes through the poller of Go: closing it ends
	// a copy waiting on a silent islet.
	pipe := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		pipe.Close()
		return nil, err
	}
	if st.Mode != unix.S_IFIFO|0660 || st.Uid != uint32(os.Getuid()) {
		pipe.Close()
		return nil, errors.New("invalid managed audio FIFO")
	}
	capacity, err := unix.FcntlInt(uintptr(fd), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		pipe.Close()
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

// relayMicrophone copies the microphone from pw-cat into the pipe of the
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
