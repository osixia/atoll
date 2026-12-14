package environments

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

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
	cmd  *exec.Cmd
	done chan struct{}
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
		command, err := direction.open()
		if err == nil {
			process := &audioProcess{cmd: command, done: make(chan struct{})}
			s.streams[direction] = process
			go func() {
				_ = command.Wait()
				close(process.done)
			}()
		} else if !direction.mic {
			log.Printf("sound: output of %s: %v", direction.id, err)
			outputFailed = true
		}
	}
	return outputFailed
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

func (d audioDirection) open() (*exec.Cmd, error) {
	mode, name, target, channels, flags := "--playback", "speaker.pcm", speaker.Prefix+d.id, 2, unix.O_RDONLY
	if d.mic {
		mode, name, target, channels, flags = "--record", "microphone.pcm", capture.Prefix+d.id, 1, unix.O_WRONLY
	}
	path := filepath.Join(filepath.Dir(agentipc.ManagedDisplaySocket(d.id)), name)
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFIFO|0660 || st.Uid != uint32(os.Getuid()) {
		return nil, errors.New("invalid managed audio FIFO")
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return nil, err
	}
	props := fmt.Sprintf("{ node.dont-fallback = true node.dont-move = true target.object = %q }", target)
	cmd := exec.Command("/usr/bin/pw-cat", mode, "--raw", "--target", target, "--properties", props, "--format", "s16", "--channels", strconv.Itoa(channels), "--rate", "48000", "-")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if d.mic {
		cmd.Stdout = file
	} else {
		cmd.Stdin = file
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}
