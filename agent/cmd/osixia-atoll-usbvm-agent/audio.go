package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"

	"github.com/osixia/atoll/agent/internal/usbdev"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vminit"
)

// aplay plays and records the raw sound osixia-atoll-agent relays (alsa-utils,
// scripts/build-usbvm.sh); arecord is aplay under another name.
const (
	aplay   = "/usr/bin/aplay"
	arecord = "/usr/bin/arecord"
)

// sound is the playing or the recording of a sound card: stop ends it, and
// done closes once its tool has let the card go.
type sound struct {
	stop func()
	done chan struct{}
}

// sounds holds the playing and the recording of each sound card: a new
// stream for one ends the former.
var sounds = struct {
	sync.Mutex
	by map[string]*sound
}{by: map[string]*sound{}}

// serveAudio plays on the sound card of the device busID the raw sound of
// stream, or sends on stream the sound of its microphone, until either
// ends. The tool runs without privilege, owning the nodes of its card only.
func serveAudio(stream *os.File, busID string, play bool) error {
	if !usbvm.ValidBusID(busID) {
		return errors.New("bus identifier")
	}
	// Lent to the computer, its sound card is no longer the VM's.
	if isLent(busID) {
		return errors.New("lent to the computer")
	}
	direction, tool, channels := "p", aplay, usbvm.AudioPlayChannels
	if !play {
		direction, tool, channels = "c", arecord, usbvm.AudioRecordChannels
	}
	pcms := usbdev.PCMs("/sys/bus/usb/devices", busID, direction)
	if len(pcms) == 0 {
		return errors.New("no sound card")
	}
	var card, device int
	if _, err := fmt.Sscanf(pcms[0], "pcmC%dD%d", &card, &device); err != nil {
		return err
	}
	key := busID + direction
	sounds.Lock()
	former := sounds.by[key]
	sounds.Unlock()
	if former != nil {
		former.stop()
		<-former.done
	}
	for _, node := range []string{"/dev/snd/" + pcms[0], fmt.Sprintf("/dev/snd/controlC%d", card)} {
		if err := os.Chown(node, redirectUID, redirectUID); err != nil {
			return err
		}
		defer os.Chown(node, 0, 0)
	}
	cmd := exec.Command(tool, "-q", "-t", "raw", "-f", "S16_LE", "-r", strconv.Itoa(usbvm.AudioRate),
		"-c", strconv.Itoa(channels), "-D", fmt.Sprintf("plughw:%d,%d", card, device), "-")
	cmd.Stderr = vminit.Console()
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: redirectUID, Gid: redirectUID, NoSetGroups: true}}
	var in io.WriteCloser
	var out io.ReadCloser
	var err error
	if play {
		in, err = cmd.StdinPipe()
	} else {
		out, err = cmd.StdoutPipe()
	}
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	current := &sound{done: make(chan struct{})}
	current.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		stream.Close()
	})
	sounds.Lock()
	sounds.by[key] = current
	sounds.Unlock()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
		current.stop()
	}()
	log.Printf("audio %s: %s", busID, map[bool]string{true: "playing", false: "recording"}[play])
	if play {
		_, _ = io.Copy(in, stream)
		in.Close()
	} else {
		_, _ = io.Copy(stream, out)
	}
	current.stop()
	<-exited
	close(current.done)
	sounds.Lock()
	if sounds.by[key] == current {
		delete(sounds.by, key)
	}
	sounds.Unlock()
	log.Printf("audio %s: ended", busID)
	return nil
}
