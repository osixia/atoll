package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/frame"
)

// aplay plays the raw sound osixia-atoll-agent brings on an audio device, through
// bluealsa, which encodes it for the radio (scripts/build-btvm.sh).
const aplay = "/usr/bin/aplay"

// The first frame of a stream comes at once.
const openWait = 5 * time.Second

// playing holds the playing of each device: a new stream ends the former.
var playing = struct {
	sync.Mutex
	by map[string]*exec.Cmd
}{by: map[string]*exec.Cmd{}}

// serveAudio takes, on btvm.AudioPort, the streams of the sound osixia-atoll-agent
// brings, from the host only, and plays each on its device.
func serveAudio(b *blue) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("audio: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: btvm.AudioPort}); err != nil {
		log.Fatalf("audio: %v", err)
	}
	if err := unix.Listen(fd, 4); err != nil {
		log.Fatalf("audio: %v", err)
	}
	for {
		nfd, peer, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			log.Printf("audio: %v", err)
			continue
		}
		if vm, ok := peer.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
			unix.Close(nfd)
			continue
		}
		go func() {
			stream := os.NewFile(uintptr(nfd), "audio")
			defer stream.Close()
			if err := play(b, stream); err != nil {
				log.Printf("audio: %v", err)
			}
		}()
	}
}

// play plays the stream on the device it names, until either ends.
func play(b *blue, stream *os.File) error {
	_ = unix.SetsockoptTimeval(int(stream.Fd()), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: int64(openWait / time.Second)})
	var open btvmv1.AudioStream
	if err := frame.Read(stream, &open, 1024, nil); err != nil {
		return err
	}
	_ = unix.SetsockoptTimeval(int(stream.Fd()), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{})
	address := open.Address
	if !addressPattern.MatchString(address) {
		return fmt.Errorf("address")
	}
	if _, _, err := b.device(address); err != nil {
		return fmt.Errorf("%s: unknown device", address)
	}
	// plug converts the rate and the format to those of the codec the
	// device chose.
	cmd := exec.Command(aplay, "-v", "-t", "raw", "-f", "S16_LE", "-r", strconv.Itoa(btvm.AudioRate), "-c", strconv.Itoa(btvm.AudioChannels),
		"-B", strconv.Itoa(aplayBuffer), "-D", "plug:'bluealsa:DEV="+address+",PROFILE=a2dp'")
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	reader, writer, err := playbackPipe()
	if err != nil {
		return err
	}
	cmd.Stdin = reader
	playing.Lock()
	if former := playing.by[address]; former != nil && former.Process != nil {
		_ = former.Process.Kill()
	}
	err = cmd.Start()
	reader.Close()
	if err != nil {
		playing.Unlock()
		writer.Close()
		return err
	}
	playing.by[address] = cmd
	playing.Unlock()
	counted := &counter{r: stream}
	go counted.report(address)
	go func() {
		if dropped := feed(counted, writer, keptChunks); dropped > 0 {
			log.Printf("audio: %s: %d ms of sound late, dropped", address, dropped*10)
		}
	}()
	log.Printf("audio: playing on %s", address)
	err = cmd.Wait()
	counted.done.Store(true)
	playing.Lock()
	if playing.by[address] == cmd {
		delete(playing.by, address)
	}
	playing.Unlock()
	log.Printf("audio: %s stopped", address)
	return err
}

// Five 10 ms chunks accommodate a burst of 2048 frames at 48 kHz even
// before the writer runs. Any further backlog, e.g. while the speaker
// wakes up, would delay the whole stream once playback resumes.
const (
	chunkBytes  = btvm.AudioRate / 100 * btvm.AudioChannels * 2
	keptChunks  = 5
	aplayBuffer = 80000 // µs requested with aplay -B
)

// Once in the pipe, old sound can no longer be dropped by feed. Request
// room for two chunks (rounded up to a page) before starting aplay.
func playbackPipe() (*os.File, *os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	if _, err := unix.FcntlInt(r.Fd(), unix.F_SETPIPE_SZ, 2*chunkBytes); err != nil {
		log.Printf("audio: keeping default playback pipe size: %v", err)
	}
	return r, w, nil
}

// feed copies src to dst, closed at the end, in chunks of chunkBytes,
// reading src as it comes whatever dst takes: when kept chunks wait for
// dst, the oldest is dropped. It returns how many were.
func feed(src io.Reader, dst io.WriteCloser, kept int) int64 {
	chunks := make(chan []byte, kept)
	var dropped int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer dst.Close()
		failed := false
		for c := range chunks {
			// After a failure the chunks are still taken, src still read
			// until it ends.
			if !failed {
				_, err := dst.Write(c)
				failed = err != nil
			}
		}
	}()
	for {
		c := make([]byte, chunkBytes)
		n, err := io.ReadFull(src, c)
		// Whole frames only: 16-bit samples, AudioChannels channels.
		if n -= n % (btvm.AudioChannels * 2); n > 0 {
			select {
			case chunks <- c[:n]:
			default:
				select {
				case <-chunks:
					dropped++
				default:
				}
				chunks <- c[:n]
			}
		}
		if err != nil {
			break
		}
	}
	close(chunks)
	<-done
	return dropped
}

// counter counts the sound received and tells the console when real sound
// starts or stops reaching the VM, for the whole stream (essai du
// 14 novembre 2026: a speaker silent while its sound arrived).
type counter struct {
	r       io.Reader
	n       atomic.Int64
	silence atomic.Int64
	done    atomic.Bool
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	zero := 0
	for _, x := range b[:n] {
		if x == 0 {
			zero++
		}
	}
	c.silence.Add(int64(zero))
	return n, err
}

func (c *counter) report(address string) {
	sound := false
	var n, zero int64
	for !c.done.Load() {
		time.Sleep(10 * time.Second)
		dn, dz := c.n.Load()-n, c.silence.Load()-zero
		n, zero = n+dn, zero+dz
		now := dn > dz
		if now != sound {
			sound = now
			log.Printf("audio: %s: %s (%d bytes in 10 s, %d of them zero)", address, map[bool]string{true: "sound arriving", false: "silence"}[now], dn, dz)
		}
	}
}
