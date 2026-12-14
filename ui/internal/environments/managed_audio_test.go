package environments

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Stand in for two active PCM transports. Use the real process shutdown
// path so a stale process cannot keep forwarding the revoked direction.
func TestManagedAudioRevocationLeavesOtherDirectionFlowing(t *testing.T) {
	for _, revokeMicrophone := range []bool{true, false} {
		mic := audioDirection{id: "test-revoke-audio", mic: true}
		speaker := audioDirection{id: "test-revoke-audio"}
		revoked, kept := mic, speaker
		if !revokeMicrophone {
			revoked, kept = speaker, mic
		}
		s := &Sound{streams: make(map[audioDirection]*audioProcess)}
		type transport struct {
			input  io.WriteCloser
			output *os.File
		}
		ends := make(map[audioDirection]transport)
		for _, direction := range []audioDirection{mic, speaker} {
			cmd := exec.Command("/usr/bin/cat")
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stdout = writer
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			writer.Close()
			p := &audioProcess{cmd: cmd, done: make(chan struct{})}
			s.streams[direction] = p
			go func() { _ = cmd.Wait(); close(p.done) }()
			t.Cleanup(func() { _ = cmd.Process.Kill(); <-p.done; in.Close(); out.Close() })
			ends[direction] = transport{in, out}
		}
		pulse := func(d audioDirection) {
			t.Helper()
			packet := []byte{1, 3, 7, 15}
			if _, err := ends[d].input.Write(packet); err != nil {
				t.Fatal(err)
			}
			ends[d].output.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, len(packet))
			if _, err := io.ReadFull(ends[d].output, buf); err != nil || !bytes.Equal(buf, packet) {
				t.Fatalf("audio: %x, %v", buf, err)
			}
		}
		pulse(mic)
		pulse(speaker)
		s.syncManagedStreams(map[audioDirection]bool{kept: true})
		if _, err := ends[revoked].input.Write([]byte{1}); err == nil {
			t.Fatal("revoked transport still accepts samples")
		}
		pulse(kept)
		s.syncManagedStreams(nil)
	}
}
