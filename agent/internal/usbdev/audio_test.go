package usbdev

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func audioFixture(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	for _, name := range []string{"pcmC1D2p", "pcmC1D0c", "pcmC1D0p", "controlC1"} {
		if err := os.MkdirAll(filepath.Join(dir, "1-1:1.0", "sound", "card1", name), 0o755); err != nil {
			tb.Fatal(err)
		}
	}
	return dir
}

func TestAudioPCMsStayFreshAndKeepBothDirections(t *testing.T) {
	dir := audioFixture(t)
	play, capture := AudioPCMs(dir, "1-1")
	if !slices.Equal(play, PCMs(dir, "1-1", "p")) || !slices.Equal(capture, PCMs(dir, "1-1", "c")) || len(play) != 2 || len(capture) != 1 {
		t.Fatalf("audio devices: play=%v capture=%v", play, capture)
	}
	if err := os.RemoveAll(filepath.Join(dir, "1-1:1.0")); err != nil {
		t.Fatal(err)
	}
	play, capture = AudioPCMs(dir, "1-1")
	if len(play) != 0 || len(capture) != 0 {
		t.Fatal("removed audio device survived the scan")
	}
}

func TestVendorSpecificAudioStillDetected(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus", "usb", "devices")
	write(t, filepath.Join(dir, "1-1", "idVendor"), "1234")
	write(t, filepath.Join(dir, "1-1:1.0", "bInterfaceClass"), "ff")
	write(t, filepath.Join(dir, "1-1:1.0", "sound", "card1", "pcmC1D0c", "dev"), "116:4")
	devices, err := Scan(sys)
	if err != nil || len(devices) != 1 || !devices[0].Capture {
		t.Fatalf("vendor-specific microphone lost: %v, %v", devices, err)
	}
}

func BenchmarkAudioPCMs(b *testing.B) {
	dir := audioFixture(b)
	b.Run("separate", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if len(PCMs(dir, "1-1", "p")) != 2 || len(PCMs(dir, "1-1", "c")) != 1 {
				b.Fatal("missing audio devices")
			}
		}
	})
	b.Run("shared", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p, c := AudioPCMs(dir, "1-1")
			if len(p) != 2 || len(c) != 1 {
				b.Fatal("missing audio devices")
			}
		}
	})
}
