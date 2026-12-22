package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// fakeSys is a /sys with PCI devices and sound cards laid out as the kernel
// does: the devices under devices/, linked from bus/pci/devices and
// class/sound.
type fakeSys struct {
	t    *testing.T
	root string
}

func newFakeSys(t *testing.T) fakeSys {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"bus/pci/devices", "class/sound", "devices/pci0000:00"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return fakeSys{t, root}
}

// pci adds a PCI device of class, bound to driver unless empty.
func (s fakeSys) pci(addr, class, driver string) {
	s.t.Helper()
	dir := filepath.Join(s.root, "devices/pci0000:00", addr)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "class"), []byte(class+"\n"), 0o644); err != nil {
		s.t.Fatal(err)
	}
	if driver != "" {
		if err := os.Symlink("../../../bus/pci/drivers/"+driver, filepath.Join(dir, "driver")); err != nil {
			s.t.Fatal(err)
		}
	}
	if err := os.Symlink("../../../devices/pci0000:00/"+addr, filepath.Join(s.root, "bus/pci/devices", addr)); err != nil {
		s.t.Fatal(err)
	}
}

// card registers a sound card at rel, under devices/pci0000:00.
func (s fakeSys) card(name, rel string) {
	s.t.Helper()
	dir := filepath.Join(s.root, "devices/pci0000:00", rel, "sound", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Symlink("../../devices/pci0000:00/"+rel+"/sound/"+name, filepath.Join(s.root, "class/sound", name)); err != nil {
		s.t.Fatal(err)
	}
}

func TestSoundPendingUntilEachControllerHasItsCard(t *testing.T) {
	s := newFakeSys(t)
	s.pci("0000:00:02.0", "0x030000", "i915")
	s.pci("0000:00:1f.3", "0x040380", "sof-audio-pci-intel-tgl")
	s.pci("0000:01:00.1", "0x040300", "snd_hda_intel")
	s.card("card0", "0000:01:00.1")
	// A card of the graphics, a controller of another name.
	s.card("card1", "0000:00:02.0")
	if err := os.MkdirAll(filepath.Join(s.root, "devices/virtual/sound/seq"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../devices/virtual/sound/seq", filepath.Join(s.root, "class/sound/seq")); err != nil {
		t.Fatal(err)
	}
	pending, err := soundPending(s.root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pending, []string{"0000:00:1f.3 (sof-audio-pci-intel-tgl)"}) {
		t.Fatalf("pending %q", pending)
	}
	// The machine driver of SOF, a platform device under the controller.
	s.card("card2", "0000:00:1f.3/sof_sdw")
	if pending, err := soundPending(s.root); err != nil || len(pending) != 0 {
		t.Fatalf("pending %q, %v", pending, err)
	}
}

func TestSoundPendingIgnoresWhatMakesNoCard(t *testing.T) {
	s := newFakeSys(t)
	// Without driver, given to a VM, AVS, another multimedia device (a camera),
	// a prefix of a controller's address.
	s.pci("0000:00:1f.3", "0x040300", "")
	s.pci("0000:02:00.1", "0x040300", "vfio-pci")
	s.pci("0000:00:1f.5", "0x040100", "snd_soc_avs")
	s.pci("0000:00:05.0", "0x048000", "intel-ipu6")
	s.pci("0000:00:1f.30", "0x040100", "snd_example")
	s.card("card0", "0000:00:1f.30")
	if pending, err := soundPending(s.root); err != nil || len(pending) != 0 {
		t.Fatalf("pending %q, %v", pending, err)
	}
	// A card of 0000:00:1f.30 is not one of 0000:00:1f.3.
	s = newFakeSys(t)
	s.pci("0000:00:1f.3", "0x040300", "snd_hda_intel")
	s.pci("0000:00:1f.30", "0x040100", "snd_example")
	s.card("card0", "0000:00:1f.30")
	if pending, _ := soundPending(s.root); !slices.Equal(pending, []string{"0000:00:1f.3 (snd_hda_intel)"}) {
		t.Fatalf("pending %q", pending)
	}
}

func TestSoundPendingWithoutPCIOrCards(t *testing.T) {
	if pending, err := soundPending(t.TempDir()); err != nil || pending != nil {
		t.Fatalf("pending %q, %v", pending, err)
	}
	s := newFakeSys(t)
	s.pci("0000:00:1f.3", "0x040300", "snd_hda_intel")
	if err := os.Remove(filepath.Join(s.root, "class/sound")); err != nil {
		t.Fatal(err)
	}
	if pending, err := soundPending(s.root); err != nil || len(pending) != 1 {
		t.Fatalf("pending %q, %v", pending, err)
	}
}

func TestWaitSoundReturnsAtOnceWhenReady(t *testing.T) {
	s := newFakeSys(t)
	s.pci("0000:00:1f.3", "0x040300", "snd_hda_intel")
	s.card("card0", "0000:00:1f.3")
	waited, pending := waitSound(context.Background(), s.root, time.Hour, nil)
	if pending != nil || waited > time.Second {
		t.Fatalf("waited %v, pending %q", waited, pending)
	}
}

func TestWaitSoundChecksAgainOnEachChange(t *testing.T) {
	s := newFakeSys(t)
	s.pci("0000:00:1f.3", "0x040380", "sof-audio-pci-intel-tgl")
	changes := make(chan struct{})
	done := make(chan []string)
	go func() {
		_, pending := waitSound(context.Background(), s.root, time.Hour, changes)
		done <- pending
	}()
	changes <- struct{}{}
	s.card("card0", "0000:00:1f.3/skl_hda_dsp_generic")
	// The wait may already have seen the card on the first signal: the
	// second is sent only while it still waits.
	timeout := time.After(5 * time.Second)
	for {
		select {
		case changes <- struct{}{}:
		case pending := <-done:
			if pending != nil {
				t.Fatalf("pending %q", pending)
			}
			return
		case <-timeout:
			t.Fatal("card not seen")
		}
	}
}

func TestWaitSoundStopsAtTheLimit(t *testing.T) {
	s := newFakeSys(t)
	s.pci("0000:00:1f.3", "0x040380", "sof-audio-pci-intel-tgl")
	waited, pending := waitSound(context.Background(), s.root, 50*time.Millisecond, make(chan struct{}))
	if len(pending) != 1 || waited < 50*time.Millisecond {
		t.Fatalf("waited %v, pending %q", waited, pending)
	}
}

func TestSoundEvent(t *testing.T) {
	for msg, want := range map[string]bool{
		"add@/devices/pci0000:00/0000:00:1f.3/sof_sdw/sound/card0\x00ACTION=add\x00SUBSYSTEM=sound\x00":     true,
		"bind@/devices/pci0000:00/0000:00:1f.3\x00ACTION=bind\x00SUBSYSTEM=pci\x00DRIVER=snd_hda_intel\x00": true,
		"add@/devices/platform/x\x00ACTION=add\x00SUBSYSTEM=platform\x00X=SUBSYSTEM=sound\x00":              false,
	} {
		if soundEvent([]byte(msg)) != want {
			t.Errorf("%q: %v", msg, !want)
		}
	}
}
