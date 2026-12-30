package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/uevent"
)

// A memory card in a reader given with the USB controllers of its IOMMU
// group (ARCHITECTURE.md 11.6.1, « Carte mémoire ») is shown on a virtual USB
// bus of this VM (dummy_hcd) as a USB drive: it is then given to an islet,
// refused, read and written as any key, by the same rules.
const (
	configFS   = "/sys/kernel/config"
	cardGadget = configFS + "/usb_gadget/card"
	// cardUDC is the only port of the virtual bus: one card at a time.
	cardUDC = "dummy_udc.0"
	// cardRetry spaces the tries of a card that could not be shown.
	cardRetry = 5 * time.Second
)

// cardReader shows the card. Its paths are moved by tests.
type cardReader struct {
	mu                 sync.Mutex
	block, gadget, dev string
	// prepared: the USB drive is described (prepare).
	prepared bool
	// shown is the card shown now, "" for none.
	shown string
}

var cards = &cardReader{block: "/sys/block", gadget: cardGadget, dev: "/dev"}

var (
	cardDisk = regexp.MustCompile(`^mmcblk[0-9]{1,3}$`)
	cardCID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// memoryCard is a card in its reader. key changes each time one is put in.
type memoryCard struct{ disk, key, serial, readOnly string }

// follow shows the card put in and hides the one taken out, for the life of
// the VM. Nothing without a card reader.
func (c *cardReader) follow() {
	events, err := uevent.Watch("block")
	if err != nil {
		log.Printf("card: events of the kernel: %v", err)
		return
	}
	for {
		var retry <-chan time.Time
		if err := c.update(); err != nil {
			log.Printf("card: %v", err)
			retry = time.After(cardRetry)
		}
		select {
		case <-events:
		case <-retry:
		}
	}
}

// update makes what is shown the card in the reader.
func (c *cardReader) update() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	card, found := c.card()
	if found && card.key == c.shown || !found && c.shown == "" {
		return nil
	}
	if err := c.hide(); err != nil || !found {
		return err
	}
	if err := c.show(card); err != nil {
		return errors.Join(err, c.hide())
	}
	c.shown = card.key
	log.Printf("card: shown as a USB drive")
	return nil
}

// card finds the first memory card: of the type SD only, never the internal
// memory of a computer (MMC), which the same controllers may drive.
func (c *cardReader) card() (memoryCard, bool) {
	disks, _ := filepath.Glob(filepath.Join(c.block, "mmcblk*"))
	for _, disk := range disks {
		name := filepath.Base(disk)
		attribute := func(path string) string {
			b, _ := os.ReadFile(filepath.Join(disk, path))
			return strings.TrimSpace(string(b))
		}
		if !cardDisk.MatchString(name) || attribute("device/type") != "SD" {
			continue
		}
		size, sequence := attribute("size"), attribute("diskseq")
		if size == "" || size == "0" || sequence == "" {
			continue
		}
		card := memoryCard{disk: name, key: name + " " + sequence, readOnly: "1"}
		if attribute("ro") == "0" {
			card.readOnly = "0"
		}
		if cid := attribute("device/cid"); cardCID.MatchString(cid) {
			card.serial = strings.ToUpper(cid)
		}
		return card, true
	}
	return memoryCard{}, false
}

func (c *cardReader) lun(name string) string {
	return filepath.Join(c.gadget, "functions/mass_storage.0/lun.0", name)
}

// prepare describes the USB drive, once.
func (c *cardReader) prepare() error {
	if c.prepared {
		return nil
	}
	if c.gadget == cardGadget {
		if err := unix.Mount("configfs", configFS, "configfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil && !errors.Is(err, unix.EBUSY) {
			return err
		}
	}
	err := errors.Join(
		os.MkdirAll(filepath.Join(c.gadget, "strings/0x409"), 0o755),
		os.MkdirAll(filepath.Join(c.gadget, "configs/c.1"), 0o755),
		os.MkdirAll(filepath.Join(c.gadget, "functions/mass_storage.0"), 0o755),
	)
	if err != nil {
		return err
	}
	// The identifiers the kernel gives its own composite devices.
	for path, value := range map[string]string{
		filepath.Join(c.gadget, "idVendor"):              "0x1d6b",
		filepath.Join(c.gadget, "idProduct"):             "0x0104",
		filepath.Join(c.gadget, "strings/0x409/product"): "Carte mémoire",
		c.lun("removable"):                               "1",
		c.lun("inquiry_string"):                          "Carte   SD",
	} {
		if err := put(path, value); err != nil {
			return err
		}
	}
	link := filepath.Join(c.gadget, "configs/c.1/mass_storage.0")
	if err := os.Symlink(filepath.Join(c.gadget, "functions/mass_storage.0"), link); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	c.prepared = true
	return nil
}

// show plugs the USB drive in with card. The caller holds mu.
func (c *cardReader) show(card memoryCard) error {
	if err := c.prepare(); err != nil {
		return err
	}
	for _, w := range [][2]string{
		{filepath.Join(c.gadget, "strings/0x409/serialnumber"), card.serial},
		// Before the file, which it opens for writing or not.
		{c.lun("ro"), card.readOnly},
		{c.lun("file"), filepath.Join(c.dev, card.disk)},
		{filepath.Join(c.gadget, "UDC"), cardUDC},
	} {
		if err := put(w[0], w[1]); err != nil {
			return err
		}
	}
	return nil
}

// hide unplugs the USB drive, from an islet that holds it too, then lets the
// card go: kept open, its reader could show no other. The caller holds mu.
func (c *cardReader) hide() error {
	if !c.prepared {
		return nil
	}
	if b, _ := os.ReadFile(filepath.Join(c.gadget, "UDC")); strings.TrimSpace(string(b)) != "" {
		if err := put(filepath.Join(c.gadget, "UDC"), ""); err != nil {
			return err
		}
	}
	if err := put(c.lun("forced_eject"), "1"); err != nil {
		return err
	}
	c.shown = ""
	return nil
}

// back puts the card in the USB drive again when the islet that held it
// ejected it: a key starts again there (wakeDisks), the virtual one has let
// its card go.
func (c *cardReader) back() {
	c.mu.Lock()
	defer c.mu.Unlock()
	card, found := c.card()
	if !found || card.key != c.shown {
		return
	}
	if b, err := os.ReadFile(c.lun("file")); err != nil || strings.TrimSpace(string(b)) != "" {
		return
	}
	if err := put(c.lun("file"), filepath.Join(c.dev, card.disk)); err != nil {
		log.Printf("card: back: %v", err)
	}
}

// isCard tells whether the USB device busID is the drive that shows the card.
func isCard(busID string) bool {
	real, err := filepath.EvalSymlinks(filepath.Join(usbDevices, busID))
	return err == nil && strings.Contains(real, "/dummy_hcd.")
}

// put writes value to a file of configfs, which exists: an empty one is a
// line alone, configfs being told nothing of an empty write.
func put(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	return errors.Join(err, f.Close())
}
