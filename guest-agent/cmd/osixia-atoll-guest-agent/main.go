// Command osixia-atoll-guest-agent is the Osixia Atoll service of a guest session: it keeps the
// guest agent channel open with the host. It shows no icon: the Osixia Atoll bar of the
// host shows the states and opens the host interface (ARCHITECTURE.md 10.7). It
// keeps the guest audio at full volume, offers the files the person sends to
// another islet and stores the ones received (ARCHITECTURE.md 11.7); the
// session lock comes next.
//
// "osixia-atoll-guest-agent send PATH…" is the command of the file managers: it gives the
// chosen paths to the running service and ends.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	"github.com/osixia/atoll/guest-agent/internal/desktop"
	"github.com/osixia/atoll/guest-agent/internal/link"
	"github.com/osixia/atoll/guest-agent/internal/screens"
	"github.com/osixia/atoll/guest-agent/internal/transfer"
	"github.com/osixia/atoll/guest-agent/internal/updater"
	"github.com/osixia/atoll/guest-agent/internal/volume"
)

func main() {
	if sharingHelper(os.Args[1:]) {
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "can-send" {
		if transfer.SendAvailable() {
			os.Exit(0)
		}
		os.Exit(1)
	}
	if updater.Command(os.Args[1:]) {
		return
	}
	if openWebURLHelper(os.Args[1:]) {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "send" {
		os.Exit(send(os.Args[2:]))
	}
	device := flag.String("device", link.DefaultDevice, "virtio-serial port of the guest agent channel")
	listen := flag.String("listen", "", "development only: emulate the QEMU channel socket at this path, outside a VM")
	filesDevice := flag.String("files-device", transfer.DefaultDevice, "virtio-serial port of the files")
	filesListen := flag.String("files-listen", "", "development only: emulate the QEMU socket of the files port at this path")
	inbox := flag.String("inbox", "", "folder of the received files, one folder per source islet inside (default: "+transfer.InboxFolder+" in the downloads folder)")
	keepVolume := flag.Bool("volume", true, "keep the guest audio at full volume and unmuted")
	extend := flag.Int("extend-screens", 0, "Windows, started by the service in the open session: turn on this number of screens, then end")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	if *extend != 0 {
		if *extend < 2 || *extend > 16 {
			log.Fatal("--extend-screens: from 2 to 16")
		}
		if err := screens.Extend(*extend); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	open := link.Device(*device)
	if *listen != "" {
		var closeListener func()
		var err error
		open, closeListener, err = link.Listen(*listen)
		if err != nil {
			log.Fatal(err)
		}
		defer closeListener()
	}
	openFiles := func(ctx context.Context) (transfer.Port, error) { return link.Device(*filesDevice)(ctx) }
	if *filesListen != "" {
		openListen, closeListener, err := link.Listen(*filesListen)
		if err != nil {
			log.Fatal(err)
		}
		defer closeListener()
		openFiles = func(ctx context.Context) (transfer.Port, error) { return openListen(ctx) }
	}
	inboxOf := transfer.SessionInbox()
	if *inbox != "" {
		inboxOf = nil
	} else if inboxOf == nil {
		// Without one, nothing is received: the port fails to store, and
		// the send is reported as not sent.
		if dir, err := transfer.DefaultInbox(); err == nil {
			*inbox = dir
		} else {
			log.Printf("received files: %v", err)
		}
	}
	if *keepVolume {
		go func() {
			if err := volume.Pin(ctx); err != nil {
				if ctx.Err() == nil {
					log.Printf("guest volume: %v", err)
				}
				return
			}
			log.Print("guest volume: set")
		}()
	}
	wanted := make(chan int, 1)
	go screens.Keep(ctx, wanted)
	capability := (&updater.Store{Base: updater.DefaultBase}).Capability()
	startupHash, _ := updater.ExecutableHash()
	session := &link.Session{Open: open, Update: capability}
	// The send command tells this failure apart, to say it in the islet.
	offer := func(o *guestagentv1.SendOffer) error {
		err := session.Offer(o)
		if errors.Is(err, link.ErrUnavailable) {
			return transfer.ErrUnavailable
		}
		return err
	}
	sends := &transfer.Manager{Open: openFiles, Offer: offer, Receiver: &transfer.Receiver{Dir: *inbox, Session: inboxOf}}
	sends.OnUpdated = cancel
	idle := make(chan struct{}, 1)
	sends.OnIdle = func() {
		select {
		case idle <- struct{}{}:
		default:
		}
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-idle:
				_ = session.AnnounceUpdate()
			}
		}
	}()
	session.OnConnected = func(connected bool) {
		if connected {
			log.Print("host connected")
			go func() {
				health, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				if capability != nil && updater.Healthy(health, startupHash) == nil {
					if confirmed := (&updater.Store{Base: updater.DefaultBase}).Capability(); confirmed != nil && bytes.Equal(confirmed.Sha256, startupHash) {
						session.SetUpdate(confirmed)
					}
					_ = session.AnnounceUpdate()
					updater.NotifyHealthy()
				}
			}()
		} else {
			sends.Disconnected()
			log.Print("host unavailable")
		}
	}
	session.OnScreens = func(count int) {
		// Only the last one counts.
		select {
		case <-wanted:
		default:
		}
		wanted <- count
	}
	session.OnSharing = func(available bool) {
		sends.SetSharing(available)
		if err := desktop.SetSharing(available); err != nil {
			log.Printf("sharing menu: %v", err)
		}
	}
	// The keyboard and the time zone of the computer, applied one at a
	// time, the last ones received only: gsettings and the system part may
	// take a moment, never in the reading of the host.
	keyboards := make(chan [3]string, 1)
	session.OnRegional = func(layout, variant, zone string) {
		select {
		case <-keyboards:
		default:
		}
		keyboards <- [3]string{layout, variant, zone}
	}
	// The time of the computer, the last one received only: the clock of
	// the islet stopped with a pause. The message waited meanwhile is a
	// moment late: the time is taken again from it.
	type clock struct {
		unixMillis int64
		received   time.Time
	}
	clocks := make(chan clock, 1)
	session.OnClock = func(unixMillis int64) {
		select {
		case <-clocks:
		default:
		}
		clocks <- clock{unixMillis, time.Now()}
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case c := <-clocks:
				// The time passed since the message arrived counts, on the
				// monotonic clock of this service.
				now := c.unixMillis + time.Since(c.received).Milliseconds()
				clockCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if err := updater.SetTime(clockCtx, now); err != nil {
					log.Printf("time: %v", err)
				}
				cancel()
			}
		}
	}()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case k := <-keyboards:
				if err := desktop.SetKeyboard(k[0], k[1]); err != nil {
					log.Printf("keyboard: %v", err)
				}
				if k[2] != "" {
					zoneCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					if err := updater.SetTimeZone(zoneCtx, k[2]); err != nil {
						log.Printf("time zone: %v", err)
					}
					cancel()
				}
			}
		}
	}()
	session.OnSendClosed = sends.Closed
	session.OnFilesOpen = func() { sends.FilesOpen(ctx) }
	if socket, err := transfer.SocketPath(); err == nil {
		go func() {
			if err := sends.Listen(ctx, socket); err != nil {
				log.Printf("send requests: %v", err)
			}
		}()
	}
	session.Run(ctx)
}
