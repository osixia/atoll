package main

import (
	"context"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/uevent"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// While the response of the enrollment by a key is awaited, a key plugged
// in is read at once, without the start window asking: its arrival is told
// by the inventory the USB VM sends (usbvm.Manager.StorageKeys), or, while
// the computer holds the USB, by the events of its kernel for its disks;
// nothing is polled. A key carries anything: without a response, nothing
// is said (enrollmentKeys.read, auto); a response refused or a reading
// that failed is said as when the window asks. One reading at a time,
// under the locks of the window's actions; a key taken out while it is
// read is a failure, and the next key is read in turn.

// keyArrivalTries are the pauses before each reading of a key just
// plugged in: its partitions come a second or more after the device, then
// its files. The readings stop once a response is found on the keys, the
// key is gone, or the response no longer awaited. The keys already there
// when the wait begins are not read: the key of the organization, just
// written on, may carry the responses of other computers.
var keyArrivalTries = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// keyFollow follows the keys plugged in for the enrollment.
type keyFollow struct {
	// over: the enrollment ended, or the computer is no longer new; the
	// following stops.
	over func() bool
	// awaiting: the response is awaited (ENROLLMENT_STEP_RESPONSE).
	awaiting func() bool
	// present names the keys plugged in, each name new at each plug, and
	// gives a channel told at their next change.
	present func() ([]string, <-chan struct{})
	// changed is closed at the next change of the agent's state, a step of
	// the enrollment or the side that holds the USB.
	changed func() <-chan struct{}
	// read reads the keys once; found: a response was on them.
	read  func() bool
	tries []time.Duration
	sleep func(context.Context, time.Duration) bool
}

// run follows the keys until the enrollment ends: those plugged in while
// the response is awaited are read.
func (f keyFollow) run(ctx context.Context) {
	seen, _ := f.present()
	for !f.over() {
		changed := f.changed()
		names, next := f.present()
		if f.awaiting() && slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(seen, n) }) {
			names, next = f.attempt(ctx, names, f.tries)
		}
		seen = names
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-next:
		}
	}
}

// attempt reads the keys after each pause of tries, until a response is
// found on them, the keys arrived are gone, or the response is no longer
// awaited. It gives the keys present before the last reading and the
// channel told at their next change: a key plugged in during that reading
// is read in turn.
func (f keyFollow) attempt(ctx context.Context, arrived []string, tries []time.Duration) ([]string, <-chan struct{}) {
	names, next := arrived, (<-chan struct{})(nil)
	for _, pause := range tries {
		if !f.sleep(ctx, pause) {
			break
		}
		names, next = f.present()
		if !slices.ContainsFunc(arrived, func(n string) bool { return slices.Contains(names, n) }) || !f.awaiting() {
			break
		}
		if f.read() {
			break
		}
	}
	return names, next
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// followKeys starts, unless it runs, the following of the keys plugged in
// for the enrollment o of the computer. lock is that of the actions of the
// start window on an organization file; usbNow and computer give the side
// that holds the USB (keysSide); eligible: a new computer that no MDM
// manages.
func (k *enrollmentKeys) followKeys(lock sync.Locker, usbNow func() *usbvm.Manager, computer func() storageFiles, eligible func() bool) {
	k.mu.Lock()
	if k.following {
		k.mu.Unlock()
		return
	}
	k.following = true
	k.mu.Unlock()
	always := func() bool { return true }
	f := keyFollow{
		over: func() bool {
			o := offlineEnrollment.Load()
			return o == nil || !o.Enrolling() || !eligible()
		},
		awaiting: func() bool {
			return eligible() && k.view(offlineEnrollment.Load(), always).GetStep() == agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE
		},
		present: func() ([]string, <-chan struct{}) {
			if computer() != nil {
				return computerDisks.present()
			}
			if usb := usbNow(); usb != nil {
				return usb.StorageKeys()
			}
			return nil, nil
		},
		changed: func() <-chan struct{} {
			_, c := stateChanges.now()
			return c
		},
		read: func() bool {
			lock.Lock()
			defer lock.Unlock()
			return k.readArrived(keysSide(usbNow(), computer), offlineEnrollment.Load(), eligible())
		},
		tries: keyArrivalTries,
		sleep: sleepFor,
	}
	go func() {
		f.run(context.Background())
		k.mu.Lock()
		k.following = false
		k.mu.Unlock()
	}()
}

// readArrived reads the response on the keys of side, for a key just
// plugged in, while it is awaited: found, a response was on them.
func (k *enrollmentKeys) readArrived(side storageFiles, o *enrollment.Offline, eligible bool) bool {
	k.op.Lock()
	defer k.op.Unlock()
	if !eligible || o == nil || o.Phase() != enrollment.PhasePending {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	found, _ := k.read(ctx, side, o, true)
	if found {
		stateChanges.bump()
	}
	return found
}

// diskEvents tells the disks of the computer that come or go, by the
// events of its kernel, followed from the first asking.
type diskEvents struct {
	watch   sync.Once
	mu      sync.Mutex
	follows bool
	count   uint64
	changed chan struct{}
}

var computerDisks diskEvents

// present names the keys of the computer by the count of the events of
// its disks, new at each, and gives a channel closed at the next; nothing
// without the events of the kernel.
func (d *diskEvents) present() ([]string, <-chan struct{}) {
	d.watch.Do(func() {
		events, err := uevent.Watch("block")
		if err != nil {
			log.Printf("enrollment: the keys of the computer not followed: %v", err)
			return
		}
		d.mu.Lock()
		d.follows = true
		d.mu.Unlock()
		go func() {
			for range events {
				d.mu.Lock()
				d.count++
				if d.changed != nil {
					close(d.changed)
					d.changed = nil
				}
				d.mu.Unlock()
			}
		}()
	})
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.follows {
		return nil, nil
	}
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return []string{fmt.Sprintf("computer:%d", d.count)}, d.changed
}
