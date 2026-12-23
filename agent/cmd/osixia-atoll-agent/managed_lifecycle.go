package main

import (
	"bufio"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
)

// managedLifecycleLine is an event of `virsh event --event lifecycle`: only
// the domain and the first word of the event are read.
var managedLifecycleLine = regexp.MustCompile(`^event 'lifecycle' for domain '([^']{1,256})': `)

// watchLifecycle follows the domains of the system libvirt with one virsh
// process, without polling, as the interface follows those of its session:
// at each event of a managed islet of the open person, the count of events
// changes and the watchers of the agent are told (ARCHITECTURE.md 11.1). A
// watch that ends starts again, after a pause doubled while it ends soon.
func (m *managedIslets) watchLifecycle(ctx context.Context, person func() string, changed func()) {
	pause := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := m.watchLifecycleOnce(ctx, person, changed)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= 10*time.Second {
			pause = time.Second
		} else {
			pause = min(pause*2, 10*time.Second)
		}
		log.Printf("managed islets: lifecycle events: %v; again in %v", err, pause)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (m *managedIslets) watchLifecycleOnce(ctx context.Context, person func() string, changed func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "virsh", "-q", "-c", "qemu:///system", "event", "--loop", "--event", "lifecycle")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// What happened before the subscription is read again by the interface.
	m.lifecycleEvent(changed)
	m.armAll()
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 0, 512), 4096)
	for scanner.Scan() {
		match := managedLifecycleLine.FindStringSubmatch(scanner.Text())
		if match == nil {
			continue
		}
		id, ok := strings.CutPrefix(match[1], "osixia-atoll-")
		if !ok || !managedIsletID.MatchString(id) || match[1] != agentipc.EnvironmentDomain(id) {
			continue
		}
		if d := m.registered(id); d != nil && d.owner == person() {
			event := scanner.Text()[len(match[0]):]
			m.followRun(id, d, event)
			if strings.Contains(event, "Stopped") {
				// A restart of its guest is marked before the interface
				// reads it stopped (managed_boot.go).
				m.stopSeen(id)
			}
			m.lifecycleEvent(changed)
		}
	}
	err = scanner.Err()
	cancel()
	if waitErr := cmd.Wait(); err == nil {
		err = waitErr
	}
	if err == nil {
		err = errors.New("ended")
	}
	return err
}

func (m *managedIslets) lifecycleEvent(changed func()) {
	m.events.Add(1)
	changed()
}

// lifecycleEvents is the count told in every response.
func (m *managedIslets) lifecycleEvents() uint64 {
	if m == nil {
		return 0
	}
	return m.events.Load()
}
