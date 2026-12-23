package environments

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/backups"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/capture"
)

// Libvirt drives the islets through osixia-atoll-agent, which pilots their VMs in
// the libvirt of the system (ARCHITECTURE.md 11.1), and shows their screens
// with osixia-atoll-viewer, found in PATH.
type Libvirt struct {
	Capture *capture.Manager
	// ScreenPlaces gives the place from the left of each host screen, by name, so
	// that the guest orders its screens as they stand.
	ScreenPlaces func() map[string]int
	// ScreensShown tells the number of screens shown of a VM to its guest agent.
	ScreensShown func(viewer context.Context, id string, screens int)
	// Allot gives the memory and the processors an environment starts with,
	// 0 for those of its definition (vm_resources.go).
	Allot func(id string) Allotment
	// Virtualization gives the choice of the person to let an environment
	// start its own VMs, and whether she made one; osixia-atoll-agent decides
	// with the policy (ARCHITECTURE.md 8.5).
	Virtualization func(id string) (on, chosen bool)
	// SecureBoot gives the choice of the person to start a Linux
	// environment under Secure Boot, and whether she made one;
	// osixia-atoll-agent decides with the policy (ARCHITECTURE.md 8.5, 11.1).
	// Not sent yet: the request has no field for it before make proto
	// (AVANCEMENT.md, « Démarrage vérifié des îlots Linux »).
	SecureBoot func(id string) (on, chosen bool)
	// Graphics3D gives only the personal choice. The agent applies the policy.
	Graphics3D func(id string) (on, chosen bool)
	mu         sync.Mutex
	viewers    map[string]context.CancelFunc
	// shown counts the Show and Hide of each islet: a viewer shown again
	// after a restart of its guest (reshow) only while none came since.
	shown map[string]uint64
	// cpuSamples only advances when an environment page requests a measurement.
	cpuSamples map[string]cpuSample
	// lifecycle holds those who follow the islets (OnLifecycle).
	lifecycle lifecycleListeners
}

var _ Engine = (*Libvirt)(nil)

func (l *Libvirt) State(ctx context.Context, id string) (State, error) {
	return l.managedState(ctx, id)
}

// Start starts the VM, or resumes it; osixia-atoll-agent decides how.
func (l *Libvirt) Start(ctx context.Context, id string) error {
	_, err := (agentipc.Client{}).Call(ctx, l.startRequest(id))
	return err
}

func (l *Libvirt) startRequest(id string) *agentv1.Request {
	// Its resources go with the request; osixia-atoll-agent bounds them and
	// writes them while it is off.
	request := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id}
	if l.Allot != nil {
		r := l.Allot(id).Fit()
		request.ManagedMemoryMib, request.ManagedCpus = uint32(max(r.MemoryMiB, 0)), uint32(max(r.CPUs, 0))
	}
	if l.Virtualization != nil {
		request.ManagedVirtualization, request.ManagedVirtualizationChosen = l.Virtualization(id)
	}
	if l.Graphics3D != nil {
		if on, chosen := l.Graphics3D(id); chosen {
			request.Graphics_3D = &on
		}
	}
	return request
}

// Reclaim has osixia-atoll-agent send the memory of the paused VM to the swap of
// the host.
func (l *Libvirt) Reclaim(ctx context.Context, id string) error {
	if _, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_RECLAIM); err != nil {
		log.Printf("environments: reclaim %s: %v", id, err)
		return fmt.Errorf("%s n’a pas pu être mis en pause. Réessayez, ou fermez-le d’abord.", name(id))
	}
	return nil
}

func (l *Libvirt) Pause(ctx context.Context, id string) error {
	_, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_PAUSE)
	return err
}

// Stop shuts the VM down cleanly, as its power button would, and waits until
// it is off (stopManaged). Still on at the end, it is ErrNotClosed.
func (l *Libvirt) Stop(ctx context.Context, id string) error {
	return l.stopManaged(ctx, id)
}

// stopPoll is how often Stop looks whether the VM is off, and stopRetry how
// often it asks again a guest that does not follow.
const (
	stopPoll  = 500 * time.Millisecond
	stopRetry = 10 * time.Second
)

// Kill stops the VM at once, as pulling its plug.
func (l *Libvirt) Kill(ctx context.Context, id string) error {
	_, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_KILL)
	return err
}

// SetNetwork plugs or unplugs the network card of the VM, which osixia-atoll-agent
// keeps for its next starts too.
func (l *Libvirt) SetNetwork(ctx context.Context, id string, on bool) error {
	_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{
		Action: agentv1.Action_ACTION_MANAGED_ISLET_NETWORK, Environment: id, Enabled: on,
	})
	return err
}

// retry is what to do after a failure that has no other cause to tell.
const retry = "Réessayez ; si cela recommence, redémarrez l’ordinateur."

func name(id string) string {
	e, _ := Find(id)
	return e.Name
}

// Show starts the viewer of the VM. Its windows, one per screen of the VM,
// carry the application identifier ViewerID(id) and the title
// "Osixia Atoll · <name> · <n>", which the labwc rules of the interface place on
// the screens of the layout. The viewer ends with the interface.
// screenPlaces gives the places of the screens for the viewer, in their order;
// empty when one is unknown: the screens then follow their numbers.
func screenPlaces(screens []string, places map[string]int) string {
	values := make([]string, 0, len(screens))
	for _, screen := range screens {
		x, ok := places[screen]
		if !ok {
			return ""
		}
		values = append(values, strconv.Itoa(x))
	}
	return strings.Join(values, ",")
}

func (l *Libvirt) Show(ctx context.Context, e Environment, screens []string) error {
	_, err := l.show(ctx, e, screens)
	return err
}

// show is Show, and the count of the Show and Hide of the islet it is.
func (l *Libvirt) show(ctx context.Context, e Environment, screens []string) (uint64, error) {
	l.Hide(e.ID)
	l.mu.Lock()
	if l.shown == nil {
		l.shown = map[string]uint64{}
	}
	l.shown[e.ID]++
	generation := l.shown[e.ID]
	l.mu.Unlock()
	return generation, l.showViewer(ctx, e, screens, generation)
}

func (l *Libvirt) showViewer(ctx context.Context, e Environment, screens []string, generation uint64) error {
	if len(screens) == 0 {
		return fmt.Errorf("Choisissez d’abord sur quel écran afficher %s, dans sa page.", e.Name)
	}
	exe, err := exec.LookPath("osixia-atoll-viewer")
	if err != nil {
		log.Printf("environments: osixia-atoll-viewer: %v", err)
		return errors.New("L’affichage ne fonctionne pas. Redémarrez l’ordinateur ; si cela recommence, contactez votre support.")
	}
	if _, err := l.managedCall(ctx, e.ID, agentv1.Action_ACTION_MANAGED_ISLET_DISPLAY); err != nil {
		return err
	}
	socket := agentipc.ManagedDisplaySocket(e.ID)

	vctx, cancel := context.WithCancel(context.Background())
	args := viewerArgs(socket, e, len(screens))
	if l.ScreenPlaces != nil {
		if places := screenPlaces(screens, l.ScreenPlaces()); places != "" {
			args = append(args, "--screen-x", places)
		}
	}
	cmd := exec.CommandContext(vctx, exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if count := len(screens); l.ScreensShown != nil && count > 1 {
		cmd.Args = append(cmd.Args, "--notify-screens")
		cmd.Stdout = &screenNotice{notify: func() { l.ScreensShown(vctx, e.ID, count) }}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		cancel()
		log.Printf("environments: osixia-atoll-viewer %s: %v", e.ID, err)
		return fmt.Errorf("%s n’a pas pu s’afficher. %s", e.Name, retry)
	}
	if l.ScreensShown != nil {
		l.ScreensShown(vctx, e.ID, len(screens))
	}
	l.mu.Lock()
	if l.shown[e.ID] != generation {
		// Hidden or shown again meanwhile.
		l.mu.Unlock()
		cancel()
		return nil
	}
	if l.viewers == nil {
		l.viewers = map[string]context.CancelFunc{}
	}
	l.viewers[e.ID] = cancel
	l.mu.Unlock()
	go func() {
		defer cancel()
		err := cmd.Wait()
		if vctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("environments: viewer of %s: %v", e.ID, err)
		}
		// Ended by itself, its VM gone: a restart of its guest stops it,
		// osixia-atoll-agent starts it again (ARCHITECTURE.md 11.1).
		l.reshow(e, screens, generation)
	}()
	return nil
}

// reshowTries bounds how long reshow waits for the VM to run again, about
// one second each.
const reshowTries = 120

// reshow shows again the islet whose viewer ended by itself, once it runs
// again, on the same screens, as long as it was neither shown nor hidden
// meanwhile; seen off, it stays hidden, as the Manager hides it.
func (l *Libvirt) reshow(e Environment, screens []string, generation uint64) {
	for range reshowTries {
		time.Sleep(time.Second)
		l.mu.Lock()
		current := l.shown[e.ID] == generation
		l.mu.Unlock()
		if !current {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
		state, err := l.State(ctx, e.ID)
		cancel()
		if err == nil && state == StateOff {
			return
		}
		if err != nil || state != StateRunning {
			continue
		}
		ctx, cancel = context.WithTimeout(context.Background(), opTimeout)
		err = l.showViewer(ctx, e, screens, generation)
		cancel()
		if err == nil {
			return
		}
	}
}

// On a cold start the first request can precede the Windows session.
// The viewer signals the first SPICE agent connection with a single byte.
// Only repeat the original request, once, with the host's own screen count.
type screenNotice struct {
	notify func()
}

func (s *screenNotice) Write(p []byte) (int, error) {
	if notify := s.notify; notify != nil {
		s.notify = nil
		if len(p) == 1 && p[0] == 1 {
			notify()
		}
	}
	return len(p), nil
}

func viewerArgs(socket string, e Environment, screens int) []string {
	return []string{"--handoff", socket, "--id", e.ID, "--environment", e.Name, "--screens", strconv.Itoa(screens)}
}

func (l *Libvirt) Hide(id string) {
	l.mu.Lock()
	cancel := l.viewers[id]
	delete(l.viewers, id)
	if l.shown != nil {
		l.shown[id]++
	}
	l.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Simulated keeps the states of the VMs in memory, for the placeholder
// environments of the development without VMs: the placeholders show the
// environment of their screen. Delay is how long a start, a stop or a
// standby take, so that the interface shows them under way.
type Simulated struct {
	Delay   time.Duration
	mu      sync.Mutex
	states  map[string]State
	backups map[string][]backups.Point
}

var _ Engine = (*Simulated)(nil)

func (s *Simulated) State(ctx context.Context, id string) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.states[id]; ok {
		return state, nil
	}
	return StateOff, nil
}

func (s *Simulated) set(id string, state State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.states == nil {
		s.states = map[string]State{}
	}
	s.states[id] = state
	return nil
}

// wait lasts Delay, as a VM takes time to start, stop or free its memory.
func (s *Simulated) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(s.Delay):
		return nil
	}
}

func (s *Simulated) Start(ctx context.Context, id string) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.set(id, StateRunning)
}
func (s *Simulated) Pause(ctx context.Context, id string) error { return s.set(id, StatePaused) }
func (s *Simulated) Stop(ctx context.Context, id string) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.set(id, StateOff)
}
func (s *Simulated) Kill(ctx context.Context, id string) error    { return s.set(id, StateOff) }
func (s *Simulated) Reclaim(ctx context.Context, id string) error { return s.wait(ctx) }
func (s *Simulated) Show(ctx context.Context, e Environment, screens []string) error {
	return nil
}
func (s *Simulated) Hide(id string)                                           {}
func (s *Simulated) SetNetwork(ctx context.Context, id string, on bool) error { return nil }
