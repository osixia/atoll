package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

// The sound of an islet reaches the session, and the microphone the islet,
// only through a relay of its own, started by the agent while it allows that
// direction and stopped to cut it (ARCHITECTURE.md 10.1): the interface
// connects, the agent decides, then hands the connection and the pipe of the
// islet to the relay and keeps neither.

func (s *deviceAccess) speakerAvailable() bool {
	_, closed := s.files.(personaldir.Closed)
	return !closed && s.files != nil && s.owns != nil && s.islets != nil && s.admitted != nil && s.admitted()
}

func (s *deviceAccess) canPlay(id string, d *managedIslet) bool {
	if !d.ready.Load() || !s.speakerAvailable() || !s.owns(id) || !d.display.allow() || s.effective().SpeakersDisabled {
		return false
	}
	enabled, chosen := s.state.IsletSpeakers[id]
	off, _ := switchOff(chosen && !enabled, chosen, s.islets()(id).Speakers)
	return !off
}

// canCapture tells whether the islet id may take the microphone now: hers,
// the space open and on screen, the microphone of the computer on, and the
// islet given it within the policy (captures).
func (s *deviceAccess) canCapture(id string, d *managedIslet) bool {
	return d.ready.Load() && s.speakerAvailable() && s.owns(id) && d.display.allow() &&
		!s.effective().MicrophoneDisabled && s.captures != nil && s.captures(id)
}

func (s *deviceAccess) setSpeaker(id string, on bool) error {
	if !managedIsletID.MatchString(id) || !s.speakerAvailable() || !s.owns(id) || s.effective().SpeakersDisabled {
		return errors.New("Le son de cet îlot est indisponible.")
	}
	if _, imposed := switchOff(false, true, s.islets()(id).Speakers); imposed {
		var p policy.Policy
		if s.given != nil {
			p = s.given()
		}
		return errors.New("Le son de cet îlot est désactivé " + policy.SetBy(p.Locked, "islets") + ".")
	}
	next := proto.Clone(s.state).(*agentv1.DeviceAccess)
	if next.IsletSpeakers == nil {
		next.IsletSpeakers = make(map[string]bool)
	}
	for key := range next.IsletSpeakers {
		if !s.owns(key) {
			delete(next.IsletSpeakers, key)
		}
	}
	next.IsletSpeakers[id] = on
	return s.save(next, nil)
}

// soundRelay is one direction of the sound of an islet: how to end the
// relay running, if any. The domain can stop independently of a request holding
// deviceAccess.mu. Only take these locks in order, deviceAccess then
// soundRelay.
type soundRelay struct {
	mu      sync.Mutex
	stopped bool
	end     func()
}

func (o *soundRelay) stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopped = true
	o.closeLocked()
}

func (o *soundRelay) start() {
	o.mu.Lock()
	o.stopped = false
	o.mu.Unlock()
}

func (o *soundRelay) closeStream() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked()
}

func (o *soundRelay) closeLocked() {
	if o.end != nil {
		o.end()
		o.end = nil
	}
}

// stopSound stops both directions of the islet, for good until start.
func (d *managedIslet) stopSound() {
	d.speaker.stop()
	d.microphone.stop()
}

func (d *managedIslet) startSound() {
	d.speaker.start()
	d.microphone.start()
}

// closeSound cuts both directions; the interface may connect again.
func (d *managedIslet) closeSound() {
	d.speaker.closeStream()
	d.microphone.closeStream()
}

// revokeSound cuts each relay the state no longer allows. Its caller holds
// s.mu.
func (s *deviceAccess) revokeSound() {
	for id, d := range s.playing {
		if !s.canPlay(id, d) {
			d.speaker.closeStream()
			delete(s.playing, id)
		}
	}
	for id, d := range s.capturing {
		if !s.canCapture(id, d) {
			d.microphone.closeStream()
			delete(s.capturing, id)
		}
	}
}

// followSound cuts the microphone of an islet as soon as the agent no longer
// gives it, whatever changed it (the choice of the person, the policy, the
// lock, the islet), without waiting for the interface: c tells each change
// of the state the responses give. Each turn takes the channel of the next
// change before it checks: a change made before the first turn, or while the
// relays are checked, is never missed.
func (s *deviceAccess) followSound(ctx context.Context, c *changes) {
	for {
		_, changed := c.now()
		s.mu.Lock()
		s.revokeSound()
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

func (s *deviceAccess) listenSpeaker(id string, d *managedIslet, gid int) (*net.UnixListener, error) {
	return s.listenSound(id, d, gid, false)
}

func (s *deviceAccess) listenMicrophone(id string, d *managedIslet, gid int) (*net.UnixListener, error) {
	return s.listenSound(id, d, gid, true)
}

func (s *deviceAccess) listenSound(id string, d *managedIslet, gid int, mic bool) (*net.UnixListener, error) {
	group, err := managedIsletGroup(int(d.display.hypervisorUID))
	if err != nil {
		return nil, err
	}
	path, name := agentipc.ManagedSpeakerSocket(id), "speaker.pcm"
	if mic {
		path, name = agentipc.ManagedMicrophoneSocket(id), "microphone.pcm"
	}
	pipePath := filepath.Join(filepath.Dir(path), name)
	// Retire a session-owned pipe left by an older agent. Only a fresh
	// start can create the private pipe and discard old descriptors.
	var st unix.Stat_t
	if unix.Lstat(pipePath, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFIFO && st.Uid != 0 {
		if err := os.Remove(pipePath); err != nil {
			return nil, err
		}
	}
	listener, err := listenManagedSocket(path, gid)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			client, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			uid, err := agentipc.PeerUID(client)
			if err != nil || uid != d.display.sessionUID || !s.connectSound(id, d, mic, client, pipePath, 0, group) {
				client.Close()
			}
		}
	}()
	return listener, nil
}

func (s *deviceAccess) connectSpeaker(id string, d *managedIslet, client *net.UnixConn, path string, owner, group uint32) bool {
	return s.connectSound(id, d, false, client, path, owner, group)
}

// connectSound starts the relay of one direction of the islet id between
// client, the interface, and the pipe of the islet at path, if the agent
// allows it now; it replaces the relay of before. The relay ends with
// either end; the agent cuts it by shutting the connection down and killing
// it, never waiting for the interface.
func (s *deviceAccess) connectSound(id string, d *managedIslet, mic bool, client *net.UnixConn, path string, owner, group uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, allowed := &d.speaker, s.canPlay
	if mic {
		o, allowed = &d.microphone, s.canCapture
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopped || !allowed(id, d) {
		return false
	}
	o.closeLocked()
	// Bound what waits between the session and the relay: a few tens of
	// milliseconds of sound, never a backlog.
	if mic {
		if client.SetReadBuffer(4096) != nil {
			return false
		}
	} else if client.SetWriteBuffer(4096) != nil {
		return false
	}
	pipe, err := openIsletPipe(path, owner, group, mic)
	if err != nil {
		return false
	}
	defer pipe.Close()
	conn, err := client.File()
	if err != nil {
		return false
	}
	defer conn.Close()
	start := s.startRelay
	if start == nil {
		start = startSoundRelay
	}
	in, out, mode := pipe, conn, "--speaker"
	if mic {
		in, out, mode = conn, pipe, "--microphone"
	}
	kill, err := start(mode, in, out)
	if err != nil {
		log.Printf("managed islet %s: sound relay: %v", id, err)
		return false
	}
	// The agent keeps the connection only to cut it: shut down, it ends
	// both directions for the relay too at once, without systemd; then the
	// relay is killed, and what the islet has not read yet of the
	// microphone dropped.
	o.end = func() {
		_ = client.CloseRead()
		_ = client.CloseWrite()
		client.Close()
		kill()
		if mic {
			discardPipe(path, owner, group)
		}
	}
	if mic {
		if s.capturing == nil {
			s.capturing = make(map[string]*managedIslet)
		}
		s.capturing[id] = d
	} else {
		if s.playing == nil {
			s.playing = make(map[string]*managedIslet)
		}
		s.playing[id] = d
	}
	return true
}

// openIsletPipe opens the pipe of the islet at path, private to the agent
// and the islet, emptied of what waited there under an earlier permission:
// to read its sound, or to write its microphone.
func openIsletPipe(path string, owner, group uint32, write bool) (*os.File, error) {
	if write {
		discardPipe(path, owner, group)
	}
	flags := unix.O_RDONLY
	if write {
		flags = unix.O_WRONLY
	}
	fd, err := unix.Open(path, flags|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if !privatePipe(fd, owner, group) {
		unix.Close(fd)
		return nil, errors.New("invalid islet sound FIFO")
	}
	if !write {
		if err := drain(fd); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func privatePipe(fd int, owner, group uint32) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode == unix.S_IFIFO|0660 && st.Uid == owner && st.Gid == group
}

// drain discards at most one pipe's capacity, even with a continuous writer.
func drain(fd int) error {
	capacity, err := unix.FcntlInt(uintptr(fd), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		return err
	}
	var buf [4096]byte
	for left := capacity; left > 0; {
		n, err := unix.Read(fd, buf[:min(left, len(buf))])
		if err == unix.EAGAIN {
			return nil
		}
		if err != nil || n == 0 {
			return errors.New("islet sound unavailable")
		}
		left -= n
	}
	return nil
}

// discardPipe empties the pipe of the microphone of what the islet has not
// read yet, best effort.
func discardPipe(path string, owner, group uint32) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	if privatePipe(fd, owner, group) {
		_ = drain(fd)
	}
}

// soundRelayPath is the relay of the sound of the islets
// (cmd/osixia-atoll-sound-relay), under the AppArmor profile of Atoll
// attached to it (agent/deploy/apparmor/osixia-atoll-sound-relay).
const soundRelayPath = "/usr/libexec/osixia-atoll/osixia-atoll-sound-relay"

// soundRelayAccount is a fresh account for each relay, even across agent
// restarts: 31 characters fit a Linux account name.
func soundRelayAccount() string {
	var id [12]byte
	rand.Read(id[:])
	return fmt.Sprintf("atoll-s%x", id)
}

// soundRelayProperties confine a relay: under its own account, without
// network, IPC of the computer, device, capability nor new privilege, the
// system calls of a service, its memory and tasks bounded, the files of the
// computer read-only and the homes hidden. Its two ends are its descriptors
// 3 and 4. Bound to the agent: an agent that stops leaves no relay, the
// interface connects again to the next one, which decides anew. Not in an
// empty root, unlike the file relay: AppArmor attaches its profile by the
// path of the executable, which the relay checks.
func soundRelayProperties(account, mode string, files []*os.File) []relayProperty {
	type exec struct {
		Path   string
		Argv   []string
		Ignore bool
	}
	type fd struct {
		FD   dbus.UnixFD
		Name string
	}
	descriptors := make([]fd, len(files))
	for i, f := range files {
		descriptors[i] = fd{dbus.UnixFD(f.Fd()), fmt.Sprintf("end%d", i)}
	}
	yes := dbus.MakeVariant(true)
	return []relayProperty{
		{"Description", dbus.MakeVariant("Osixia Atoll sound relay")},
		{"ExecStart", dbus.MakeVariant([]exec{{soundRelayPath, []string{soundRelayPath, mode}, false}})},
		{"ExtraFileDescriptors", dbus.MakeVariant(descriptors)},
		{"DynamicUser", yes},
		{"User", dbus.MakeVariant(account)},
		{"Group", dbus.MakeVariant(account)},
		{"WorkingDirectory", dbus.MakeVariant("/")},
		{"Environment", dbus.MakeVariant([]string{"GOMAXPROCS=1"})},
		{"ProtectSystem", dbus.MakeVariant("strict")},
		{"ProtectHome", dbus.MakeVariant("yes")},
		{"PrivateTmp", yes},
		{"PrivateDevices", yes},
		{"PrivateNetwork", yes},
		{"PrivateIPC", yes},
		{"ProtectProc", dbus.MakeVariant("invisible")},
		{"ProcSubset", dbus.MakeVariant("pid")},
		{"ProtectKernelTunables", yes},
		{"ProtectKernelModules", yes},
		{"ProtectKernelLogs", yes},
		{"ProtectControlGroups", yes},
		{"ProtectClock", yes},
		{"ProtectHostname", yes},
		// The namespaces it may create: none.
		{"RestrictNamespaces", dbus.MakeVariant(uint64(0))},
		{"RestrictRealtime", yes},
		{"RestrictSUIDSGID", yes},
		{"LockPersonality", yes},
		{"MemoryDenyWriteExecute", yes},
		{"RestrictAddressFamilies", dbus.MakeVariant(struct {
			Allow    bool
			Families []string
		}{true, []string{"AF_UNIX"}})},
		{"SystemCallArchitectures", dbus.MakeVariant([]string{"native"})},
		{"SystemCallFilter", dbus.MakeVariant(struct {
			Allow bool
			Calls []string
		}{true, []string{"@system-service"}})},
		{"SystemCallErrorNumber", dbus.MakeVariant(int32(unix.EPERM))},
		{"NoNewPrivileges", yes},
		{"CapabilityBoundingSet", dbus.MakeVariant(uint64(0))},
		{"MemoryMax", dbus.MakeVariant(uint64(32 << 20))},
		{"MemorySwapMax", dbus.MakeVariant(uint64(0))},
		{"TasksMax", dbus.MakeVariant(uint64(16))},
		{"StandardInput", dbus.MakeVariant("null")},
		{"StandardOutput", dbus.MakeVariant("null")},
		{"StandardError", dbus.MakeVariant("null")},
		{"CollectMode", dbus.MakeVariant("inactive-or-failed")},
		{"BindsTo", dbus.MakeVariant([]string{"osixia-atoll-agent.service"})},
		{"After", dbus.MakeVariant([]string{"osixia-atoll-agent.service"})},
	}
}

// startSoundRelay has systemd start the relay in mode, with in and out as
// its descriptors 3 and 4. The function it returns kills it at once, then
// has systemd forget its unit.
func startSoundRelay(mode string, in, out *os.File) (func(), error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("system bus: %w", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	account := soundRelayAccount()
	if err := checkRelayAccount(ctx, account); err != nil {
		return nil, err
	}
	name := account + ".service"
	var job dbus.ObjectPath
	err = conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").CallWithContext(ctx,
		"org.freedesktop.systemd1.Manager.StartTransientUnit", 0, name, "fail", soundRelayProperties(account, mode, []*os.File{in, out}), []struct {
			Name  string
			Props []struct {
				Name  string
				Value dbus.Variant
			}
		}{}).Store(&job)
	if err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	var once sync.Once
	return func() { once.Do(func() { killSoundRelay(name) }) }, nil
}

// killSoundRelay sends SIGKILL to the relay and waits for systemd to have
// sent it: no sample passes after it returns. A relay that already ended has
// no unit any more.
func killSoundRelay(name string) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Printf("sound relay: kill %s: %v", name, err)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	systemd := conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")
	err = systemd.CallWithContext(ctx, "org.freedesktop.systemd1.Manager.KillUnit", 0, name, "all", int32(unix.SIGKILL)).Err
	var dbusErr dbus.Error
	if err != nil && !(errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.systemd1.NoSuchUnit") {
		log.Printf("sound relay: kill %s: %v", name, err)
	}
	go stopUnit(name)
}
