package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

// fakeSoundRelay copies as cmd/osixia-atoll-sound-relay does, in this process:
// the ready byte, then from one end to the other.
func fakeSoundRelay(t *testing.T, started *int) func(string, *os.File, *os.File) (func(), error) {
	return func(mode string, in, out *os.File) (func(), error) {
		*started++
		dup := func(f *os.File) *os.File {
			fd, err := unix.Dup(int(f.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			return os.NewFile(uintptr(fd), f.Name())
		}
		from, to := dup(in), dup(out)
		session, ready := to, agentipc.SpeakerReady
		if mode == "--microphone" {
			session, ready = from, agentipc.MicrophoneReady
		}
		go func() {
			if _, err := session.Write([]byte{ready}); err == nil {
				_, _ = io.Copy(to, from)
			}
		}()
		var once sync.Once
		return func() { once.Do(func() { from.Close(); to.Close() }) }, nil
	}
}

func isletSoundPipe(t *testing.T, path string) *os.File {
	t.Helper()
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	// The sound server of the islet keeps both ends, as pipe-tunnel does.
	end, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { end.Close() })
	return end
}

func TestManagedSoundRevocation(t *testing.T) {
	const id = "islet-00000001"
	dir := t.TempDir()
	files := testFiles(t, filepath.Join(dir, deviceAccessFile))
	s, _ := openDeviceAccess(files)
	// Read by followSound too.
	var admitted, given atomic.Bool
	admitted.Store(true)
	given.Store(true)
	var rule policy.Islet
	var started int
	s.startRelay = fakeSoundRelay(t, &started)
	s.islets = func() func(string) policy.Islet { return func(string) policy.Islet { return rule } }
	s.owns = func(key string) bool { return key == id }
	s.admitted = func() bool { return admitted.Load() }
	s.captures = func(key string) bool { return key == id && given.Load() }
	d := &managedIslet{owner: "one", display: &isletPilotDisplay{allow: func() bool { return true }}}
	d.ready.Store(true)
	speakerPath, micPath := filepath.Join(dir, "speaker.pcm"), filepath.Join(dir, "microphone.pcm")
	speakerEnd, micEnd := isletSoundPipe(t, speakerPath), isletSoundPipe(t, micPath)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if _, err := openIsletPipe(speakerPath, uid+1, gid, false); err == nil {
		t.Fatal("wrong owner accepted")
	}
	if _, err := openIsletPipe(micPath, uid, gid+1, true); err == nil {
		t.Fatal("wrong group accepted")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "socket"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dial := func(mic bool) (net.Conn, bool) {
		t.Helper()
		client, err := net.Dial("unix", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		server, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		path := speakerPath
		if mic {
			path = micPath
		}
		if !s.connectSound(id, d, mic, server, path, uid, gid) {
			server.Close()
			return client, false
		}
		client.SetDeadline(time.Now().Add(2 * time.Second))
		want := agentipc.SpeakerReady
		if mic {
			want = agentipc.MicrophoneReady
		}
		var ready [1]byte
		if _, err := io.ReadFull(client, ready[:]); err != nil || ready[0] != want {
			t.Fatal("missing handshake", err)
		}
		return client, true
	}
	connect := func() net.Conn {
		t.Helper()
		c, ok := dial(false)
		if !ok {
			t.Fatal("connection refused")
		}
		return c
	}
	closed := func(c net.Conn) {
		t.Helper()
		var b [1]byte
		if _, err := c.Read(b[:]); err != io.EOF {
			t.Fatalf("expected end of stream, got %v", err)
		}
	}
	call := enforceDeviceAccess(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, nil, s)
	set := func(key string, on bool) string {
		return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ISLET_SPEAKERS, Environment: key, Enabled: on}).Error
	}
	if set("islet-99999999", true) == "" {
		t.Fatal("foreign islet accepted")
	}
	if _, err := speakerEnd.WriteString("past"); err != nil {
		t.Fatal(err)
	}
	c := connect()
	if _, err := speakerEnd.WriteString("live"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "live" {
		t.Fatal("stale samples", string(buf), err)
	}
	if msg := set(id, false); msg != "" {
		t.Fatal(msg)
	}
	closed(c)
	if on, ok := readDeviceAccess(files).IsletSpeakers[id]; !ok || on {
		t.Fatal("choice not saved")
	}
	if _, ok := dial(false); ok {
		t.Fatal("relay started for an islet without sound")
	}
	if msg := set(id, true); msg != "" {
		t.Fatal(msg)
	}
	c = connect()
	rule.Speakers = &policy.Setting[policy.Permission]{Imposed: true}
	s.recheck(nil)
	closed(c)
	if set(id, true) == "" {
		t.Fatal("policy bypass")
	}
	rule.Speakers = nil
	c = connect()
	global := func(kind string, on bool) {
		if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: kind, Enabled: on}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	global("speakers", false)
	closed(c)
	global("speakers", true)
	c = connect()

	// The microphone: nothing of before the relay, cut by the agent alone.
	if _, err := micEnd.WriteString("old"); err != nil {
		t.Fatal(err)
	}
	given.Store(false)
	if _, ok := dial(true); ok {
		t.Fatal("relay started for an islet without the microphone")
	}
	given.Store(true)
	m, ok := dial(true)
	if !ok {
		t.Fatal("microphone refused")
	}
	if _, err := m.Write([]byte("voice")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	micEnd.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(micEnd, got); err != nil || string(got) != "voice" {
		t.Fatal("microphone samples", string(got), err)
	}
	// Taken back, by any change the agent sees: cut before the response.
	given.Store(false)
	call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	closed(m)
	given.Store(true)
	// Taken back with no request at all: the agent follows its changes.
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	changes := newChanges()
	go s.followSound(ctx, changes)
	m, _ = dial(true)
	given.Store(false)
	changes.bump()
	m.SetDeadline(time.Now().Add(2 * time.Second))
	closed(m)
	given.Store(true)
	m, _ = dial(true)
	global("microphone", false)
	closed(m)
	if _, ok := dial(true); ok {
		t.Fatal("microphone of the computer off bypassed")
	}
	global("microphone", true)
	m, _ = dial(true)

	admitted.Store(false)
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	domains.revokeSessionStreams("")
	closed(c)
	closed(m)
	if set(id, true) == "" {
		t.Fatal("locked session accepted")
	}
	admitted.Store(true)
	c = connect()
	replacement := connect()
	closed(c)
	m, _ = dial(true)
	d.stopSound()
	closed(replacement)
	closed(m)
	if _, ok := dial(true); ok {
		t.Fatal("relay started for a stopped islet")
	}
	d.startSound()
	c = connect()
	m, _ = dial(true)
	s.reload(personaldir.Closed{}, nil)
	closed(c)
	closed(m)
	if s.speakerAvailable() {
		t.Fatal("closed space accepted")
	}
	if started == 0 {
		t.Fatal("no relay started")
	}
}

// The relay runs under its own account and confinement, bound to the
// agent, with only its two ends.
func TestSoundRelayProperties(t *testing.T) {
	props := soundRelayProperties("atoll-s000000000000000000000000", "--microphone", []*os.File{os.Stdin, os.Stdout})
	have := map[string]any{}
	for _, p := range props {
		have[p.Name] = p.Value.Value()
	}
	for name, want := range map[string]any{
		"DynamicUser": true, "NoNewPrivileges": true, "PrivateNetwork": true, "PrivateDevices": true,
		"PrivateIPC": true, "CapabilityBoundingSet": uint64(0), "ProtectSystem": "strict", "ProtectHome": "yes",
		"RestrictNamespaces": uint64(0), "StandardOutput": "null", "StandardError": "null",
	} {
		if have[name] != want {
			t.Errorf("%s = %v, want %v", name, have[name], want)
		}
	}
	if !slices.Equal(have["BindsTo"].([]string), []string{"osixia-atoll-agent.service"}) {
		t.Error("relay not bound to the agent")
	}
	if !strings.HasPrefix(soundRelayAccount(), "atoll-s") || len(soundRelayAccount()) != 31 {
		t.Error(soundRelayAccount())
	}
}

// The relay starts by the path its AppArmor profile is attached to
// (agent/deploy/apparmor/osixia-atoll-sound-relay), installed by the
// package with its profile.
func TestSoundRelayProfileAttachedToRelay(t *testing.T) {
	profile, err := os.ReadFile("../../deploy/apparmor/osixia-atoll-sound-relay")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(profile), "\nprofile osixia-atoll-sound-relay "+soundRelayPath+" ") {
		t.Fatalf("the profile is not attached to %s", soundRelayPath)
	}
	install, err := os.ReadFile("../../../debian/osixia-atoll-agent.install")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"bin/osixia-atoll-sound-relay " + filepath.Dir(soundRelayPath)[1:] + "/", "agent/deploy/apparmor/osixia-atoll-sound-relay etc/apparmor.d/"} {
		if !strings.Contains(string(install), "\n"+line+"\n") {
			t.Errorf("not installed: %s", line)
		}
	}
}
