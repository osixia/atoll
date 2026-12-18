package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

func TestManagedSpeakerRevocation(t *testing.T) {
	const id = "islet-00000001"
	dir := t.TempDir()
	files := testFiles(t, filepath.Join(dir, deviceAccessFile))
	s, _ := openDeviceAccess(files)
	admitted := true
	var rule policy.Islet
	s.islets = func() func(string) policy.Islet { return func(string) policy.Islet { return rule } }
	s.owns = func(key string) bool { return key == id }
	s.admitted = func() bool { return admitted }
	d := &managedIslet{owner: "one", display: &isletPilotDisplay{allow: func() bool { return true }}}
	d.ready.Store(true)
	path := filepath.Join(dir, "sound")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if _, err := openSpeakerPipe(path, uid+1, gid); err == nil {
		t.Fatal("wrong owner accepted")
	}
	if _, err := openSpeakerPipe(path, uid, gid+1); err == nil {
		t.Fatal("wrong group accepted")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "socket"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	connect := func() net.Conn {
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
		if !s.connectSpeaker(id, d, server, path, uid, gid) {
			server.Close()
			t.Fatal("connection refused")
		}
		client.SetDeadline(time.Now().Add(2 * time.Second))
		var ready [1]byte
		if _, err := io.ReadFull(client, ready[:]); err != nil || ready[0] != agentipc.SpeakerReady {
			t.Fatal("missing handshake", err)
		}
		return client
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
	if _, err := writer.WriteString("past"); err != nil {
		t.Fatal(err)
	}
	c := connect()
	if _, err := writer.WriteString("live"); err != nil {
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
	global := func(on bool) {
		if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "speakers", Enabled: on}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	global(false)
	closed(c)
	global(true)
	c = connect()
	admitted = false
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	domains.revokeSessionStreams("")
	closed(c)
	if set(id, true) == "" {
		t.Fatal("locked session accepted")
	}
	admitted = true
	c = connect()
	replacement := connect()
	closed(c)
	d.speaker.stop()
	closed(replacement)
	d.speaker.start()
	c = connect()
	s.reload(personaldir.Closed{}, nil)
	closed(c)
	if s.speakerAvailable() {
		t.Fatal("closed space accepted")
	}
}
