package main

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// notifyMessage writes a message as charon does: zeroed, the type in the
// order of the network, each string cut to its field, ended by NUL.
func notifyMessage(kind uint32, name string) []byte {
	m := make([]byte, notifySize)
	binary.BigEndian.PutUint32(m, kind)
	copy(m[4:387], "local authentication failed")
	copy(m[388:451], name)
	copy(m[452:707], "vpn.test")
	copy(m[708:767], "172.20.0.2[4500]")
	return m
}

type notified struct {
	id string
	f  vpnvmv1.TunnelFailure
}

// Each type of failure tells its cause, the others none, nor a name that is
// not of a tunnel.
func TestNotifyFailure(t *testing.T) {
	const id = "0123456789ab"
	for kind, want := range map[uint32]vpnvmv1.TunnelFailure{
		2:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED,
		3:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED,
		6:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
		7:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
		8:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS,
		9:  vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS,
		24: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
	} {
		m := [notifySize]byte(notifyMessage(kind, "t"+id))
		if got, f, ok, err := notifyFailure(&m); err != nil || !ok || got != id || f != want {
			t.Fatalf("type %d: %s %v %v %v", kind, got, f, ok, err)
		}
	}
	for _, c := range []struct {
		kind uint32
		name string
	}{
		{10, "t" + id}, {20, "t" + id}, {32, "t" + id}, // known, no cause
		{2, ""}, {2, "other"}, {2, "tzz"}, {2, "t" + id + "x"}, {2, "T" + id},
	} {
		m := [notifySize]byte(notifyMessage(c.kind, c.name))
		if _, _, ok, err := notifyFailure(&m); ok || err != nil {
			t.Fatalf("%d %q: %v %v", c.kind, c.name, ok, err)
		}
	}
	// Not of the format known: a type unknown, a string without its end.
	for _, m := range [][]byte{
		notifyMessage(0, "t"+id),
		notifyMessage(33, "t"+id),
		notifyMessage(1<<24|2, "t"+id),
	} {
		a := [notifySize]byte(m)
		if _, _, _, err := notifyFailure(&a); err == nil {
			t.Fatalf("type %d read", binary.BigEndian.Uint32(m))
		}
	}
	for _, field := range [][2]int{{4, 388}, {388, 452}, {452, 708}, {708, 768}} {
		m := [notifySize]byte(notifyMessage(2, "t"+id))
		for i := field[0]; i < field[1]; i++ {
			m[i] = 'a'
		}
		if _, _, _, err := notifyFailure(&m); err == nil {
			t.Fatalf("field %v without its end read", field)
		}
	}
}

// Messages are read whole, however charon cuts them in writing; one not of
// the format ends the reading, as a message cut by the end.
func TestReadNotify(t *testing.T) {
	var in []byte
	in = append(in, notifyMessage(2, "t0123456789ab")...)
	in = append(in, notifyMessage(20, "t0123456789ab")...)
	in = append(in, notifyMessage(24, "t0123456789ac")...)
	var got []notified
	failed := func(id string, f vpnvmv1.TunnelFailure) { got = append(got, notified{id, f}) }
	if err := readNotify(strings.NewReader(string(in)), failed); err != nil {
		t.Fatal(err)
	}
	want := []notified{
		{"0123456789ab", vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED},
		{"0123456789ac", vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("read %v", got)
	}
	got = nil
	bad := append(notifyMessage(99, "t0123456789ab"), notifyMessage(2, "t0123456789ab")...)
	if err := readNotify(strings.NewReader(string(bad)), failed); err == nil || got != nil {
		t.Fatalf("read past an unknown type: %v %v", err, got)
	}
	if err := readNotify(strings.NewReader(string(notifyMessage(2, "t0123456789ab")[:500])), failed); err == nil || got != nil {
		t.Fatalf("read a cut message: %v %v", err, got)
	}
}

// On a socket as charon's, written in pieces: each failure is told to the
// tunnels; closed by this agent, the subscription ends without a word.
func TestWatchNotify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "charon.enfy")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		m := notifyMessage(3, "t0123456789ab")
		for _, piece := range [][]byte{m[:3], m[3:400], m[400:]} {
			_, _ = c.Write(piece)
			time.Sleep(10 * time.Millisecond)
		}
		served <- c
	}()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	tun := &tunnels{}
	done := make(chan struct{})
	go func() {
		tun.watchNotify(conn)
		close(done)
	}()
	c := <-served
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for tun.failure("0123456789ab") != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED {
		if time.Now().After(deadline) {
			t.Fatal("failure not told")
		}
		time.Sleep(10 * time.Millisecond)
	}
	tun.notify = conn
	tun.closeNotify()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("subscription not ended")
	}
	if tun.notify != nil {
		t.Fatal("subscription kept")
	}
}
