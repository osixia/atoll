package main

import (
	"bytes"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnlyAtollSoundRelayProfile(t *testing.T) {
	for _, label := range []string{"osixia-atoll-sound-relay (enforce)\n", "osixia-atoll-sound-relay (complain)\n"} {
		if !confined(label) {
			t.Errorf("refused %q", label)
		}
	}
	for _, label := range []string{
		"", "unconfined\n", "osixia-atoll-audio (enforce)\n", "osixia-atoll-sound-relay//&unconfined (enforce)\n",
		"osixia-atoll-sound-relay (enforce)\nother\n",
	} {
		if confined(label) {
			t.Errorf("accepted %q", label)
		}
	}
}

func TestOnlyFreshRelayAccount(t *testing.T) {
	const name = "atoll-s0123456789abcdef01234567"
	if !identity(name, 61200, []int{61200}) {
		t.Fatal("refused the account of the unit")
	}
	for _, c := range []struct {
		name   string
		uid    int
		groups []int
	}{
		{name, 1000, nil}, {name, 61200, []int{61200, 1000}}, {"atoll-r0123456789abcdef01234567", 61200, nil},
		{"atoll-s0123456789abcdef0123456z", 61200, nil}, {"atoll-s0123", 61200, nil},
	} {
		if identity(c.name, c.uid, c.groups) {
			t.Errorf("accepted %+v", c)
		}
	}
}

// What the session queued before the relay started never reaches the
// islet; what comes after passes as is, and the relay ends with the session.
func TestMicrophoneDropsWhatCameBefore(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	session := os.NewFile(uintptr(pair[0]), "session")
	relayEnd := os.NewFile(uintptr(pair[1]), "relay")
	defer session.Close()
	if !kind(pair[1], unix.S_IFSOCK) || kind(pair[1], unix.S_IFIFO) {
		t.Fatal("socket not told")
	}
	if _, err := session.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	discard(pair[1], 1<<20)
	if _, err := session.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Shutdown(pair[0], unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := relay(relayEnd, &out); err == nil || out.String() != "after" {
		t.Fatalf("relayed %q, %v", out.String(), err)
	}
}
