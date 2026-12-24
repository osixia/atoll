package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// Each stream has an account of its own, never that of the sound nor of
// another stream, lent again only once nothing of it is left.
func TestRedirectAccounts(t *testing.T) {
	var ended []uint32
	left := map[uint32]bool{}
	a := accounts{first: firstRedirectUID, count: 3, end: func(uid uint32) error {
		ended = append(ended, uid)
		if left[uid] {
			return errors.New("processes left")
		}
		return nil
	}}
	take := func() uint32 {
		t.Helper()
		uid, err := a.take()
		if err != nil {
			t.Fatal(err)
		}
		return uid
	}
	one, two, three := take(), take(), take()
	if one == two || two == three || one == three || slices.Contains([]uint32{one, two, three}, soundUID) {
		t.Fatalf("accounts shared: %d %d %d", one, two, three)
	}
	if uid, err := a.take(); err == nil {
		t.Fatalf("a fourth account: %d", uid)
	}
	a.release(two)
	if !slices.Equal(ended, []uint32{two}) {
		t.Fatalf("given back with its processes: %v", ended)
	}
	if again := take(); again != two {
		t.Fatalf("lent %d, not the one given back", again)
	}
	left[three] = true
	a.release(three)
	if uid, err := a.take(); err == nil {
		t.Fatalf("account %d lent with processes left", uid)
	}
	if redirectAccounts.first <= soundUID || redirectAccounts.first+redirectAccounts.count > 65534 {
		t.Fatal("the range of the streams")
	}
}

func TestProcessesOf(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	mine, err := processesOf("/proc", uint32(os.Getuid()))
	if err != nil || !slices.Contains(mine, cmd.Process.Pid) || !slices.Contains(mine, os.Getpid()) {
		t.Fatalf("%v, %v", mine, err)
	}
	if other, err := processesOf("/proc", firstRedirectUID); err != nil || len(other) != 0 {
		t.Fatalf("%v, %v", other, err)
	}
}

// Only the program of the stream connects to it, any other of the VM being
// able to reach the loopback.
func TestAcceptOnlyItsAccount(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, c := range []struct {
		uid uint32
		ok  bool
	}{{uint32(os.Getuid()), true}, {uint32(os.Getuid()) + 1, false}} {
		client, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn, err := acceptFrom(l, c.uid)
		if (err == nil) != c.ok {
			t.Fatalf("account %d: %v", c.uid, err)
		}
		if conn != nil {
			conn.Close()
		}
		client.Close()
	}
}
