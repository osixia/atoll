package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The accounts of the programs that read a device (ARCHITECTURE.md 11.6.1):
// one per stream of usbredirect, another for the sound, which plays and
// records on nodes of one card. Each owns the nodes it serves only: taken
// over by its device, a program neither reaches the node, the memory nor the
// stream of another.
const (
	soundUID         = 64000
	firstRedirectUID = 64100
	maxRedirects     = 64
)

// accounts lends count accounts from first, each to one stream at a time.
type accounts struct {
	first, count uint32
	mu           sync.Mutex
	taken        map[uint32]bool
	// end ends every process of an account, an error if one may be left;
	// endProcesses but in tests.
	end func(uint32) error
}

var redirectAccounts = accounts{first: firstRedirectUID, count: maxRedirects, end: endProcesses}

func (a *accounts) take() (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for uid := a.first; uid < a.first+a.count; uid++ {
		if !a.taken[uid] {
			if a.taken == nil {
				a.taken = map[uint32]bool{}
			}
			a.taken[uid] = true
			return uid, nil
		}
	}
	return 0, errors.New("too many devices redirected")
}

// release gives uid back, its processes ended: one that may have left any
// behind is never lent again while the VM runs.
func (a *accounts) release(uid uint32) {
	if err := a.end(uid); err != nil {
		log.Printf("redirect: account %d not lent again: %v", uid, err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.taken, uid)
}

// endProcesses kills every process of uid, until none is left: usbredirect
// starts none, but a device that took it over may have.
func endProcesses(uid uint32) error {
	for range 50 {
		left, err := processesOf("/proc", uid)
		if err != nil {
			return err
		}
		if len(left) == 0 {
			return nil
		}
		for _, pid := range left {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("processes left")
}

// processesOf are the processes of proc, dead ones apart, one of whose user
// identifiers is uid.
func processesOf(proc string, uid uint32) ([]int, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	var found []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile(proc + "/" + e.Name() + "/status")
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		has, dead := false, false
		for line := range strings.Lines(string(status)) {
			fields := strings.Fields(line)
			switch {
			case len(fields) > 1 && fields[0] == "State:":
				dead = fields[1] == "Z" || fields[1] == "X"
			case len(fields) > 1 && fields[0] == "Uid:":
				for _, f := range fields[1:] {
					has = has || f == strconv.FormatUint(uint64(uid), 10)
				}
			}
		}
		if has && !dead {
			found = append(found, pid)
		}
	}
	return found, nil
}

// acceptFrom accepts on l, of the loopback, the connection of a process of
// uid: any program of the VM can connect there, and the stream is that of one
// device only.
func acceptFrom(l net.Listener, uid uint32) (net.Conn, error) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return nil, err
		}
		owner, err := connectionOwner("/proc/net/tcp", conn.RemoteAddr(), conn.LocalAddr())
		if err == nil && owner == uid {
			return conn, nil
		}
		conn.Close()
		log.Printf("redirect: connection of another account refused: %d, %v", owner, err)
	}
}

// connectionOwner is the account of the socket from local to remote, IPv4,
// in table, of the format of /proc/net/tcp.
func connectionOwner(table string, local, remote net.Addr) (uint32, error) {
	from, err := socketName(local)
	if err != nil {
		return 0, err
	}
	to, err := socketName(remote)
	if err != nil {
		return 0, err
	}
	b, err := os.ReadFile(table)
	if err != nil {
		return 0, err
	}
	for line := range bytes.Lines(b) {
		f := strings.Fields(string(line))
		if len(f) > 7 && f[1] == from && f[2] == to {
			uid, err := strconv.ParseUint(f[7], 10, 32)
			return uint32(uid), err
		}
	}
	return 0, errors.New("connection not found")
}

// socketName writes a as /proc/net/tcp does: the address as the integer the
// kernel holds, the port.
func socketName(a net.Addr) (string, error) {
	p, err := netip.ParseAddrPort(a.String())
	if err != nil || !p.Addr().Is4() {
		return "", fmt.Errorf("address %v", a)
	}
	ip := p.Addr().As4()
	return fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(ip[:]), p.Port()), nil
}
