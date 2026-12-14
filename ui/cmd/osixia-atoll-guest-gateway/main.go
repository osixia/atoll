// Command osixia-atoll-guest-gateway receives guest agent messages and forwards validated
// events to the Wails backend. See internal/gateway.
//
// A system service under its own account (ARCHITECTURE.md 7.1,
// osixia-atoll-guest-gateway.service): systemd gives it the socket of the
// interface, which osixia-atoll-agent gives to the account it serves. For a
// prototype of development only (scripts/dev.sh), it makes its socket itself,
// for the account --ui-uid.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/osixia/atoll/ui/internal/gateway"
)

// serviceSocket is the socket of the interface of the service
// (agentipc.GuestGatewaySocket, not imported: the gateway links no code of
// osixia-atoll-agent).
const serviceSocket = "/run/osixia-atoll/guest-gateway.sock"

func main() {
	guestAgentDir := flag.String("guest-agent-dir", "/run/osixia-atoll/guest-agent", "directory holding one channel directory per instance")
	managedDir := flag.String("managed-guest-agent-dir", "/run/osixia-atoll/guest-agent", "directory of the channels of the islets piloted by osixia-atoll-agent; empty for none")
	listen := flag.String("listen", serviceSocket, "SOCK_SEQPACKET socket for the Wails backend: given by systemd, or made here with --ui-uid")
	uiUID := flag.String("ui-uid", "", "development only: the socket is made here, for this user ID")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	if os.Geteuid() == 0 {
		log.Fatal("the guest gateway must not run as root")
	}
	ln, account, err := listener(*listen, *uiUID)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	g := &gateway.Gateway{GuestAgentDir: *guestAgentDir, ManagedDir: *managedDir, Account: account}
	if *uiUID == "" {
		go gateway.WatchSocket(ctx, *listen, g.Recheck)
	}
	log.Printf("watching %s and %s, serving %s", *guestAgentDir, *managedDir, *listen)
	if err := g.Run(ctx, ln); err != nil {
		log.Fatal(err)
	}
}

// listener is the socket of the interface and who may connect to it: from
// systemd, the account it is given to (gateway.SocketOwner); made here,
// uid alone.
func listener(path, uid string) (*net.UnixListener, func() (uint32, bool), error) {
	if uid == "" {
		ln, err := activated()
		return ln, gateway.SocketOwner(path), err
	}
	id, err := strconv.ParseUint(uid, 10, 32)
	if err != nil {
		return nil, nil, errors.New("--ui-uid must be a user ID")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, nil, err
	}
	return ln, func() (uint32, bool) { return uint32(id), true }, nil
}

// activated is the one socket systemd passes (sd_listen_fds, file
// descriptor 3), a SOCK_SEQPACKET Unix socket.
func activated() (*net.UnixListener, error) {
	pid, fds := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_PID")
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_FDNAMES")
	if pid != strconv.Itoa(os.Getpid()) || fds != "1" {
		return nil, errors.New("no socket from systemd (osixia-atoll-guest-gateway.socket); --ui-uid for development")
	}
	syscall.CloseOnExec(3)
	file := os.NewFile(3, "interface")
	defer file.Close()
	ln, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	unix, ok := ln.(*net.UnixListener)
	if !ok || unix.Addr().Network() != "unixpacket" {
		ln.Close()
		return nil, errors.New("the socket from systemd is not a SOCK_SEQPACKET Unix socket")
	}
	return unix, nil
}
