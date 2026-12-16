// Command osixia-atoll-fetch downloads one file of a catalog for osixia-atoll-ui
// (ARCHITECTURE.md 12.9), confined before it reads the network:
// the request on its standard input, the file to write as descriptor 3,
// where it is on its standard output, one line at a time. It is static,
// without cgo, so that its confinement holds for each of its threads.
//
// osixia-atoll-fetch -check confines itself, then tries what it must not be able
// to do, and tells what held.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/osixia/atoll/ui/internal/fetch"
	"golang.org/x/sys/unix"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("osixia-atoll-fetch: ")
	if len(os.Args) == 2 && os.Args[1] == "-check" {
		os.Exit(check())
	}
	if len(os.Args) == 2 && os.Args[1] == "--system" {
		if err := runSystem(); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal("system download failed")
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--mdm" {
		if err := runMDM(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("usage: osixia-atoll-fetch < request 3<> file")
	}
	os.Exit(run())
}

// Descriptor 3 is a private channel in this mode, never a download file.
// The peer credentials alone cannot authorize use of the computer's identity.
func runMDM() error {
	const fd = 3
	if !agentChannel(fd) {
		return errors.New("missing private agent channel")
	}
	if os.Geteuid() == 0 {
		return errors.New("MDM transport must run unprivileged")
	}
	if _, err := fetch.Confine(0); err != nil {
		return err
	}
	// No network or signing request until the device API and its
	// authentication protocol are defined (ARCHITECTURE.md 6.1.1, 7.3).
	return errors.New("MDM exchange unavailable")
}

func agentChannel(fd int) bool {
	addr, err := unix.Getpeername(fd)
	if _, ok := addr.(*unix.SockaddrUnix); err != nil || !ok {
		return false
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	return err == nil && peer.Uid == 0 && peer.Pid > 0
}

func fail(reason string, err error) int {
	log.Print(err)
	_ = fetch.Encode(os.Stdout, fetch.Report{Reason: reason})
	return 1
}

func run() int {
	out := os.NewFile(3, "file")
	if out == nil {
		return fail(fetch.ReasonInvalid, errors.New("no file to write"))
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, fetch.MaxRequest+1))
	if err != nil || len(raw) > fetch.MaxRequest {
		return fail(fetch.ReasonInvalid, errors.Join(err, errors.New("request")))
	}
	var r fetch.Request
	if err := strictjson.Unmarshal(raw, &r); err != nil {
		return fail(fetch.ReasonInvalid, errors.Join(err, errors.New("request")))
	}
	if err := r.Validate(); err != nil {
		return fail(fetch.ReasonInvalid, err)
	}
	// The certificates are read now: no file opens once confined.
	roots, err := x509.SystemCertPool()
	if err != nil {
		return fail(fetch.ReasonInvalid, fmt.Errorf("certificates: %w", err))
	}
	confined, err := fetch.Confine(r.Total())
	if err != nil {
		return fail(fetch.ReasonInvalid, err)
	}
	if confined.Landlock == 0 {
		log.Print("without Landlock: the disk is not closed to this process")
	} else if !confined.Network {
		log.Printf("Landlock %d: connections not limited to port 443", confined.Landlock)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	report := func(rep fetch.Report) { _ = fetch.Encode(os.Stdout, rep) }
	if err := fetch.Run(ctx, fetch.Client(roots, r.Auth), out, r, report, log.Printf); err != nil {
		reason := fetch.ReasonNetwork
		var e *fetch.Error
		if errors.As(err, &e) {
			reason = e.Reason
		}
		return fail(reason, err)
	}
	return 0
}

// check confines this process as a download would be, then tries to read
// a file, to start a program, to reach a socket of this computer and a port
// other than 443: each must fail.
func check() int {
	confined, err := fetch.Confine(1 << 20)
	if err != nil {
		log.Print(err)
		return 1
	}
	fmt.Printf("landlock %d network %v\n", confined.Landlock, confined.Network)
	failed := 0
	try := func(what string, err error) {
		if err == nil {
			fmt.Printf("%s: NOT REFUSED\n", what)
			failed++
			return
		}
		fmt.Printf("%s: refused (%v)\n", what, err)
	}
	_, err = os.ReadFile("/etc/passwd")
	if confined.Landlock > 0 {
		try("read /etc/passwd", err)
	}
	_, err = os.Create("/tmp/osixia-atoll-fetch-check")
	if confined.Landlock > 0 {
		try("create a file", err)
	}
	try("start a program", syscall.Exec("/bin/true", []string{"true"}, nil))
	_, err = syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	try("unix socket", err)
	if confined.Network {
		// Landlock refuses the connection before any packet.
		_, err = net.Dial("tcp", "127.0.0.1:80")
		try("port 80", err)
	}
	if failed > 0 {
		return 1
	}
	return 0
}
