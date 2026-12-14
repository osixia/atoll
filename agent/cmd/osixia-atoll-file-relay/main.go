// Command osixia-atoll-file-relay passes one send between islets (ARCHITECTURE.md 11.7).
//
// osixia-atoll-agent has systemd start it, as a transient service, for a single send
// it allowed: in an empty root, under its own account, in new network, mount
// and IPC namespaces, memory and tasks bounded, with the host ends of the two
// files ports as descriptors 3 (source) and 4 (destination), and a pipe for
// its reports as descriptor 5. Before reading
// any byte of a guest, it checks that identity, gives up any privilege and
// restricts its system calls; then it passes the send and ends.
// With --clipboard, descriptors 3 and 4 are the source and private control
// socket. The destination arrives later on that control socket, after the
// agent authorizes delivery. All clipboard contents stay in this process.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"log"
	"net"
	"os"

	"github.com/osixia/atoll/agent/internal/clipboardrelay"
	"github.com/osixia/atoll/agent/internal/filerelay"
	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/agent/internal/guestupdate"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
)

// UID is the account of the relay, osixia-atoll-relay, which owns nothing on
// the host (agent/deploy/osixia-atoll.sysusers).
const UID = 64010

// MaxReport bounds a report frame.
const MaxReport = 256

func main() {
	log.SetFlags(0)
	textMode := flag.Bool("clipboard", false, "relay one bounded text instead of files")
	urlMode := flag.Bool("clipboard-url", false, "open one web address in a guest")
	inspectMode := flag.Bool("clipboard-inspect", false, "report whether the copied text is a web address")
	updateMode := flag.Bool("guest-update", false, "send one signed guest update")
	updateKey := flag.String("update-key", "", "pinned public Ed25519 key, hexadecimal")
	offer := flag.Uint("offer", 0, "identifier of the offer of the source")
	source := flag.String("source", "", "name of the source islet, as the destination stores it")
	items := flag.Uint("items", 0, "chosen items")
	fileCount := flag.Uint("files", 0, "files")
	folders := flag.Uint("folders", 0, "folders")
	size := flag.Uint64("size", 0, "bytes")
	limit := flag.Uint64("limit", files.DefaultMaxTotalSize, "largest send the policy allows, in bytes")
	flag.Parse()
	if err := vminit.RestrictProcess(UID); err != nil {
		log.Fatalf("osixia-atoll-file-relay: %v", err)
	}
	if *updateMode {
		key, err := hex.DecodeString(*updateKey)
		if flag.NFlag() != 2 || flag.NArg() != 0 || err != nil || len(key) != ed25519.PublicKeySize {
			os.Exit(1)
		}
		pkg := os.NewFile(3, "signed-update")
		dst := port(4)
		reports := os.NewFile(5, "update-result")
		status, _ := guestupdate.Run(pkg, dst, ed25519.PublicKey(key))
		_ = frame.Write(reports, &updatev1.Reply{Status: status}, 64)
		return
	}
	if *textMode || *urlMode || *inspectMode {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			os.Exit(1)
		}
		// The same executable, identity, empty root, seccomp and systemd limits
		// as files. Never log decoder errors that could contain text.
		mode := "clipboard"
		if *urlMode {
			mode = "clipboard-url"
		}
		if *inspectMode {
			mode = "clipboard-inspect"
		}
		if clipboardrelay.RunMode(port(3), port(4), mode) != nil {
			os.Exit(1)
		}
		return
	}
	send := filerelay.Send{OfferID: uint32(*offer), SourceName: *source,
		Totals: files.Totals{Items: uint32(*items), Files: uint32(*fileCount), Folders: uint32(*folders), Size: *size}}
	if *offer == 0 || *offer > 1<<32-1 || *items > 1<<32-1 || *fileCount > 1<<32-1 || *folders > 1<<32-1 {
		log.Fatal("osixia-atoll-file-relay: bad arguments")
	}
	if err := files.CheckName(send.SourceName); err != nil {
		log.Fatalf("osixia-atoll-file-relay: %v", err)
	}
	if err := send.Totals.Check(*limit); err != nil {
		log.Fatalf("osixia-atoll-file-relay: %v", err)
	}
	src, dst := port(3), port(4)
	reports := os.NewFile(5, "reports")
	write := func(r *filerelayv1.Report) {
		if err := frame.Write(reports, r, MaxReport); err != nil {
			// osixia-atoll-agent went away: nothing to pass to any more.
			os.Exit(1)
		}
	}
	result := filerelay.Run(src, dst, send, func(p *filerelayv1.Progress) {
		write(&filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: p}})
	})
	write(&filerelayv1.Report{Body: &filerelayv1.Report_Result{Result: result}})
}

func port(fd uintptr) *net.UnixConn {
	f := os.NewFile(fd, "port")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		log.Fatalf("osixia-atoll-file-relay: descriptor %d: %v", fd, err)
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		log.Fatalf("osixia-atoll-file-relay: descriptor %d is not a Unix socket", fd)
	}
	return u
}
