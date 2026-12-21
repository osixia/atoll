package main

import (
	"errors"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/usbfiles"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
)

// keyFilesIdle ends the task once osixia-atoll-agent asks nothing more; it
// closes the connection itself sooner (computer_files.go).
const keyFilesIdle = time.Minute

// keyFilesLock is held by the task alone: one at a time mounts the keys,
// a former one, left by an osixia-atoll-agent that restarted, ending first.
const keyFilesLock = "/run/osixia-atoll/key-files.lock"

// serveKeyFiles reads and writes the files of the keys while the computer
// holds the USB (OPERATION_KEY_FILES, ARCHITECTURE.md 11.6.1, « Fichiers »),
// for osixia-atoll-agent, which cannot mount. The request carries nothing
// else: the keys, the paths and the content come in the requests of files,
// checked by usbfiles as those of the USB VM.
func serveKeyFiles(conn net.Conn, request *vaultv1.Request) {
	refuse := func(why string, err error) {
		log.Printf("key files: %s: %v", why, err)
		_ = frame.Write(conn, &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, agentipc.MaxSize)
	}
	if !proto.Equal(request, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_KEY_FILES}) {
		refuse("request", errors.New("fields other than the operation"))
		return
	}
	lock, err := os.OpenFile(keyFilesLock, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		refuse("lock", err)
		return
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		refuse("lock", err)
		return
	}
	store, err := usbfiles.NewComputer()
	if err != nil {
		refuse("mount namespace", err)
		return
	}
	if err := frame.Write(conn, &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, agentipc.MaxSize); err != nil {
		log.Printf("key files: answer: %v", err)
		return
	}
	if err := usbfiles.ServeHost(conn, store, keyFilesIdle); err != nil {
		log.Printf("key files: %v", err)
	}
}
