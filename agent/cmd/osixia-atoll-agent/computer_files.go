package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
)

// computerFiles reads the files of the keys on the computer while it holds
// the USB, the basic protection (ARCHITECTURE.md 11.6.1, « Fichiers », and
// 11.6.5). osixia-atoll-agent has no right to mount: osixia-atoll-vault does
// it for the time of a task (OPERATION_KEY_FILES), in a mount namespace of
// its own, as the USB VM does (usbfiles), and answers the same requests of
// files on the connection that started it, checked here as those of the USB
// VM. It writes there too (usbfiles.Store.Write), mounted for the time of a
// part only: an accepted risk of the session added to a Linux.
type computerFiles struct {
	// dial opens a connection to osixia-atoll-vault.
	dial func(ctx context.Context) (net.Conn, error)
	// mu holds the connection, one request at a time, and the keys
	// being given to an islet (Transfer).
	mu          sync.Mutex
	conn        net.Conn
	idle        *time.Timer
	transferred map[string]int
}

// Bounds of the task: the time of an answer, as from the USB VM, and how
// long the connection stays without request, a little longer than a file
// read by parts stays open there (usbfiles.keptFor).
const (
	computerFilesWithin = 20 * time.Second
	computerFilesIdle   = 15 * time.Second
)

func newComputerFiles() *computerFiles {
	return &computerFiles{dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", vaultSocket)
	}}
}

var (
	errComputerFiles   = errors.New("Les clés USB ne peuvent pas être lues sur cet ordinateur.")
	errComputerSilent  = errors.New("Les clés USB n’ont pas répondu. Réessayez.")
	errComputerRefused = errors.New("Ce fichier ne peut pas être lu.")
)

// open starts the task, with c.mu held.
func (c *computerFiles) open() error {
	if c.conn != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), computerFilesWithin)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		log.Printf("usb: the keys of the computer not read: %v", err)
		return errComputerFiles
	}
	_ = conn.SetDeadline(time.Now().Add(computerFilesWithin))
	var started vaultv1.Response
	err = frame.Write(conn, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_KEY_FILES}, 64)
	if err == nil {
		err = frame.Read(conn, &started, 64, nil)
	}
	if err == nil && started.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		err = fmt.Errorf("task refused: %s", started.Outcome)
	}
	if err != nil {
		conn.Close()
		log.Printf("usb: the keys of the computer not read: %v", err)
		return errComputerFiles
	}
	c.conn = conn
	return nil
}

// close ends the task, with c.mu held.
func (c *computerFiles) close() {
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

// ask sends request to the task and reads its answer, with c.mu held. The
// task ends after any failure, and a while after the last request.
func (c *computerFiles) ask(request *usbvmv1.HostRequest, answer proto.Message) error {
	if err := c.open(); err != nil {
		return err
	}
	if c.idle != nil {
		c.idle.Stop()
	}
	_ = c.conn.SetDeadline(time.Now().Add(computerFilesWithin))
	err := frame.Write(c.conn, request, usbvm.MaxFile)
	if err == nil {
		err = frame.Read(c.conn, answer, usbvm.MaxFile, nil)
	}
	if err != nil {
		log.Printf("usb: files of the computer: %v", err)
		c.close()
		return errComputerSilent
	}
	conn := c.conn
	c.idle = time.AfterFunc(computerFilesIdle, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.conn == conn {
			c.close()
		}
	})
	return nil
}

// Files lists the files of the keys of the computer, as usbvm.Manager.Files.
func (c *computerFiles) Files(extensions []string, maxSize uint64) ([]*usbvmv1.File, []string, error) {
	var list usbvmv1.FileList
	c.mu.Lock()
	err := c.ask(&usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ListFiles{ListFiles: &usbvmv1.ListFiles{Extensions: extensions, MaxSize: maxSize}}}, &list)
	c.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if len(list.Files) > 256 || len(list.Unreadable) > 127 {
		return nil, nil, errComputerSilent
	}
	for _, f := range list.Files {
		if usbvm.CheckFile(f.BusId, f.Path) != nil || f.Size > maxSize ||
			!slices.ContainsFunc(extensions, func(e string) bool { return strings.HasSuffix(strings.ToLower(f.Path), e) }) {
			return nil, nil, errComputerSilent
		}
	}
	if slices.ContainsFunc(list.Unreadable, func(b string) bool { return !usbvm.ValidBusID(b) }) {
		return nil, nil, errComputerSilent
	}
	for _, f := range list.Files {
		f.BusId = c.ref(f.BusId)
	}
	for i, b := range list.Unreadable {
		list.Unreadable[i] = c.ref(b)
	}
	return list.Files, list.Unreadable, nil
}

// ref is the reference of the key busID plugged in now (agentipc.USBRef).
func (c *computerFiles) ref(busID string) string {
	return agentipc.USBRef(busID, agentipc.HostUSBMark(hostUSBRoot, busID))
}

// same gives the name on its bus of the key ref, if it is the one plugged
// in there now. Read before and after an operation, it stayed throughout:
// its address is new at each plugging in.
func (c *computerFiles) same(ref string) (string, error) {
	busID, mark := agentipc.CutUSBRef(ref)
	switch now := agentipc.HostUSBMark(hostUSBRoot, busID); {
	case now == "" || !usbvm.ValidBusID(busID):
		return busID, usbvm.ErrGone
	case now != mark:
		return busID, usbvm.ErrOther
	}
	return busID, nil
}

// ReadFile reads the file filePath of the key ref, at most maxSize bytes.
func (c *computerFiles) ReadFile(ref, filePath string, maxSize uint64) ([]byte, error) {
	if err := usbvm.CheckFile(ref, filePath); err != nil || maxSize > usbvm.MaxFile-1024 {
		return nil, errComputerRefused
	}
	return c.content(&usbvmv1.ReadFile{BusId: ref, Path: filePath, MaxSize: maxSize}, maxSize)
}

// ReadPart reads length bytes at most of filePath from offset.
func (c *computerFiles) ReadPart(ref, filePath string, offset uint64, length uint32) ([]byte, error) {
	if err := usbvm.CheckFile(ref, filePath); err != nil || length == 0 || uint64(length) > usbvm.MaxFile-1024 {
		return nil, errComputerRefused
	}
	return c.content(&usbvmv1.ReadFile{BusId: ref, Path: filePath, Offset: offset, Length: length}, uint64(length))
}

func (c *computerFiles) content(r *usbvmv1.ReadFile, max uint64) ([]byte, error) {
	ref := r.BusId
	busID, err := c.same(ref)
	if err != nil {
		return nil, err
	}
	r.BusId = busID
	var content usbvmv1.FileContent
	c.mu.Lock()
	err = c.ask(&usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ReadFile{ReadFile: r}}, &content)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if content.Error != "" || uint64(len(content.Data)) > max {
		log.Printf("usb: read %s: %.200q", r.Path, content.Error)
		return nil, errors.New("Ce fichier ne peut pas être lu. Vérifiez la clé, puis réessayez.")
	}
	if _, err := c.same(ref); err != nil {
		return nil, err
	}
	return content.Data, nil
}

// Transfer keeps the key bus from being written while it is given to an
// islet, until the function it gives is called; a writing of a part under
// way ends first.
func (c *computerFiles) Transfer(bus string) (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transferred == nil {
		c.transferred = make(map[string]int)
	}
	c.transferred[bus]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.transferred[bus]--
		if c.transferred[bus] == 0 {
			delete(c.transferred, bus)
		}
	}, nil
}

// NewWrite begins a writing on the key ref of the computer, as
// usbvm.Manager.NewWrite. A key given to an islet left its driver: none is
// held among those the task sees.
func (c *computerFiles) NewWrite(ref, dir string) (*usbvm.Write, error) {
	busID, err := c.same(ref)
	if err != nil {
		return nil, err
	}
	send := func(part *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.transferred[part.BusId] != 0 {
			return &usbvmv1.FileWritten{Error: "USB device transferred"}, nil
		}
		var written usbvmv1.FileWritten
		if err := c.ask(&usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_WriteFile{WriteFile: part}}, &written); err != nil {
			return nil, err
		}
		return &written, nil
	}
	return usbvm.NewWrite(send, func() error { _, err := c.same(ref); return err }, busID, dir)
}
