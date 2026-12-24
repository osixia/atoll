package usbvm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"google.golang.org/protobuf/proto"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
)

// Bounds of what the VM may answer about files (cmd/osixia-atoll-usbvm-agent/files.go).
const (
	maxFiles    = 256
	maxPath     = 255
	filesWithin = 20 * time.Second
)

// errHeld refuses the files of a key given to an environment, which only
// serves it (ARCHITECTURE.md 10.4).
var errHeld = errors.New("Cette clé est utilisée dans un îlot. Retirez-la de l’îlot pour vous en servir ici.")

// ErrGone refuses what is asked for a device no longer plugged in, ErrOther
// when another is on its socket, or the same one plugged in again.
var (
	ErrGone  = errors.New("Ce périphérique n’est plus branché.")
	ErrOther = errors.New("Ce périphérique a été débranché ou remplacé. Vérifiez celui qui est branché, puis réessayez.")
)

// Files lists the files of the storage devices of the VM that no environment
// holds, whose name ends with one of extensions and whose size is at most
// maxSize, and those none of whose partitions it could read. The names come
// from the devices: they tell nothing of the content.
func (m *Manager) Files(extensions []string, maxSize uint64) (files []*usbvmv1.File, unreadable []string, err error) {
	var list usbvmv1.FileList
	if err := m.ask("", &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ListFiles{ListFiles: &usbvmv1.ListFiles{Extensions: extensions, MaxSize: maxSize}}}, &list); err != nil {
		return nil, nil, err
	}
	if len(list.Files) > maxFiles || len(list.Unreadable) > maxDevices {
		return nil, nil, agentipc.Explain("usbvm: files of the keys", "Les fichiers de vos clés USB n’ont pas pu être lus. Vérifiez les clés, puis réessayez.", errors.New("too many files"))
	}
	listed, err := CheckFiles(list.Files, extensions, maxSize)
	if err != nil {
		return nil, nil, agentipc.Explain("usbvm: files of the keys", "Les fichiers de vos clés USB n’ont pas pu être lus. Vérifiez les clés, puis réessayez.", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range listed {
		if m.held(f.BusId) {
			continue
		}
		f.BusId = m.ref(f.BusId)
		files = append(files, f)
	}
	for _, busID := range list.Unreadable {
		if !ValidBusID(busID) {
			return nil, nil, agentipc.Explain("usbvm: files of the keys", "Les fichiers de vos clés USB n’ont pas pu être lus. Vérifiez les clés, puis réessayez.", fmt.Errorf("device %q: invalid", busID))
		}
		if !m.held(busID) {
			unreadable = append(unreadable, m.ref(busID))
		}
	}
	return files, unreadable, nil
}

// ReadFile reads the file filePath of the storage device ref
// (agentipc.USBRef), at most maxSize bytes, unless an environment holds the
// device.
func (m *Manager) ReadFile(ref, filePath string, maxSize uint64) ([]byte, error) {
	if err := checkFile(ref, filePath); err != nil || maxSize > MaxFile-1024 {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	busID, err := m.free(ref)
	if err != nil {
		return nil, err
	}
	var content usbvmv1.FileContent
	if err := m.ask(ref, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ReadFile{ReadFile: &usbvmv1.ReadFile{BusId: busID, Path: filePath, MaxSize: maxSize}}}, &content); err != nil {
		return nil, err
	}
	if content.Error != "" || uint64(len(content.Data)) > maxSize {
		log.Printf("usbvm: read %s: %.200q", filePath, content.Error)
		return nil, errors.New("Ce fichier ne peut pas être lu. Vérifiez la clé, puis réessayez.")
	}
	if _, err := m.free(ref); err != nil {
		return nil, err
	}
	return content.Data, nil
}

// free gives the bus identifier of the device ref, still plugged in and in
// no environment.
func (m *Manager) free(ref string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.freeLocked(ref)
}

// freeLocked is free; the caller holds m.mu.
func (m *Manager) freeLocked(ref string) (string, error) {
	busID, err := m.same(ref)
	if err == nil && m.held(busID) {
		err = errHeld
	}
	return busID, err
}

// ReadPart reads at most length bytes of the file filePath of the storage
// device ref from offset, short at its end, unless an environment holds the
// device.
func (m *Manager) ReadPart(ref, filePath string, offset uint64, length uint32) ([]byte, error) {
	return m.readPart(ref, filePath, "", offset, length)
}

// ReadISOPart reads a single bounded part of an update file. Offsets
// refer to the member, never to the ISO containing it.
func (m *Manager) ReadISOPart(ref, filePath, member string, offset uint64, length uint32) ([]byte, error) {
	if !strings.EqualFold(path.Ext(filePath), ".iso") || !ValidUpdateMember(member) {
		return nil, errors.New("invalid ISO member")
	}
	return m.readPart(ref, filePath, member, offset, length)
}

func (m *Manager) readPart(ref, filePath, member string, offset uint64, length uint32) ([]byte, error) {
	if err := checkFile(ref, filePath); err != nil || length == 0 || uint64(length) > MaxFile-1024 {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	m.mu.Lock()
	busID, err := m.freeLocked(ref)
	cid := m.cid
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var content usbvmv1.FileContent
	if err := m.ask(ref, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ReadFile{ReadFile: &usbvmv1.ReadFile{BusId: busID, Path: filePath, IsoMember: member, Offset: offset, Length: length}}}, &content); err != nil {
		return nil, err
	}
	if content.Error != "" || uint64(len(content.Data)) > uint64(length) {
		log.Printf("usbvm: read %s: %.200q", filePath, content.Error)
		return nil, errors.New("Ce fichier ne peut pas être lu. Vérifiez la clé, puis réessayez.")
	}
	// A relay may have taken the device or the VM restarted during
	// the read, including while receiving the last part.
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cid != cid {
		return nil, errHeld
	}
	if _, err := m.freeLocked(ref); err != nil {
		return nil, err
	}
	return content.Data, nil
}

// held tells whether an environment holds the device busID, or whether it
// is no longer plugged. The caller holds m.mu.
func (m *Manager) held(busID string) bool {
	if m.relays[busID] != nil {
		m.prune()
	}
	return m.relays[busID] != nil || !slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID })
}

// ask sends request on a new stream to the VM and reads its answer. About
// the device ref, empty for none, it names that one to the VM under the same
// lock as it compares it: another that came since is not asked.
func (m *Manager) ask(ref string, request *usbvmv1.HostRequest, answer proto.Message) error {
	m.mu.Lock()
	if ref != "" {
		if _, err := m.same(ref); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	cid, passes := m.cid, m.passes().Files
	m.number(request)
	m.mu.Unlock()
	if !passes {
		return errClosed
	}
	vm, err := dialVM(cid, request)
	if err != nil {
		log.Printf("usbvm: files: %v", err)
		return errors.New("Les clés USB ne sont pas disponibles pour le moment. Réessayez dans un instant.")
	}
	defer vm.Close()
	_ = vm.SetDeadline(time.Now().Add(filesWithin))
	if err := frame.Read(vm, answer, MaxFile, nil); err != nil {
		log.Printf("usbvm: files: %v", err)
		return errors.New("Les clés USB n’ont pas répondu. Réessayez.")
	}
	// Closed meanwhile: what was read is not given.
	if !m.filesPass() {
		return errClosed
	}
	return nil
}

// checkFile bounds a path the VM declares: a partition, then a clean
// relative path, printable.
// CheckFile checks the path of a file of a key as Files gives it: its
// partition, then a path inside it.
func CheckFile(busID, filePath string) error { return checkFile(busID, filePath) }

// PrintablePath tells whether the name of a file can be shown. A file of a
// key named otherwise, by a no-break space for instance, is left out of its
// list, alone: the others stay readable.
func PrintablePath(filePath string) bool {
	return strings.IndexFunc(filePath, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func checkFile(ref, filePath string) error {
	if !PrintablePath(filePath) {
		return errors.New("invalid path")
	}
	return checkPlace(ref, filePath)
}

// CheckFiles checks a list of files asked by extensions and maxSize: one out
// of what was asked refuses it whole, one whose name does not print is left
// out alone.
func CheckFiles(list []*usbvmv1.File, extensions []string, maxSize uint64) (files []*usbvmv1.File, err error) {
	for _, f := range list {
		if checkPlace(f.BusId, f.Path) != nil || !ValidBusID(f.BusId) || f.Size > maxSize ||
			!slices.ContainsFunc(extensions, func(e string) bool { return strings.HasSuffix(strings.ToLower(f.Path), e) }) {
			return nil, errors.New("a file not asked for")
		}
		if PrintablePath(f.Path) {
			files = append(files, f)
		}
	}
	return files, nil
}

// checkPlace is checkFile whatever the name prints.
func checkPlace(ref, filePath string) error {
	busID, _ := agentipc.CutUSBRef(ref)
	partition, rel, ok := strings.Cut(filePath, "/")
	if !ValidBusID(busID) || !ok || len(filePath) > maxPath || partition == "" || path.Clean(rel) != rel ||
		rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return errors.New("invalid path")
	}
	return nil
}

// WriteFile writes data in a new file named name on the storage device
// ref, in a new folder dir at its root (dir-2 to dir-9 when taken), or at
// the root when dir is empty, unless an environment holds the device, and
// gives the path written, partition first. A name taken is not written
// over. Larger than MaxWrite, it goes in parts, under a hidden name until
// the last.
func (m *Manager) WriteFile(ref, dir, name string, data []byte) (string, error) {
	w, err := m.NewWrite(ref, dir)
	if err != nil {
		return "", err
	}
	return w.Write(name, data)
}

// Write is a writing of files on a key, in one folder, by the side that
// holds the USB: the USB VM (Manager.NewWrite), or the computer (NewWrite).
type Write struct {
	send         func(*usbvmv1.WriteFile) (*usbvmv1.FileWritten, error)
	held         func() error
	busID, dir   string
	partition    string
	diskSequence uint64
	newDir, done bool
	buffer       []byte
	OnWritten    func(int) // Bytes acknowledged by the VM after checking its reply.
}

// NewWrite begins a writing on the key ref, in a new folder dir, or at its
// root when dir is empty.
func (m *Manager) NewWrite(ref, dir string) (*Write, error) {
	update := UpdateFolder(dir)
	m.mu.Lock()
	busID, err := m.same(ref)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	cid := m.cid
	if !update && m.connected && cid != 0 && !m.held(busID) && m.writeAccess[busID] == 0 {
		if m.writeAccess == nil {
			m.writeAccess = make(map[string]uint64)
		}
		m.nextWriteAccess++
		m.writeAccess[busID] = m.nextWriteAccess
	}
	access := m.writeAccess[busID]
	m.mu.Unlock()
	send := func(part *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
		var written usbvmv1.FileWritten
		err := m.ask(ref, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_WriteFile{WriteFile: part}}, &written)
		return &written, err
	}
	held := func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, err := m.same(ref); err != nil {
			return err
		}
		if update && (m.cid != cid || !m.canWriteUpdate(busID)) ||
			!update && (access == 0 || access != m.writeAccess[busID] || m.cid != cid || m.held(busID)) {
			return errHeld
		}
		return nil
	}
	return NewWrite(send, held, busID, dir)
}

// NewWrite begins a writing whose parts send writes on the key busID; held
// tells why it stops: an environment holds the key, or it is another one.
func NewWrite(send func(*usbvmv1.WriteFile) (*usbvmv1.FileWritten, error), held func() error, busID, dir string) (*Write, error) {
	if !ValidBusID(busID) || (!ValidWriteDir(dir) && !UpdateFolder(dir)) {
		return nil, errors.New("Ce fichier ne peut pas être écrit.")
	}
	return &Write{send: send, held: held, busID: busID, dir: dir, newDir: dir != ""}, nil
}

// Dir is the folder written, as the key names it, once a file is.
func (w *Write) Dir() string {
	if w.partition == "" || w.dir == "" {
		return w.partition
	}
	return w.partition + "/" + w.dir
}

// Only the first acknowledgement of a name may add a collision suffix.
func matchesWriteName(want, got, ext string, first bool) bool {
	if got == want {
		return true
	}
	if !first || !strings.HasSuffix(got, ext) {
		return false
	}
	suffix, ok := strings.CutPrefix(strings.TrimSuffix(got, ext), strings.TrimSuffix(want, ext)+"-")
	return ok && len(suffix) == 1 && suffix[0] >= '2' && suffix[0] <= '9'
}

// Write writes the file name with data and gives its path, partition first.
func (w *Write) Write(name string, data []byte) (string, error) {
	if len(data) == 0 || len(data) > 17<<20 {
		return "", errors.New("Ce fichier ne peut pas être écrit.")
	}
	return w.WriteReader(name, bytes.NewReader(data), int64(len(data)))
}

// WriteReader streams a bounded file. The final part alone publishes it.
func (w *Write) WriteReader(name string, source io.Reader, size int64) (string, error) {
	update := UpdateFolder(w.dir)
	if w.done || size <= 0 || size > MaxWritten || (!update && !ValidWriteName(name)) || (update && uint64(size) > UpdateLimit(w.dir, name)) {
		return "", errors.New("Ce fichier ne peut pas être écrit.")
	}
	if err := w.held(); err != nil {
		return "", err
	}
	var writtenPath string
	buffer := w.buffer
	if buffer == nil {
		buffer = make([]byte, MaxWrite)
		if update {
			w.buffer = buffer
		}
	}
	for offset := int64(0); offset < size; {
		n := int(min(int64(MaxWrite), size-offset))
		if _, err := io.ReadFull(source, buffer[:n]); err != nil {
			return "", err
		}
		end := offset + int64(n)
		if end == size {
			var extra [1]byte
			n, err := source.Read(extra[:])
			if n != 0 || err == nil {
				return "", errors.New("La taille du fichier a changé.")
			}
			if err != io.EOF {
				return "", err
			}
		}
		part := &usbvmv1.WriteFile{BusId: w.busID, Name: name, Data: buffer[:n], Offset: uint64(offset), Last: end == size}
		offset = end
		part.Dir, part.NewDir = w.dir, w.newDir
		if !update {
			part.Partition, part.DiskSequence = w.partition, w.diskSequence
			part.ChoosePartition = w.partition == ""
		}
		if err := w.held(); err != nil {
			return "", err
		}
		written, err := w.send(part)
		if err != nil {
			return "", err
		}
		if err := w.held(); err != nil {
			return "", err
		}
		if written == nil {
			return "", errors.New("La clé n’a pas répondu.")
		}
		if written.Error != "" || checkFile(w.busID, written.Path) != nil {
			log.Printf("usbvm: write %s: %.200q", name, written.Error)
			return "", errors.New("Le fichier n’a pas pu être écrit sur la clé. Vérifiez qu’elle n’est pas protégée en écriture et qu’il y reste de la place, puis réessayez.")
		}
		// The names the VM chose, kept for the next parts and files.
		partition, rest, _ := strings.Cut(written.Path, "/")
		if partition == "." || partition == ".." || w.partition != "" && w.partition != partition {
			return "", errors.New("Le fichier n’a pas pu être écrit sur la clé.")
		}
		if update {
			if rest != w.dir+"/"+name {
				return "", errors.New("Le fichier n’a pas pu être écrit sur la clé.")
			}
			w.done = part.Last && name == UpdateManifest
		} else {
			folder, file := "", rest
			if w.dir != "" {
				folder, file, _ = strings.Cut(rest, "/")
			}
			if written.DiskSequence == 0 || w.diskSequence != 0 && w.diskSequence != written.DiskSequence ||
				!ValidWriteDir(folder) || !matchesWriteName(w.dir, folder, "", w.newDir) ||
				!ValidWriteName(file) || !matchesWriteName(name, file, path.Ext(name), part.Offset == 0) {
				return "", errors.New("Le fichier n’a pas pu être écrit sur la clé.")
			}
			w.dir, w.diskSequence, name = folder, written.DiskSequence, file
		}
		w.partition = partition
		w.newDir = false
		writtenPath = written.Path
		if w.OnWritten != nil {
			w.OnWritten(n)
		}
	}
	return writtenPath, nil
}

// StorageKeys names the keys the VM reads, mass storage that no environment
// holds, each name new once the devices change, and gives a channel closed
// then: the arrival of a key, without reading it (SecurityKeys likewise).
func (m *Manager) StorageKeys() ([]string, <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	passes := m.passes().Files
	for _, d := range m.devices {
		if passes && m.connected && massStorage(d) && !m.lent(d.BusId) && m.relays[d.BusId] == nil {
			ids = append(ids, fmt.Sprintf("usbvm:%s:%d", d.BusId, m.devicesGen))
		}
	}
	if m.devicesChanged == nil {
		m.devicesChanged = make(chan struct{})
	}
	return ids, m.devicesChanged
}

// massStorage tells a device that declares mass storage, as a key.
func massStorage(d *usbvmv1.Device) bool {
	return d.DeviceClass == 0x08 || slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool {
		return i.GetClass() == 0x08
	})
}

// CanWriteUpdate is a preflight check, not an identity: the VM must keep
// the same partition mounted and check its disk sequence through publication.
func (m *Manager) CanWriteUpdate(ref string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	bus, err := m.same(ref)
	return err == nil && m.canWriteUpdate(bus)
}

func (m *Manager) canWriteUpdate(bus string) bool {
	if !m.connected || m.cid == 0 || !m.passes().Files || !ValidBusID(bus) || m.lent(bus) || m.held(bus) {
		return false
	}
	for _, d := range m.devices {
		if d.BusId == bus {
			return massStorage(d)
		}
	}
	return false
}
