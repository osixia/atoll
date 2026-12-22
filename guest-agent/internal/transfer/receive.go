package transfer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/osixia/atoll/contracts/files"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

const (
	// partPrefix and partSuffix name what is being received, hidden on
	// Linux; what remains after a stop is removed at the next send.
	partPrefix = ".atoll-"
	partSuffix = ".part"
	// spaceMargin is left free on the disk of the guest beyond a send.
	spaceMargin = 256 << 20
	// maxRenames bounds the names tried for a taken name.
	maxRenames = 1000
)

var partCounter atomic.Uint64

// Receiver stores sends in Dir, one folder per source islet, named by the
// host. Everything happens inside Dir through os.Root: no name, link or
// folder of the guest leads a write outside of it.
type Receiver struct {
	Dir string
	// Optional session launcher, defaulting to the native browser handler.
	OpenURL func(context.Context, []byte) error
	// Session, when set, gives Dir and the person to write as at each send:
	// on Windows, the person of the open session (Identity).
	Session func() (dir string, id Identity, err error)
}

// item is a chosen item being received, under its temporary name.
type item struct {
	part, name string
	folder     bool
}

// reception is one send being written.
type reception struct {
	root    *os.Root // folder of the source
	stream  *files.Stream
	items   []item
	actual  map[string]string // path as sent → path written, in root
	current *os.File
	left    uint64
	renamed uint32
	// pdf rebuilds the current document of a send made safe
	// (ARCHITECTURE.md 11.7, « Rendre sûr »), in current.
	pdf *pdfWriter
}

// prepare checks the announce and the room, and opens the folder of the
// source; the answer to the host is Ready, or Refuse with its reason.
// spaceOf tells the free space of a folder; moved by tests.
var spaceOf = freeSpace

func (r *Receiver) prepare(dir string, in *filesv1.Incoming) (*reception, filesv1.Refuse_Reason, error) {
	want, err := files.CheckIncoming(in, files.MaxTotalSize)
	if err != nil {
		return nil, filesv1.Refuse_REASON_FAILED, err
	}
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return nil, filesv1.Refuse_REASON_FAILED, err
	}
	if free, err := spaceOf(dir); err != nil || free < want.Size+spaceMargin {
		return nil, filesv1.Refuse_REASON_NO_SPACE, fmt.Errorf("%d bytes free for %d", free, want.Size)
	}
	base, err := os.OpenRoot(dir)
	if err != nil {
		return nil, filesv1.Refuse_REASON_FAILED, err
	}
	defer base.Close()
	if err := base.Mkdir(in.GetSourceName(), 0o777); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, filesv1.Refuse_REASON_FAILED, err
	}
	root, err := base.OpenRoot(in.GetSourceName())
	if err != nil {
		return nil, filesv1.Refuse_REASON_FAILED, err
	}
	removeParts(root)
	stream := files.NewStream(want)
	if in.GetConverted() {
		// Only pages, rebuilt here as PDF: never a file of the source.
		stream = files.NewConvertedStream(want)
	}
	return &reception{root: root, stream: stream, actual: map[string]string{}}, 0, nil
}

// removeParts removes what a stopped send left.
func removeParts(root *os.Root) {
	f, err := root.Open(".")
	if err != nil {
		return
	}
	names, _ := f.Readdirnames(-1)
	f.Close()
	for _, name := range names {
		if strings.HasPrefix(name, partPrefix) && strings.HasSuffix(name, partSuffix) {
			_ = root.RemoveAll(name)
		}
	}
}

// entry starts a folder or a file. A chosen item is written under a
// temporary name; inside it, a name already taken, which only a folder of
// the guest that ignores case can give, is renamed.
func (rc *reception) entry(e *filesv1.Entry) error {
	path, err := rc.stream.Entry(e)
	if err != nil {
		return err
	}
	folder := e.GetKind() == filesv1.Entry_KIND_FOLDER
	pages := e.GetKind() == filesv1.Entry_KIND_PAGES
	size := e.GetSize()
	if pages {
		// Written by the pages that follow, not by a count of bytes.
		size = 0
	}
	var target string
	if len(path) == 1 {
		target = partPrefix + strconv.FormatUint(partCounter.Add(1), 10) + partSuffix
		rc.items = append(rc.items, item{part: target, name: path[0], folder: folder})
	} else {
		parent := rc.actual[strings.Join(path[:len(path)-1], "/")]
		target = parent + "/" + path[len(path)-1]
	}
	for i := 1; ; i++ {
		candidate := target
		if len(path) > 1 && i > 1 {
			candidate = rc.actual[strings.Join(path[:len(path)-1], "/")] + "/" + numbered(path[len(path)-1], folder, i)
		}
		err = rc.create(candidate, folder, size, pages)
		if err == nil {
			if i > 1 {
				rc.renamed++
			}
			rc.actual[strings.Join(path, "/")] = candidate
			if pages {
				rc.pdf, err = newPDFWriter(rc.current, int(e.GetSize()))
			}
			return err
		}
		if !errors.Is(err, fs.ErrExist) || len(path) == 1 || i >= maxRenames {
			return err
		}
	}
}

func (rc *reception) create(name string, folder bool, size uint64, pages bool) error {
	if folder {
		return rc.root.Mkdir(name, 0o777)
	}
	// Never executable, whatever the source was.
	f, err := rc.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	// On Windows, Office and the system open it with their protections.
	if err := markOrigin(f); err != nil {
		f.Close()
		return err
	}
	rc.current, rc.left = f, size
	if size == 0 && !pages {
		return rc.closeFile()
	}
	return nil
}

// page starts the next page of the current document made safe.
func (rc *reception) page(p *filesv1.Page) error {
	if err := rc.stream.NextPage(p); err != nil {
		return err
	}
	if rc.pdf == nil {
		return errors.New("page outside a document")
	}
	return rc.pdf.beginPage(p.GetWidth(), p.GetHeight())
}

func (rc *reception) data(d *filesv1.Data) error {
	if err := rc.stream.Data(d); err != nil {
		return err
	}
	if rc.pdf != nil {
		if err := rc.pdf.pixels(d.GetChunk()); err != nil {
			return err
		}
		if !rc.stream.FileDone() {
			return nil
		}
		err := rc.pdf.finish()
		rc.pdf = nil
		if err != nil {
			return err
		}
		return rc.closeFile()
	}
	if _, err := rc.current.Write(d.GetChunk()); err != nil {
		return err
	}
	if rc.left -= uint64(len(d.GetChunk())); rc.left == 0 {
		return rc.closeFile()
	}
	return nil
}

// closeFile writes the file to the disk before it can be renamed in place.
func (rc *reception) closeFile() error {
	f := rc.current
	rc.current = nil
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// done checks the end of the stream and gives each chosen item its name:
// the one sent, or the next free one, never in place of something there.
func (rc *reception) done() error {
	if err := rc.stream.Done(); err != nil {
		return err
	}
	for i, it := range rc.items {
		for n := 1; ; n++ {
			name := numbered(it.name, it.folder, n)
			err := rc.place(it, name)
			if err == nil {
				if n > 1 {
					rc.renamed++
				}
				rc.items[i].part = ""
				break
			}
			if n >= maxRenames || !(errors.Is(err, fs.ErrExist) || isNotEmpty(err)) {
				return err
			}
		}
	}
	return nil
}

// place moves an item to name only if name is free. A file is linked, which
// fails on a taken name, then its temporary name removed; a folder is
// renamed after checking that name is free (a rename may only replace an
// empty folder, made in between by the person).
func (rc *reception) place(it item, name string) error {
	if !it.folder {
		if err := rc.root.Link(it.part, name); err != nil {
			return err
		}
		return rc.root.Remove(it.part)
	}
	if _, err := rc.root.Lstat(name); err == nil {
		return fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return rc.root.Rename(it.part, name)
}

// abort removes everything not yet in place.
func (rc *reception) abort() {
	if rc.current != nil {
		rc.current.Close()
		rc.current = nil
	}
	for _, it := range rc.items {
		if it.part != "" {
			_ = rc.root.RemoveAll(it.part)
		}
	}
}

func (rc *reception) close() { rc.root.Close() }
