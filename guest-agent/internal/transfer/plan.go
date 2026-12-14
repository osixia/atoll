// Package transfer sends and receives files between islets on the files port
// of the guest (ARCHITECTURE.md 11.7). The host decides everything: this side
// offers what the person chose, sends it when the host asks, and stores what
// the host brings in the folder of received files.
package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/files"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

// ErrNothing: every chosen item was left out.
var ErrNothing = errors.New("nothing to send")

// entry is a folder or a file of a plan.
type entry struct {
	path  []string // names as sent
	local string
	kind  filesv1.Entry_Kind
	size  uint64
}

// Plan is what an offer announces and a send will carry.
type Plan struct {
	Name    string
	Totals  files.Totals
	Skipped uint32
	entries []entry
	// over: the walk stopped at a limit of the contract. The offer then
	// announces more entries than allowed, so that the host refuses it and
	// tells why, the guest having no window to say it.
	over      bool
	pathBytes int
	// id opens the files, for the person who chose them.
	id Identity
}

// Offer returns the offer of the plan on the guest agent channel.
func (p *Plan) Offer(id uint32) *guestagentv1.SendOffer {
	t := p.Totals
	if p.over {
		t.Files = files.MaxEntries + 1
	}
	return &guestagentv1.SendOffer{OfferId: id, Name: p.Name, ItemCount: t.Items, FileCount: t.Files,
		FolderCount: t.Folders, TotalSize: t.Size, Skipped: p.Skipped}
}

// Walk plans the send of local paths, chosen by the person. Links, shortcuts,
// special files and unreadable folders are left out and counted; names are
// made acceptable by files.SafeName and unique within their folder.
func Walk(paths []string) (*Plan, error) {
	p := &Plan{}
	top := map[string]bool{}
	for _, local := range paths {
		if p.over {
			break
		}
		if !filepath.IsAbs(local) {
			return nil, errors.New("relative path")
		}
		local = filepath.Clean(local)
		info, err := os.Lstat(local)
		if err != nil {
			p.Skipped++
			continue
		}
		name := unique(files.SafeName(filepath.Base(local)), info.IsDir(), top)
		if p.add([]string{name}, local, info) {
			p.Totals.Items++
			if p.Name == "" {
				p.Name = name
			}
		}
	}
	if p.Totals.Items == 0 {
		return nil, ErrNothing
	}
	return p, nil
}

// add plans one entry and, for a folder, its contents; it reports whether
// the entry was kept.
func (p *Plan) add(path []string, local string, info os.FileInfo) bool {
	n := 0
	for _, name := range path {
		n += len(name)
	}
	switch {
	case p.over:
		return false
	case len(path) > files.MaxDepth || n > files.MaxPathBytes:
		p.Skipped++
		return false
	case p.pathBytes+n > files.MaxTotalPathBytes || int(p.Totals.Files+p.Totals.Folders) >= files.MaxEntries:
		p.over = true
		return false
	}
	switch {
	case info.Mode().IsRegular():
		if uint64(info.Size()) > files.MaxTotalSize-p.Totals.Size {
			p.over = true
			return false
		}
		p.entries = append(p.entries, entry{path: path, local: local, kind: filesv1.Entry_KIND_FILE, size: uint64(info.Size())})
		p.Totals.Files++
		p.Totals.Size += uint64(info.Size())
	case info.IsDir():
		children, err := os.ReadDir(local)
		p.entries = append(p.entries, entry{path: path, local: local, kind: filesv1.Entry_KIND_FOLDER})
		p.Totals.Folders++
		if err != nil {
			p.Skipped++
		}
		used := map[string]bool{}
		for _, child := range children {
			childLocal := filepath.Join(local, child.Name())
			childInfo, err := os.Lstat(childLocal)
			if err != nil {
				p.Skipped++
				continue
			}
			name := unique(files.SafeName(child.Name()), childInfo.IsDir(), used)
			p.add(append(path[:len(path):len(path)], name), childLocal, childInfo)
		}
	default:
		p.Skipped++
		return false
	}
	p.pathBytes += n
	return true
}

// unique returns name, or "name (2).ext" and so on when it is taken in used,
// and takes it. Two local names may give the same name once made acceptable.
func unique(name string, folder bool, used map[string]bool) string {
	for i := 1; ; i++ {
		candidate := numbered(name, folder, i)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

// numbered gives the i-th name for name: itself first, then with " (i)"
// before its extension, within MaxNameBytes.
func numbered(name string, folder bool, i int) string {
	if i == 1 {
		return name
	}
	ext := ""
	if !folder {
		if dot := strings.LastIndexByte(name, '.'); dot > 0 && len(name)-dot <= 32 {
			ext = name[dot:]
		}
	}
	base := name[:len(name)-len(ext)]
	suffix := " (" + strconv.Itoa(i) + ")"
	if room := files.MaxNameBytes - len(suffix) - len(ext); len(base) > room {
		base = truncate(base, room)
	}
	return files.SafeName(base + suffix + ext)
}

func truncate(s string, n int) string {
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
