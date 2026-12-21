package isletdomain

import (
	"bytes"
	"encoding/xml"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
)

// MaxBackingChain bounds the files under the disk of an islet: the frozen
// images of its person and the signed images under them.
const MaxBackingChain = 48

// backingPath is a path libvirt writes back as given: nothing to escape.
var backingPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

var errBackingChain = errors.New("unexpected disk chain in the islet definition")

type backingLabel struct {
	Model   string `xml:"model,attr"`
	Relabel string `xml:"relabel,attr"`
}

type backingStore struct {
	Type   string `xml:"type,attr"`
	Format []struct {
		Type string `xml:"type,attr"`
	} `xml:"format"`
	Source []struct {
		File   string         `xml:"file,attr"`
		Labels []backingLabel `xml:"seclabel"`
	} `xml:"source"`
	Backing []backingStore `xml:"backingStore"`
}

// BackingChain reads the files the definition raw of an islet writes under
// its one disk, nearest first, each a QCOW2 libvirt leaves the owner of, the
// last ending the chain. Refused when the chain is missing, left for libvirt
// to read from the disk, or other.
func BackingChain(raw []byte) ([]string, error) {
	var definition struct {
		Disks []struct {
			Device  string         `xml:"device,attr"`
			Backing []backingStore `xml:"backingStore"`
		} `xml:"devices>disk"`
	}
	if err := xml.Unmarshal(raw, &definition); err != nil {
		return nil, err
	}
	if len(definition.Disks) != 1 || definition.Disks[0].Device != "disk" {
		return nil, errBackingChain
	}
	level := definition.Disks[0].Backing
	var chain []string
	for {
		if len(level) != 1 {
			return nil, errBackingChain
		}
		b := level[0]
		if b.Type == "" && len(b.Format) == 0 && len(b.Source) == 0 && len(b.Backing) == 0 {
			if len(chain) == 0 {
				return nil, errBackingChain
			}
			return chain, nil
		}
		if b.Type != "file" || len(b.Format) != 1 || b.Format[0].Type != "qcow2" || len(b.Source) != 1 ||
			len(chain) == MaxBackingChain || !validBackingPath(b.Source[0].File) ||
			!slices.Contains(b.Source[0].Labels, backingLabel{"dac", "no"}) {
			return nil, errBackingChain
		}
		chain = append(chain, b.Source[0].File)
		level = b.Backing
	}
}

func validBackingPath(path string) bool {
	return len(path) <= 1024 && backingPath.MatchString(path) && filepath.Clean(path) == path
}

// renderBacking writes chain as libvirt reads it: each file a QCOW2 whose
// owner libvirt never changes, the common references staying root's
// (ARCHITECTURE.md 2.1), and an empty backingStore that ends the chain, so
// that libvirt reads no parent from the header of a disk.
func renderBacking(chain []string) ([]byte, error) {
	if len(chain) == 0 || len(chain) > MaxBackingChain {
		return nil, errBackingChain
	}
	var b bytes.Buffer
	for _, path := range chain {
		if !validBackingPath(path) {
			return nil, errBackingChain
		}
		b.WriteString("<backingStore type='file'><format type='qcow2'/><source file='" + path + "'><seclabel model='dac' relabel='no'/></source>")
	}
	b.WriteString("<backingStore/>")
	for range chain {
		b.WriteString("</backingStore>")
	}
	return b.Bytes(), nil
}

// WithBackingChain gives the definition raw of a stopped islet, as libvirt
// gives it, the files under its disk written in it, nearest first, in place of
// those it had, and tells whether it changed. Only the one disk Definition
// writes.
func WithBackingChain(raw []byte, chain []string) ([]byte, bool, error) {
	rendered, err := renderBacking(chain)
	if err != nil {
		return nil, false, err
	}
	if current, err := BackingChain(raw); err == nil && slices.Equal(current, chain) {
		return raw, false, nil
	}
	const open = "<disk type='file' device='disk'>"
	if bytes.Count(raw, []byte("<disk ")) != 1 || bytes.Count(raw, []byte(open)) != 1 || bytes.Count(raw, []byte("</disk>")) != 1 {
		return nil, false, errBackingChain
	}
	start := bytes.Index(raw, []byte(open)) + len(open)
	end := bytes.Index(raw, []byte("</disk>"))
	if end < start {
		return nil, false, errBackingChain
	}
	disk := raw[start:end]
	// The chain it has, one element nesting the others, goes whole.
	if first := bytes.Index(disk, []byte("<backingStore")); first >= 0 {
		last := first
		if i := bytes.LastIndex(disk, []byte("</backingStore>")); i >= 0 {
			last = max(last, i+len("</backingStore>"))
		}
		if i := bytes.LastIndex(disk, []byte("<backingStore/>")); i >= 0 {
			last = max(last, i+len("<backingStore/>"))
		}
		if last == first {
			return nil, false, errBackingChain
		}
		disk = slices.Concat(disk[:first], disk[last:])
	}
	if bytes.Count(disk, []byte("<source ")) != 1 || bytes.Count(disk, []byte("</source>")) != 1 || bytes.Contains(disk, []byte("backingStore")) {
		return nil, false, errBackingChain
	}
	at := bytes.Index(disk, []byte("</source>")) + len("</source>")
	out := slices.Concat(raw[:start], disk[:at], rendered, disk[at:], raw[end:])
	if written, err := BackingChain(out); err != nil || !slices.Equal(written, chain) {
		return nil, false, errBackingChain
	}
	return out, true, nil
}
