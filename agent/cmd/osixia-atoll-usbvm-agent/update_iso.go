package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"github.com/osixia/atoll/agent/internal/usbfiles"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/installmedia"
)

// The primary ISO 9660 names truncate object hashes. Our ISO also
// provides Joliet names (-J -joliet-long). Never mount the image or
// follow links from the medium.
const isoBlock = 2048

var errUpdateISO = errors.New("invalid system update ISO")

type isoExtent struct {
	start, size int64
}

// ISO 9660 stores both byte orders. Reject disagreement, interleaving,
// extended attributes and files split across several extents.
func isoRecord(b []byte, directory bool, volume int64) (isoExtent, error) {
	if len(b) < 34 || int(b[0]) != len(b) || b[1] != 0 || b[26] != 0 || b[27] != 0 ||
		b[25]&^byte(2) != 0 || (b[25]&2 != 0) != directory {
		return isoExtent{}, errUpdateISO
	}
	block := binary.LittleEndian.Uint32(b[2:])
	size := binary.LittleEndian.Uint32(b[10:])
	if block != binary.BigEndian.Uint32(b[6:]) || size != binary.BigEndian.Uint32(b[14:]) || size == 0 {
		return isoExtent{}, errUpdateISO
	}
	e := isoExtent{int64(block) * isoBlock, int64(size)}
	if block <= 16 || e.start+e.size > volume {
		return isoExtent{}, errUpdateISO
	}
	return e, nil
}

type isoDirectory struct {
	extent  isoExtent
	records map[string][]byte
}

type updateISO struct {
	r      io.ReaderAt
	root   isoExtent
	volume int64
	// At most one directory per path component. The signed inventory
	// is ordered by hash, so each two-digit directory is read once.
	cache [4]isoDirectory
}

func rootRecord(p []byte) (isoExtent, int64, error) {
	blocks := binary.LittleEndian.Uint32(p[80:])
	if binary.LittleEndian.Uint16(p[128:]) != isoBlock ||
		binary.BigEndian.Uint16(p[130:]) != isoBlock || blocks != binary.BigEndian.Uint32(p[84:]) {
		return isoExtent{}, 0, errUpdateISO
	}
	volume := int64(blocks) * isoBlock
	root, err := isoRecord(p[156:190], true, volume)
	return root, volume, err
}

func openUpdateISO(r io.ReaderAt) (usbfiles.ISOMembers, error) {
	var p [isoBlock]byte
	if _, err := r.ReadAt(p[:], 16*isoBlock); err != nil {
		return nil, err
	}
	if string(p[:7]) != "\x01CD001\x01" {
		return nil, errUpdateISO
	}
	_, volume, err := rootRecord(p[:])
	if err != nil {
		return nil, err
	}
	// The boot descriptor may precede the supplementary volume.
	for off := int64(17 * isoBlock); off < 32*isoBlock && off < volume; off += isoBlock {
		if _, err := r.ReadAt(p[:], off); err != nil {
			return nil, err
		}
		if string(p[1:7]) != "CD001\x01" || p[0] == 255 {
			break
		}
		if p[0] != 2 || string(p[88:91]) != "%/E" {
			continue
		}
		root, n, err := rootRecord(p[:])
		if err != nil || n > volume {
			return nil, errUpdateISO
		}
		return &updateISO{r: r, root: root, volume: n}, nil
	}
	return nil, errUpdateISO
}

// Of Joliet's big-endian UCS-2, only ASCII can occur in an update name.
func isoName(b []byte) string {
	if len(b)%2 != 0 || len(b) > 192 {
		return ""
	}
	var name [96]byte
	for i := 0; i < len(b); i += 2 {
		if b[i] != 0 || b[i+1] < 0x20 || b[i+1] > 0x7e {
			return ""
		}
		name[i/2] = b[i+1]
	}
	return strings.TrimSuffix(string(name[:len(b)/2]), ";1")
}

func (iso *updateISO) directory(dir isoExtent, depth int) (map[string][]byte, error) {
	c := &iso.cache[depth]
	if dir == c.extent {
		return c.records, nil
	}
	if dir.size > 1<<20 || dir.size%isoBlock != 0 {
		return nil, errUpdateISO
	}
	data := make([]byte, dir.size)
	if _, err := iso.r.ReadAt(data, dir.start); err != nil {
		return nil, err
	}
	records := make(map[string][]byte)
	for off := 0; off < len(data); off += isoBlock {
		for b := data[off : off+isoBlock]; len(b) > 0 && b[0] != 0; {
			n := int(b[0])
			if n < 34 || n > len(b) || b[32] == 0 || 33+int(b[32]) > n {
				return nil, errUpdateISO
			}
			if name := isoName(b[33 : 33+int(b[32])]); name != "" {
				if _, dup := records[name]; dup {
					// A repeated or split name is never a valid member.
					records[name] = nil
				} else {
					records[name] = b[:n]
				}
			}
			b = b[n:]
		}
	}
	*c = isoDirectory{extent: dir, records: records}
	return records, nil
}

func (iso *updateISO) Member(name string) (*io.SectionReader, error) {
	if !usbvm.ValidUpdateMember(name) {
		return nil, errUpdateISO
	}
	parts := strings.Split(name, "/")
	if len(parts) > len(iso.cache) {
		return nil, errUpdateISO
	}
	e := iso.root
	for i, part := range parts {
		entries, err := iso.directory(e, i)
		if err != nil {
			return nil, err
		}
		e, err = isoRecord(entries[part], i+1 < len(parts), iso.volume)
		if err != nil {
			return nil, err
		}
	}
	switch name {
	case installmedia.UKIDir + "/" + installmedia.ManifestName:
		if e.size > installmedia.MaxManifestSize {
			return nil, errUpdateISO
		}
	case installmedia.UKIDir + "/" + installmedia.SignatureName:
		if e.size > ed25519.SignatureSize {
			return nil, errUpdateISO
		}
	}
	return io.NewSectionReader(iso.r, e.start, e.size), nil
}
