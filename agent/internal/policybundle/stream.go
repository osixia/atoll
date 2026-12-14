package policybundle

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/osixia/atoll/contracts/policy"
)

// ChunkSize bounds memory independently of disk size. Every chunk, including
// the final empty marker, authenticates the archive, file, index and length.
const ChunkSize = 256 << 10
const MaxStreamSize int64 = 8 << 40

func (b *Bundle) chunkAAD(print string, index uint64, last bool, size uint32) []byte {
	return []byte(fmt.Sprintf("osixia-atoll stream %d %x %s %d %t %d", Format, b.streamID, print, index, last, size))
}

func (b *Bundle) SealStream(print string, size int64, src io.Reader, dst io.Writer) error {
	if !policy.ValidFilePrint(print) || size < 0 || size > MaxStreamSize {
		return errFile
	}
	h := sha256.New()
	buf := make([]byte, ChunkSize)
	for index, offset := uint64(0), int64(0); ; index++ {
		n := int(min(int64(ChunkSize), size-offset))
		last := n == 0
		if n > 0 {
			if _, err := io.ReadFull(src, buf[:n]); err != nil {
				return err
			}
			h.Write(buf[:n])
		}
		var head [5]byte
		binary.BigEndian.PutUint32(head[:4], uint32(n))
		if last {
			head[4] = 1
		}
		if _, err := dst.Write(head[:]); err != nil {
			return err
		}
		data := buf[:n]
		if b.aead != nil {
			nonce := make([]byte, b.aead.NonceSize())
			if _, err := rand.Read(nonce); err != nil {
				return err
			}
			data = b.aead.Seal(nonce, nonce, data, b.chunkAAD(print, index, last, uint32(n)))
		}
		if _, err := dst.Write(data); err != nil {
			return err
		}
		offset += int64(n)
		if last {
			var extra [1]byte
			if n, err := io.ReadFull(src, extra[:]); n != 0 || err != io.EOF {
				return errors.New("Le fichier a changé pendant l’export.")
			}
			if hex.EncodeToString(h.Sum(nil)) != print {
				return errors.New("Le fichier a changé pendant l’export.")
			}
			return nil
		}
	}
}

// OpenStream writes only into staging. The caller publishes it only after
// the final marker, EOF and complete digest have all been checked.
func (b *Bundle) OpenStream(print string, size int64, src io.Reader, dst io.Writer) error {
	if !policy.ValidFilePrint(print) || size < 0 || size > MaxStreamSize {
		return errFile
	}
	h := sha256.New()
	offset := int64(0)
	for index := uint64(0); ; index++ {
		var head [5]byte
		if _, err := io.ReadFull(src, head[:]); err != nil {
			return errFile
		}
		n := binary.BigEndian.Uint32(head[:4])
		last := head[4] == 1
		if head[4] > 1 || n > ChunkSize || last && n != 0 || !last && (n == 0 || int64(n) != min(int64(ChunkSize), size-offset)) || offset+int64(n) > size {
			return errFile
		}
		length := int(n)
		if b.aead != nil {
			length += b.aead.NonceSize() + b.aead.Overhead()
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(src, data); err != nil {
			return errFile
		}
		if b.aead != nil {
			var err error
			nonce := b.aead.NonceSize()
			data, err = b.aead.Open(nil, data[:nonce], data[nonce:], b.chunkAAD(print, index, last, n))
			if err != nil {
				return errFile
			}
		}
		if len(data) > 0 {
			if _, err := dst.Write(data); err != nil {
				return err
			}
		}
		h.Write(data)
		offset += int64(n)
		if last {
			var extra [1]byte
			if offset != size || hex.EncodeToString(h.Sum(nil)) != print {
				return errFile
			}
			if n, err := io.ReadFull(src, extra[:]); n != 0 || err != io.EOF {
				return errFile
			}
			return nil
		}
	}
}
