// Package tpmcounter is a monotonic counter of the TPM (an NV index of type
// counter, ARCHITECTURE.md 6.0.1): it only goes up, whatever is written on
// the disk, so that an older copy of the disk put back cannot give back
// what it counts. Vault tries and security state use independent indices.
package tpmcounter

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Index is the NV index of the counter of osixia-atoll-agent, in the range of the
// owner (0x01800000 to 0x01BFFFFF).
const Index = 0x01800A70

// SecurityIndex is reserved for security state, never for vault tries.
const SecurityIndex = 0x01800A71

// Counter is the counter of the TPM, safe for concurrent use.
type Counter struct {
	mu    sync.Mutex
	tpm   transport.TPMCloser
	index tpm2.TPMHandle
}

// Open opens the TPM at path (/dev/tpmrm0) and the counter at index, defined
// first if missing: with an empty authorization value of its own, so that
// reading and counting need neither the owner nor a secret, and without the
// lockout of the TPM, a wrong try being no attack on it. An index there that
// is not such a counter is refused rather than used.
func Open(path string, index uint32) (*Counter, error) {
	t, err := linuxtpm.Open(path)
	if err != nil {
		return nil, err
	}
	c := &Counter{tpm: t, index: tpm2.TPMHandle(index)}
	public, err := c.public()
	if errors.Is(err, tpm2.TPMRCHandle) {
		if err = c.define(); err == nil {
			public, err = c.public()
		}
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	pub, err := public.NVPublic.Contents()
	if err != nil {
		t.Close()
		return nil, err
	}
	if pub.Attributes.NT != tpm2.TPMNTCounter || pub.DataSize != 8 || !pub.Attributes.AuthRead || !pub.Attributes.AuthWrite || len(pub.AuthPolicy.Buffer) != 0 {
		t.Close()
		return nil, fmt.Errorf("NV index %#x is not the counter of Osixia Atoll", index)
	}
	return c, nil
}

func (c *Counter) public() (*tpm2.NVReadPublicResponse, error) {
	return tpm2.NVReadPublic{NVIndex: c.index}.Execute(c.tpm)
}

func (c *Counter) define() error {
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: c.index,
			NameAlg: tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{
				AuthRead:  true,
				AuthWrite: true,
				NT:        tpm2.TPMNTCounter,
				NoDA:      true,
			},
			DataSize: 8,
		}),
	}.Execute(c.tpm)
	return err
}

// auth is the index itself, by its empty authorization value.
func (c *Counter) auth() (tpm2.AuthHandle, error) {
	public, err := c.public()
	if err != nil {
		return tpm2.AuthHandle{}, err
	}
	return tpm2.AuthHandle{Handle: c.index, Name: public.NVName, Auth: tpm2.PasswordAuth(nil)}, nil
}

// Read gives the value of the counter, 0 while it was never counted.
func (c *Counter) Read() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.read()
}

func (c *Counter) read() (uint64, error) {
	auth, err := c.auth()
	if err != nil {
		return 0, err
	}
	r, err := tpm2.NVRead{AuthHandle: auth, NVIndex: tpm2.NamedHandle{Handle: auth.Handle, Name: auth.Name}, Size: 8}.Execute(c.tpm)
	if errors.Is(err, tpm2.TPMRCNVUninitialized) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var v uint64
	if err := binary.Read(bytes.NewReader(r.Data.Buffer), binary.BigEndian, &v); err != nil {
		return 0, err
	}
	return v, nil
}

// Increment counts one, and gives the value now.
func (c *Counter) Increment() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	auth, err := c.auth()
	if err != nil {
		return 0, err
	}
	if _, err := (tpm2.NVIncrement{AuthHandle: auth, NVIndex: tpm2.NamedHandle{Handle: auth.Handle, Name: auth.Name}}).Execute(c.tpm); err != nil {
		return 0, err
	}
	return c.read()
}
