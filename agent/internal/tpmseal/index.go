package tpmseal

import (
	"bytes"
	"errors"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// The NV indexes that keep the authorization of the lockout of the TPM
// under the administrator code (ARCHITECTURE.md 12.10): in the TPM, so
// that no copy of a file of the disk loses or gives it. Each one is read
// and written only by its authorization value, through sessions salted
// and encrypted by the storage key, and counted against the lockout like
// the objects sealed under a code (no TPMA_NV_NO_DA): a wrong value is a
// wrong try, and the TPM waiting refuses it as it refuses them. Its
// policy is a mark, a digest no policy session reaches: it says, without
// the authorization, which administrator the index is for, and forbids
// any change of its authorization. The owner, without an authorization,
// removes it, as any of its indexes.

// IndexSize is the size of the data of such an index.
const IndexSize = 64

// ErrNotOurs is an index at the handle that is not such an index.
var ErrNotOurs = errors.New("NV index not one of Osixia Atoll")

// indexAttributes are those of such an index, before it is written.
func indexAttributes() tpm2.TPMANV {
	return tpm2.TPMANV{AuthRead: true, AuthWrite: true, NT: tpm2.TPMNTOrdinary}
}

// indexPublic reads the public area of the index at handle: nil without
// one, ErrNotOurs when the one there is not such an index.
func indexPublic(tpm transport.TPM, handle uint32) (*tpm2.NVReadPublicResponse, *tpm2.TPMSNVPublic, error) {
	r, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(handle)}.Execute(tpm)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	public, err := r.NVPublic.Contents()
	if err != nil {
		return nil, nil, err
	}
	attributes := public.Attributes
	attributes.Written = false
	if attributes != indexAttributes() || public.NameAlg != tpm2.TPMAlgSHA256 || public.DataSize != IndexSize || len(public.AuthPolicy.Buffer) != 32 {
		return nil, nil, ErrNotOurs
	}
	return r, public, nil
}

// IndexMark gives the mark of the index at handle, nil without one,
// ErrNotOurs when the one there is not such an index.
func (t TPM) IndexMark(handle uint32) (mark []byte, err error) {
	err = t.direct(func(tpm transport.TPM) error {
		_, public, err := indexPublic(tpm, handle)
		if public != nil {
			mark = bytes.Clone(public.AuthPolicy.Buffer)
		}
		return err
	})
	return mark, err
}

// UndefineIndex removes the index at handle, when it is such an index;
// none there is no error.
func (t TPM) UndefineIndex(handle uint32) error {
	return t.direct(func(tpm transport.TPM) error {
		r, _, err := indexPublic(tpm, handle)
		if r == nil || err != nil {
			return err
		}
		_, err = tpm2.NVUndefineSpace{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    tpm2.NamedHandle{Handle: tpm2.TPMHandle(handle), Name: r.NVName},
		}.Execute(tpm)
		return err
	})
}

// DefineIndex makes at handle an index marked by mark, of authorization
// auth, and writes data in it; such an index there before is removed
// first, another refused (ErrNotOurs).
func (t TPM) DefineIndex(handle uint32, mark, auth, data []byte) error {
	if len(mark) != 32 || len(data) != IndexSize {
		return errors.New("invalid NV index")
	}
	tpm, s, done, err := t.open()
	if err != nil {
		return err
	}
	defer done()
	r, _, err := indexPublic(tpm, handle)
	if err != nil {
		return err
	}
	if r != nil {
		if _, err := (tpm2.NVUndefineSpace{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    tpm2.NamedHandle{Handle: tpm2.TPMHandle(handle), Name: r.NVName},
		}).Execute(tpm); err != nil {
			return err
		}
	}
	// auth goes encrypted by a session salted by the storage key, there for
	// that alone.
	encrypt := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(s.handle, s.public))
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		Auth:       tpm2.TPM2BAuth{Buffer: auth},
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex:    tpm2.TPMHandle(handle),
			NameAlg:    tpm2.TPMAlgSHA256,
			Attributes: indexAttributes(),
			AuthPolicy: tpm2.TPM2BDigest{Buffer: mark},
			DataSize:   IndexSize,
		}),
	}).Execute(tpm, encrypt); err != nil {
		return err
	}
	return writeIndex(tpm, s, handle, auth, data)
}

// WriteIndex writes data in the index at handle, by its authorization auth.
func (t TPM) WriteIndex(handle uint32, auth, data []byte) error {
	if len(data) != IndexSize {
		return errors.New("invalid NV index data")
	}
	tpm, s, done, err := t.open()
	if err != nil {
		return err
	}
	defer done()
	return writeIndex(tpm, s, handle, auth, data)
}

func writeIndex(tpm transport.TPM, s *srk, handle uint32, auth, data []byte) error {
	r, _, err := indexPublic(tpm, handle)
	if err == nil && r == nil {
		err = tpm2.TPMRCHandle
	}
	if err != nil {
		return err
	}
	index := tpm2.NamedHandle{Handle: tpm2.TPMHandle(handle), Name: r.NVName}
	_, err = tpm2.NVWrite{
		AuthHandle: tpm2.AuthHandle{Handle: index.Handle, Name: index.Name, Auth: s.session(auth, tpm2.AESEncryption(128, tpm2.EncryptIn))},
		NVIndex:    index,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}.Execute(tpm)
	return indexError(err)
}

// ReadIndex gives the data of the index at handle to its authorization
// auth: ErrAuth for a wrong one, counted by the lockout, ErrLockout while
// the TPM waits.
func (t TPM) ReadIndex(handle uint32, auth []byte) ([]byte, error) {
	tpm, s, done, err := t.open()
	if err != nil {
		return nil, err
	}
	defer done()
	r, _, err := indexPublic(tpm, handle)
	if err == nil && r == nil {
		err = tpm2.TPMRCHandle
	}
	if err != nil {
		return nil, err
	}
	index := tpm2.NamedHandle{Handle: tpm2.TPMHandle(handle), Name: r.NVName}
	out, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: index.Handle, Name: index.Name, Auth: s.session(auth, tpm2.AESEncryption(128, tpm2.EncryptOut))},
		NVIndex:    index,
		Size:       IndexSize,
	}.Execute(tpm)
	if err != nil {
		return nil, indexError(err)
	}
	if len(out.Data.Buffer) != IndexSize {
		return nil, errors.New("invalid NV index data")
	}
	return out.Data.Buffer, nil
}

func indexError(err error) error {
	switch {
	case errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCBadAuth):
		return ErrAuth
	case errors.Is(err, tpm2.TPMRCLockout):
		return ErrLockout
	}
	return err
}
