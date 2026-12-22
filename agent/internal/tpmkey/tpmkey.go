// Package tpmkey keeps the signing key of the computer in its TPM
// (ARCHITECTURE.md 6.1): an ECDSA P-256 key, born in the TPM under the
// storage key of its owner, that never leaves it. What the caller keeps is
// its public part and its private part encrypted by the TPM, which only
// this TPM loads again. Nothing stays in the TPM between two uses.
package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

// ErrLost is a key this TPM no longer loads: made by another TPM, or by
// this one before it was cleared. It does not come back.
var ErrLost = errors.New("TPM key lost")

// ErrOwnerAuth is a TPM whose owner hierarchy has an authorization value,
// set by the Linux of an added session: Atoll does not know it and does not
// ask for it. A failure of the owner authorization is not counted against
// the dictionary attack lockout.
var ErrOwnerAuth = errors.New("TPM owner hierarchy has an authorization value")

// TPM is the TPM at Path, opened at each use: these are rare.
type TPM struct {
	Path       string
	openDevice func(string) (transport.TPMCloser, error)
}

// AtSocket is a TPM served on a Unix socket: swtpm, for tests.
func AtSocket(path string) TPM { return TPM{Path: path, openDevice: linuxudstpm.Open} }

// template is the signing key: ECDSA P-256 over SHA-256 alone, made by
// the TPM (SensitiveDataOrigin), never duplicated (FixedTPM, FixedParent).
// Not restricted, to sign a digest computed outside, a request now and the
// handshake of TLS later. Its authorization is empty, the private part
// being useless away from this TPM; NoDA, for the wait of the TPM after
// wrong PINs not to refuse it.
var template = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, NoDA: true, SignEncrypt: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
}

// open opens the TPM and makes again the storage key of its owner from
// the TCG template, the same at each use, as tpmseal does.
func (t TPM) open() (transport.TPM, tpm2.NamedHandle, func(), error) {
	open := t.openDevice
	if open == nil {
		open = linuxtpm.Open
	}
	tpm, err := open(t.Path)
	if err != nil {
		return nil, tpm2.NamedHandle{}, nil, err
	}
	r, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(tpm)
	if errors.Is(err, tpm2.TPMRCBadAuth) || errors.Is(err, tpm2.TPMRCAuthFail) {
		tpm.Close()
		return nil, tpm2.NamedHandle{}, nil, ErrOwnerAuth
	}
	if err != nil {
		tpm.Close()
		return nil, tpm2.NamedHandle{}, nil, fmt.Errorf("storage key: %w", err)
	}
	done := func() {
		tpm2.FlushContext{FlushHandle: r.ObjectHandle}.Execute(tpm)
		tpm.Close()
	}
	return tpm, tpm2.NamedHandle{Handle: r.ObjectHandle, Name: r.Name}, done, nil
}

// Create makes a new key in the TPM and gives its public and private
// parts to keep. A cut before they are kept leaves nothing in the TPM.
func (t TPM) Create() (public, private []byte, err error) {
	tpm, srk, done, err := t.open()
	if err != nil {
		return nil, nil, err
	}
	defer done()
	r, err := tpm2.Create{ParentHandle: srk, InPublic: tpm2.New2B(template)}.Execute(tpm)
	if err != nil {
		return nil, nil, err
	}
	return tpm2.Marshal(r.OutPublic), tpm2.Marshal(r.OutPrivate), nil
}

// Key is a key of this TPM, loaded at each signature.
type Key struct {
	tpm             TPM
	public, private []byte
	ecdsa           *ecdsa.PublicKey
}

// Load checks the parts kept by Create and that this TPM still loads
// them: ErrLost otherwise.
func (t TPM) Load(public, private []byte) (*Key, error) {
	pub, err := parsePublic(public)
	if err != nil {
		return nil, err
	}
	k := &Key{tpm: t, public: public, private: private, ecdsa: pub}
	err = k.use(func(transport.TPM, tpm2.NamedHandle) error { return nil })
	if err != nil {
		return nil, err
	}
	return k, nil
}

// parsePublic decodes a public part strictly: the template of Create
// alone, its point on the curve.
func parsePublic(public []byte) (*ecdsa.PublicKey, error) {
	b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](public)
	if err != nil || len(tpm2.Marshal(b)) != len(public) {
		return nil, errors.New("invalid TPM public part")
	}
	p, err := b.Contents()
	if err != nil {
		return nil, err
	}
	params, err := p.Parameters.ECCDetail()
	if err != nil || p.Type != template.Type || p.NameAlg != template.NameAlg || p.ObjectAttributes != template.ObjectAttributes ||
		len(p.AuthPolicy.Buffer) != 0 || params.CurveID != tpm2.TPMECCNistP256 || params.Scheme.Scheme != tpm2.TPMAlgECDSA ||
		params.Symmetric.Algorithm != tpm2.TPMAlgNull || params.KDF.Scheme != tpm2.TPMAlgNull {
		return nil, errors.New("not a signing key of the computer")
	}
	scheme, err := params.Scheme.Details.ECDSA()
	if err != nil || scheme.HashAlg != tpm2.TPMAlgSHA256 {
		return nil, errors.New("not a signing key of the computer")
	}
	point, err := p.Unique.ECC()
	if err != nil || len(point.X.Buffer) > 32 || len(point.Y.Buffer) > 32 {
		return nil, errors.New("invalid TPM public point")
	}
	raw := make([]byte, 65)
	raw[0] = 4
	new(big.Int).SetBytes(point.X.Buffer).FillBytes(raw[1:33])
	new(big.Int).SetBytes(point.Y.Buffer).FillBytes(raw[33:])
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

// use loads the key under the storage key and runs f with it.
func (k *Key) use(f func(transport.TPM, tpm2.NamedHandle) error) error {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.public)
	if err != nil {
		return err
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](k.private)
	if err != nil {
		return ErrLost
	}
	tpm, srk, done, err := k.tpm.open()
	if err != nil {
		return err
	}
	defer done()
	l, err := tpm2.Load{ParentHandle: srk, InPublic: *pub, InPrivate: *priv}.Execute(tpm)
	if lost(err) {
		return ErrLost
	}
	if err != nil {
		return err
	}
	defer tpm2.FlushContext{FlushHandle: l.ObjectHandle}.Execute(tpm)
	return f(tpm, tpm2.NamedHandle{Handle: l.ObjectHandle, Name: l.Name})
}

// lost tells a private part this TPM refuses: its storage key is no longer
// the one that encrypted it, cleared or another TPM.
func lost(err error) bool {
	for _, rc := range []tpm2.TPMRC{tpm2.TPMRCIntegrity, tpm2.TPMRCSize, tpm2.TPMRCValue, tpm2.TPMRCKey, tpm2.TPMRCSymmetric, tpm2.TPMRCKeySize} {
		if errors.Is(err, rc) {
			return true
		}
	}
	return false
}

// Public is the ECDSA P-256 public key.
func (k *Key) Public() crypto.PublicKey { return k.ecdsa }

// Sign signs a SHA-256 digest by the TPM and gives r and s in ASN.1, as
// crypto.Signer does.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("TPM key signs SHA-256 digests alone")
	}
	var out []byte
	err := k.use(func(tpm transport.TPM, key tpm2.NamedHandle) error {
		r, err := tpm2.Sign{
			KeyHandle: key,
			Digest:    tpm2.TPM2BDigest{Buffer: digest},
			InScheme: tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
			},
			Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
		}.Execute(tpm)
		if err != nil {
			return err
		}
		sig, err := r.Signature.Signature.ECDSA()
		if err != nil {
			return err
		}
		out, err = asn1.Marshal(struct{ R, S *big.Int }{
			new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer),
		})
		return err
	})
	return out, err
}
