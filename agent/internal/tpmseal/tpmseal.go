// Package tpmseal seals a small secret by the TPM under an authorization
// value (ARCHITECTURE.md 6.0.1): the TPM gives it back only to that value,
// on this TPM alone, and counts the wrong ones against its lockout. The
// exchanges go through sessions salted and encrypted by the storage key
// of the TPM, so that the bus between the processor and the TPM sees
// neither the authorization nor the secret.
package tpmseal

import (
	"errors"
	"fmt"
	"io"

	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/osixia/atoll/agent/internal/tpmclear"
)

// ErrAuth is a wrong authorization value.
var ErrAuth = errors.New("wrong authorization")

// ErrLockout is the TPM-wide dictionary attack wait, not an incorrect code.
var ErrLockout = errors.New("TPM is waiting after authorization failures")

// TPM is the TPM at Path, opened at each use: these are rare.
type TPM struct {
	Path       string
	openDevice func(string) (transport.TPMCloser, error)
}

// AtSocket is a TPM served on a Unix socket: swtpm, for tests.
func AtSocket(path string) TPM { return TPM{Path: path, openDevice: linuxudstpm.Open} }

// srk is the storage key of the owner, made again at each use from its
// template, the same each time: nothing kept in the TPM.
type srk struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	public tpm2.TPMTPublic
}

func (t TPM) open() (transport.TPMCloser, *srk, func(), error) {
	open := t.openDevice
	if open == nil {
		open = linuxtpm.Open
	}
	tpm, err := open(t.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	r, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(tpm)
	if err != nil {
		tpm.Close()
		return nil, nil, nil, fmt.Errorf("storage key: %w", err)
	}
	pub, err := r.OutPublic.Contents()
	if err != nil {
		tpm2.FlushContext{FlushHandle: r.ObjectHandle}.Execute(tpm)
		tpm.Close()
		return nil, nil, nil, err
	}
	s := &srk{handle: r.ObjectHandle, name: r.Name, public: *pub}
	done := func() {
		tpm2.FlushContext{FlushHandle: s.handle}.Execute(tpm)
		tpm.Close()
	}
	return tpm, s, done, nil
}

// session authorizes by auth, salted by the storage key, its parameters
// encrypted in dir.
func (s *srk) session(auth []byte, dir tpm2.AuthOption) tpm2.Session {
	return tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(auth), dir, tpm2.Salted(s.handle, s.public))
}

// Seal seals data under auth, and gives the public and private parts of the
// object, which only this TPM loads again.
func (t TPM) Seal(data, auth []byte) ([]byte, []byte, error) {
	tpm, s, done, err := t.open()
	if err != nil {
		return nil, nil, err
	}
	defer done()
	r, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: s.handle, Name: s.name, Auth: s.session(nil, tpm2.AESEncryption(128, tpm2.EncryptIn))},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: auth},
			Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data}),
		}},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgKeyedHash,
			NameAlg: tpm2.TPMAlgSHA256,
			// The lockout of the TPM counts the wrong values.
			ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true},
		}),
	}.Execute(tpm)
	if err != nil {
		return nil, nil, err
	}
	return tpm2.Marshal(r.OutPublic), tpm2.Marshal(r.OutPrivate), nil
}

// load loads the object of public and private under the storage key.
func load(tpm transport.TPM, s *srk, public, private []byte) (*tpm2.LoadResponse, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](public)
	if err != nil {
		return nil, err
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](private)
	if err != nil {
		return nil, err
	}
	return tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: s.handle, Name: s.name, Auth: s.session(nil, tpm2.AESEncryption(128, tpm2.EncryptIn))},
		InPublic:     *pub,
		InPrivate:    *priv,
	}.Execute(tpm)
}

// Unseal gives back the data of the object, to auth alone.
func (t TPM) Unseal(public, private, auth []byte) ([]byte, error) {
	tpm, s, done, err := t.open()
	if err != nil {
		return nil, err
	}
	defer done()
	l, err := load(tpm, s, public, private)
	if err != nil {
		return nil, err
	}
	defer tpm2.FlushContext{FlushHandle: l.ObjectHandle}.Execute(tpm)
	r, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: l.ObjectHandle, Name: l.Name, Auth: s.session(auth, tpm2.AESEncryption(128, tpm2.EncryptOut))}}.Execute(tpm)
	if errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCBadAuth) {
		return nil, ErrAuth
	}
	if errors.Is(err, tpm2.TPMRCLockout) {
		return nil, ErrLockout
	}
	if err != nil {
		return nil, err
	}
	return r.OutData.Buffer, nil
}

// lockoutAuthSet is the bit of TPMA_PERMANENT telling that the lockout
// hierarchy has an authorization (TPM 2.0 Library, part 2, 8.6).
const lockoutAuthSet = 1 << 2

// inLockout is the bit of TPMA_PERMANENT telling that the TPM waits after
// too many wrong values.
const inLockout = 1 << 9

// Lockout is the limit of the tries of the TPM (TPM 2.0 Library, part 2,
// 6.13): MaxTries wrong values before it waits, then one more each Interval
// seconds; a wrong authorization of the lockout waits Recovery seconds.
type Lockout struct {
	// Protected: the lockout hierarchy has an authorization; without one,
	// anyone who has the TPM may reset the count of the wrong values, and a
	// short code sealed by it would be guessed (ARCHITECTURE.md 6.0.1 and
	// 12.10).
	Protected bool
	// Waiting: too many wrong values, the TPM refuses the objects it seals
	// until its interval passes or the lockout ends the wait.
	Waiting bool
	// Failures: the wrong values the TPM counts now, one less each
	// Interval seconds.
	Failures                     uint32
	MaxTries, Interval, Recovery uint32
}

// Lockout reads the limit of the tries of this TPM.
func (t TPM) Lockout() (Lockout, error) {
	open := t.openDevice
	if open == nil {
		open = linuxtpm.Open
	}
	tpm, err := open(t.Path)
	if err != nil {
		return Lockout{}, err
	}
	defer tpm.Close()
	read := func(property tpm2.TPMPT) (uint32, error) {
		r, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(property), PropertyCount: 1}.Execute(tpm)
		if err != nil {
			return 0, err
		}
		properties, err := r.CapabilityData.Data.TPMProperties()
		if err != nil {
			return 0, err
		}
		for _, p := range properties.TPMProperty {
			if p.Property == property {
				return p.Value, nil
			}
		}
		return 0, fmt.Errorf("no property %#x", property)
	}
	var l Lockout
	permanent, err := read(tpm2.TPMPTPermanent)
	if err != nil {
		return Lockout{}, err
	}
	l.Protected = permanent&lockoutAuthSet != 0
	l.Waiting = permanent&inLockout != 0
	for _, p := range []struct {
		property tpm2.TPMPT
		value    *uint32
	}{{tpm2.TPMPTLockoutCounter, &l.Failures}, {tpm2.TPMPTMaxAuthFail, &l.MaxTries}, {tpm2.TPMPTLockoutInterval, &l.Interval}, {tpm2.TPMPTLockoutRecovery, &l.Recovery}} {
		if *p.value, err = read(p.property); err != nil {
			return Lockout{}, err
		}
	}
	return l, nil
}

// lockoutError tells a wrong authorization of the lockout, which the TPM
// then refuses for its recovery time, from the rest.
func lockoutError(err error) error {
	switch {
	case errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCBadAuth):
		return ErrAuth
	case errors.Is(err, tpm2.TPMRCLockout):
		return ErrLockout
	}
	return err
}

// ChangeLockout gives the lockout hierarchy the authorization auth in place
// of old, empty when it has none (ARCHITECTURE.md 12.10).
func (t TPM) ChangeLockout(old, auth []byte) error {
	tpm, s, done, err := t.open()
	if err != nil {
		return err
	}
	defer done()
	// The TPM answers under the new authorization, which go-tpm does not
	// check: old goes as a password, readable on the bus, and auth
	// encrypted by a session salted by the storage key, there for that
	// alone (ARCHITECTURE.md 12.10).
	encrypt := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(s.handle, s.public))
	_, err = tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(old)},
		NewAuth:    tpm2.TPM2BAuth{Buffer: auth},
	}.Execute(tpm, encrypt)
	return lockoutError(err)
}

// legacyRW is the TPM as the legacy package of go-tpm reads and writes it:
// a command written, its response read.
type legacyRW struct {
	tpm transport.TPM
	out []byte
}

func (r *legacyRW) Write(b []byte) (int, error) {
	out, err := r.tpm.Send(b)
	if err != nil {
		return 0, err
	}
	r.out = out
	return len(b), nil
}

func (r *legacyRW) Read(b []byte) (int, error) {
	if len(r.out) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.out)
	r.out = r.out[n:]
	return n, nil
}

// legacyError tells a wrong authorization of the lockout and its wait in
// the errors of the legacy package.
func legacyError(err error) error {
	var session legacy.SessionError
	var warning legacy.Warning
	switch {
	case errors.As(err, &session) && (session.Code == legacy.RCAuthFail || session.Code == legacy.RCBadAuth):
		return ErrAuth
	case errors.As(err, &warning) && warning.Code == legacy.RCLockout:
		return ErrLockout
	}
	return err
}

// The two commands of the limit of the tries go-tpm sends only through its
// legacy package, by a password session: the authorization of the lockout
// crosses the bus of the TPM in clear while they run, rarely, read only by
// someone listening inside the computer, who could read the codes at the
// keyboard as well (ARCHITECTURE.md 12.10, risk accepted).

// LockoutParameters sets the limit of the tries, authorized by the lockout
// auth: maxTries wrong values before the wait, then one more each interval
// seconds; a wrong lockout authorization itself waits recovery seconds.
func (t TPM) LockoutParameters(auth []byte, maxTries, interval, recovery uint32) error {
	return t.legacy(func(rw io.ReadWriter) error {
		return legacy.DictionaryAttackParameters(rw, legacy.AuthCommand{Session: legacy.HandlePasswordSession, Attributes: legacy.AttrContinueSession, Auth: auth}, maxTries, interval, recovery)
	})
}

// LockoutReset ends the wait of the TPM after too many wrong values,
// authorized by the lockout auth.
func (t TPM) LockoutReset(auth []byte) error {
	return t.legacy(func(rw io.ReadWriter) error {
		return legacy.DictionaryAttackLockReset(rw, legacy.AuthCommand{Session: legacy.HandlePasswordSession, Attributes: legacy.AttrContinueSession, Auth: auth})
	})
}

// ClearForbidden tells whether the TPM refuses to be cleared.
func (t TPM) ClearForbidden() (forbidden bool, err error) {
	err = t.direct(func(tpm transport.TPM) error {
		forbidden, err = tpmclear.Forbidden(tpm)
		return err
	})
	return forbidden, err
}

// ForbidClear forbids the system to clear the TPM, authorized by the
// lockout auth (ARCHITECTURE.md 12.10), sent by a password session as the
// limit of the tries.
func (t TPM) ForbidClear(auth []byte) error {
	return t.direct(func(tpm transport.TPM) error {
		return lockoutError(tpmclear.ForbidWith(tpm, auth))
	})
}

// direct runs command on the TPM, without the storage key.
func (t TPM) direct(command func(transport.TPM) error) error {
	open := t.openDevice
	if open == nil {
		open = linuxtpm.Open
	}
	tpm, err := open(t.Path)
	if err != nil {
		return err
	}
	defer tpm.Close()
	return command(tpm)
}

func (t TPM) legacy(command func(io.ReadWriter) error) error {
	open := t.openDevice
	if open == nil {
		open = linuxtpm.Open
	}
	tpm, err := open(t.Path)
	if err != nil {
		return err
	}
	defer tpm.Close()
	return legacyError(command(&legacyRW{tpm: tpm}))
}

// ChangeAuth gives the private part of the object under auth, opened by
// old; the public part stays.
func (t TPM) ChangeAuth(public, private, old, auth []byte) ([]byte, error) {
	tpm, s, done, err := t.open()
	if err != nil {
		return nil, err
	}
	defer done()
	l, err := load(tpm, s, public, private)
	if err != nil {
		return nil, err
	}
	defer tpm2.FlushContext{FlushHandle: l.ObjectHandle}.Execute(tpm)
	r, err := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: l.ObjectHandle, Name: l.Name, Auth: s.session(old, tpm2.AESEncryption(128, tpm2.EncryptIn))},
		ParentHandle: tpm2.NamedHandle{Handle: s.handle, Name: s.name},
		NewAuth:      tpm2.TPM2BAuth{Buffer: auth},
	}.Execute(tpm)
	if errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCBadAuth) {
		return nil, ErrAuth
	}
	if errors.Is(err, tpm2.TPMRCLockout) {
		return nil, ErrLockout
	}
	if err != nil {
		return nil, err
	}
	return tpm2.Marshal(r.OutPrivate), nil
}
