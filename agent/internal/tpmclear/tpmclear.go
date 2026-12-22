// Package tpmclear clears the TPM at the first start of our ISO, then
// forbids the system to clear it again (ARCHITECTURE.md 6.0.1, « Premier
// démarrage »): TPM2_Clear and TPM2_ClearControl by the lockout hierarchy,
// with no authorization, which the installation checked (section 6.0,
// « TPM à l'installation complète »); TPM2_ClearControl again with the
// authorization of the lockout once osixia-atoll-agent sets one
// (ARCHITECTURE.md 12.10).
package tpmclear

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// DisableClear is the bit of TPMA_PERMANENT set while TPM2_Clear is
// refused (TPM 2.0 Library, part 2): only TPM2_ClearControl by the
// platform, which the firmware holds, clears it again.
const DisableClear = 1 << 8

// LockoutAuthSet is the bit of TPMA_PERMANENT set while the lockout
// hierarchy has an authorization.
const LockoutAuthSet = 1 << 2

// lockout authorizes by the lockout hierarchy, with its empty value.
var lockout = tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}

// Forbidden tells whether the TPM refuses TPM2_Clear.
func Forbidden(t transport.TPM) (bool, error) {
	v, err := permanent(t)
	return v&DisableClear != 0, err
}

// LockoutHeld tells whether the lockout hierarchy has an authorization:
// Clear and Forbid, which send none, would then fail and cost the
// recovery time of the lockout.
func LockoutHeld(t transport.TPM) (bool, error) {
	v, err := permanent(t)
	return v&LockoutAuthSet != 0, err
}

// permanent is TPMA_PERMANENT.
func permanent(t transport.TPM) (uint32, error) {
	r, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTPermanent), PropertyCount: 1}.Execute(t)
	if err != nil {
		return 0, err
	}
	props, err := r.CapabilityData.Data.TPMProperties()
	if err != nil {
		return 0, err
	}
	if len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != tpm2.TPMPTPermanent {
		return 0, errors.New("TPMA_PERMANENT not read")
	}
	return props.TPMProperty[0].Value, nil
}

// Clear clears the TPM: its storage hierarchy gets a new seed, and nothing
// sealed under the old one loads any more.
func Clear(t transport.TPM) error {
	_, err := tpm2.Clear{AuthHandle: lockout}.Execute(t)
	return err
}

// Forbid sets disableClear by TPM2_ClearControl: TPM2_Clear is refused
// until the firmware clears it by the platform hierarchy.
func Forbid(t transport.TPM) error {
	return clearControl(t, true, nil)
}

// ForbidWith is Forbid by the lockout hierarchy whose authorization is
// auth.
func ForbidWith(t transport.TPM, auth []byte) error {
	return clearControl(t, true, auth)
}

// clearControl sends TPM2_ClearControl by the lockout hierarchy and a
// password session with its value auth, empty when it has none; go-tpm
// has no structure for it. The value crosses the bus of the TPM in clear,
// as for the limit of the tries (ARCHITECTURE.md 12.10).
func clearControl(t transport.TPM, disable bool, auth []byte) error {
	const (
		tagSessions    = 0x8002
		ccClearControl = 0x00000127
		rhLockout      = 0x4000000A
		rsPassword     = 0x40000009
	)
	cmd := binary.BigEndian.AppendUint16(nil, tagSessions)
	cmd = binary.BigEndian.AppendUint32(cmd, 0) // size, below
	cmd = binary.BigEndian.AppendUint32(cmd, ccClearControl)
	cmd = binary.BigEndian.AppendUint32(cmd, rhLockout)
	if len(auth) > 64 {
		return errors.New("TPM2_ClearControl: authorization too long")
	}
	// The authorization area: the password session, no nonce, no
	// attribute, the value.
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(4+2+1+2+len(auth)))
	cmd = binary.BigEndian.AppendUint32(cmd, rsPassword)
	cmd = binary.BigEndian.AppendUint16(cmd, 0)
	cmd = append(cmd, 0)
	cmd = binary.BigEndian.AppendUint16(cmd, uint16(len(auth)))
	cmd = append(cmd, auth...)
	yes := byte(0)
	if disable {
		yes = 1
	}
	cmd = append(cmd, yes)
	binary.BigEndian.PutUint32(cmd[2:], uint32(len(cmd)))
	rsp, err := t.Send(cmd)
	if err != nil {
		return err
	}
	if len(rsp) < 10 || binary.BigEndian.Uint32(rsp[2:]) != uint32(len(rsp)) {
		return fmt.Errorf("TPM2_ClearControl: response of %d bytes", len(rsp))
	}
	if rc := binary.BigEndian.Uint32(rsp[6:]); rc != 0 {
		return fmt.Errorf("TPM2_ClearControl: %w", tpm2.TPMRC(rc))
	}
	return nil
}
