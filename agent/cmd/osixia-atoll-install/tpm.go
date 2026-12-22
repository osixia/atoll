package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

var errTPMInUse = errors.New("TPM retains authorizations or counters")

// The firmware clears the TPM. The installer only reads it, even when
// installing unattended or when Secure Boot is unavailable. In particular
// tpmcounter.Open would create a missing index during this check.
func (c chainPaths) checkTPM() error {
	return checkInstallationTPM(c.tpm, "/dev/tpmrm0", linuxtpm.Open)
}

func checkInstallationTPM(sys, device string, open func(string) (transport.TPMCloser, error)) error {
	err := inspectInstallationTPM(sys, device, open)
	if err == nil {
		return nil
	}
	if errors.Is(err, errTPMInUse) {
		return stopped(installv1.StopKind_STOP_KIND_PROTECTION, "La puce de sécurité doit être remise à zéro",
			"Avant de continuer, vérifiez que vous avez une copie de vos données. Remettre la puce à zéro peut les rendre inaccessibles. Dans les réglages de démarrage de cet ordinateur, choisissez « Effacer le TPM » ou « Clear TPM », puis redémarrez sur la clé d’installation.", err)
	}
	return stopped(installv1.StopKind_STOP_KIND_PROTECTION, "Impossible de vérifier la puce de sécurité",
		"Éteignez cet ordinateur, puis redémarrez sur la clé d’installation. Si le problème persiste, faites vérifier la puce de sécurité.", err)
}

func inspectInstallationTPM(sys, device string, open func(string) (transport.TPMCloser, error)) error {
	dir := filepath.Join(sys, "tpm0")
	if _, err := os.Stat(dir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, devErr := os.Stat(device); errors.Is(devErr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("TPM device without sysfs entry: %w", err)
	}
	raw, err := readBounded(filepath.Join(dir, "tpm_version_major"), 16)
	if err != nil {
		return err
	}
	switch strings.TrimSpace(string(raw)) {
	case "1":
		return nil // No TPM 2.0 for Atoll.
	case "2":
	default:
		return errors.New("unknown TPM version")
	}
	chip, err := open(device)
	if err != nil {
		return err
	}
	defer chip.Close()
	return checkFreshTPM(chip)
}

func checkFreshTPM(chip transport.TPM) error {
	// TPMA_PERMANENT, bits 0..2 and 9 (TPM 2.0 Library, part 2), and
	// disableClear (bit 8): the first start clears the TPM (ARCHITECTURE.md
	// 6.0.1, « Premier démarrage »), which a clear in the firmware allows
	// again.
	const owner, endorsement, lockout, waiting = 1 << 0, 1 << 1, 1 << 2, 1 << 9
	for _, p := range []tpm2.TPMPT{tpm2.TPMPTPermanent, tpm2.TPMPTLockoutCounter} {
		r, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(p), PropertyCount: 1}.Execute(chip)
		if err != nil {
			return err
		}
		props, err := r.CapabilityData.Data.TPMProperties()
		if err != nil {
			return err
		}
		if len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != p {
			return fmt.Errorf("missing TPM property %#x", p)
		}
		v := props.TPMProperty[0].Value
		if p == tpm2.TPMPTPermanent {
			v &= owner | endorsement | lockout | waiting | tpmclear.DisableClear
		}
		if v != 0 {
			return fmt.Errorf("%w: property %#x", errTPMInUse, p)
		}
	}
	// A counter can survive with no administrator code. Even an uninitialized
	// index is evidence of prior use. Query both without authorization.
	for _, index := range []uint32{tpmcounter.Index, tpmcounter.SecurityIndex} {
		_, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(index)}.Execute(chip)
		if err == nil {
			return fmt.Errorf("%w: index %#x", errTPMInUse, index)
		}
		if !errors.Is(err, tpm2.TPMRCHandle) {
			return err
		}
	}
	return nil
}
