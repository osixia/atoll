package main

import (
	"errors"
	"os"
	"strings"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
)

// Only our ISO owns the security index. The installer requires a clean TPM.
// An existing generation must never turn into an uncounted installation,
// even when the TPM is no longer visible to the kernel.
func openAdministrator(path string, iso bool, sealer recoverykey.Sealer, probe func(bool) (admin.Counter, error)) (*admin.Admin, error) {
	if iso {
		c, err := probe(sealer != nil)
		if err != nil {
			a, _ := admin.OpenCounted(path, nil, sealer)
			return a, err
		}
		if c == nil && sealer == nil {
			return admin.OpenWithoutTPM(path)
		}
		return admin.OpenCounted(path, c, sealer)
	}
	return admin.Open(path, sealer)
}

// A missing resource manager alone does not establish that there is no
// TPM 2.0. As in the installer, check the kernel's description as well.
func securityCounter(device bool) (admin.Counter, error) {
	if !device {
		const dir = "/sys/class/tpm/tpm0"
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		version, err := os.ReadFile(dir + "/tpm_version_major")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(version)) == "1" {
			return nil, nil
		}
		return nil, admin.ErrUnavailable
	}
	return tpmcounter.Open("/dev/tpmrm0", tpmcounter.SecurityIndex)
}
