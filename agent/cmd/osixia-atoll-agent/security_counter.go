package main

import (
	"errors"
	"os"
	"path/filepath"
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

// holdFloors keeps the floors of the security state from being raised while
// this version is on trial, or files a return put aside may still come back
// (admin.HoldFloors), until the start is confirmed; the next start raises
// them otherwise.
func holdFloors(a *admin.Admin, dir string) {
	if startCounted() || stateAside(dir) {
		a.HoldFloors()
	}
}

// stateAside tells whether files a return put aside are still there.
func stateAside(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, stateLeftDir))
	return !errors.Is(err, os.ErrNotExist)
}
