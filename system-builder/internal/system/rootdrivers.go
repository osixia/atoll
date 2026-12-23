package system

import (
	"fmt"
	"strings"
)

// rootDrivers are the drivers the initramfs of the system needs to open
// root, which dracut does not find by itself: those of the TPM, and those
// of a root authenticated besides encrypted (ARCHITECTURE.md 6.0.1,
// « Chiffrement authentifié »), dm-integrity under dm-crypt, which asks the
// kernel for authenc(hmac(sha256),xts(aes)).
const rootDrivers = "tpm_tis tpm_crb dm_integrity dm_crypt authenc hmac sha256 xts"

// integrityDrivers are those without which an authenticated root never
// opens: the build stops when the initramfs lacks one.
var integrityDrivers = []string{"dm_integrity", "dm_crypt", "authenc"}

// checkRootDrivers looks for integrityDrivers in the list of the files of
// the initramfs, or among the modules part of the kernel (modules.builtin).
func checkRootDrivers(initramfs string, builtin []byte) error {
	present := map[string]bool{}
	for _, text := range []string{initramfs, string(builtin)} {
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			for _, suffix := range []string{".zst", ".xz", ".gz"} {
				line = strings.TrimSuffix(line, suffix)
			}
			if strings.HasSuffix(line, ".ko") {
				present[moduleName(line)] = true
			}
		}
	}
	for _, d := range integrityDrivers {
		if !present[d] {
			return fmt.Errorf("the initramfs lacks %s, which an authenticated root needs", d)
		}
	}
	return nil
}
