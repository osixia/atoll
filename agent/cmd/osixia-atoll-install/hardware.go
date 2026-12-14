package main

import (
	"errors"
	"os"
	"path/filepath"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

// iommuGroups is where the kernel lists the IOMMU groups; none when the
// IOMMU is absent or turned off in the firmware.
var iommuGroups = "/sys/kernel/iommu_groups"

// checkIOMMU stops the installation, before any question, on a computer
// without IOMMU (ARCHITECTURE.md 11.6, « Prérequis matériel »): our ISO
// gives its controllers to the system VMs, which it cannot do without one.
func checkIOMMU() error {
	groups, err := os.ReadDir(iommuGroups)
	if err == nil && len(groups) > 0 {
		return nil
	}
	if err == nil {
		err = errors.New("no IOMMU group")
	}
	return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Un réglage de cet ordinateur manque",
		"Osixia Atoll a besoin de la virtualisation des périphériques, souvent appelée VT-d ou AMD-Vi, dans les réglages de démarrage de l’ordinateur. Activez-la, puis recommencez l’installation. Sinon, Osixia Atoll peut s’ajouter à un ordinateur qui a déjà Linux.",
		errors.Join(errors.New(filepath.Base(iommuGroups)), err))
}
