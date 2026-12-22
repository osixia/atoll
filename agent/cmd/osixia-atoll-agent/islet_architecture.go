package main

import (
	"encoding/xml"
	"errors"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/isletarch"
	"github.com/osixia/atoll/contracts/isletfile"
)

// The agent selects the execution model, never a path or accelerator from
// the interface. An unavailable fallback never becomes an unconfined VM.
func checkIsletExecution(system, architecture string) error {
	if !isletarch.Runnable(runtime.GOARCH, system, architecture) {
		return errors.New("Cet îlot ne peut pas fonctionner sur cet ordinateur.")
	}
	if !isletarch.Emulated(runtime.GOARCH, architecture) {
		return nil
	}
	// The firmware with its Secure Boot too (ARCHITECTURE.md 11.1), which
	// libvirt chooses under « Démarrage vérifié ».
	for _, path := range []string{"/usr/bin/qemu-system-aarch64", "/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd", "/usr/share/AAVMF/AAVMF_CODE.ms.fd", "/usr/share/AAVMF/AAVMF_VARS.ms.fd"} {
		st, err := os.Stat(path)
		if err != nil {
			return errors.New("Le mode de dépannage n’est pas installé sur cet ordinateur.")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&022 != 0 {
			return errors.New("Le mode de dépannage ne peut pas être vérifié sur cet ordinateur.")
		}
	}
	return nil
}

func manifestRunsHere(m isletfile.Manifest) error {
	return checkIsletExecution(m.System, m.Architecture)
}

func managedXMLArchitecture(raw []byte, architecture string) error {
	var d struct {
		Type string `xml:"type,attr"`
		OS   struct {
			Type struct {
				Arch    string `xml:"arch,attr"`
				Machine string `xml:"machine,attr"`
			} `xml:"type"`
		} `xml:"os"`
		CPU struct {
			Model string `xml:"model"`
		} `xml:"cpu"`
	}
	if err := xml.Unmarshal(raw, &d); err != nil {
		return err
	}
	if isletarch.Effective(architecture) == "arm64" {
		if d.Type != "qemu" || d.OS.Type.Arch != "aarch64" || d.OS.Type.Machine != "virt" && !strings.HasPrefix(d.OS.Type.Machine, "virt-") || d.CPU.Model != "cortex-a72" {
			return errors.New("unexpected fallback islet model")
		}
	} else if d.OS.Type.Arch != "" && (d.Type != "kvm" || d.OS.Type.Arch != "x86_64") {
		return errors.New("unexpected native islet model")
	}
	return nil
}
