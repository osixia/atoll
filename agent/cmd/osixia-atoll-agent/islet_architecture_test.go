package main

import (
	"strings"
	"testing"
)

func TestManagedArchitecture(t *testing.T) {
	arm := `<domain type='qemu'><os><type arch='aarch64' machine='virt-10.0'>hvm</type></os><cpu><model>cortex-a72</model></cpu></domain>`
	if err := managedXMLArchitecture([]byte(arm), "arm64"); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"type='qemu'", "type='kvm'"}, {"aarch64", "x86_64"}, {"virt-10.0", "q35"}, {"cortex-a72", "max"}} {
		if err := managedXMLArchitecture([]byte(strings.ReplaceAll(arm, pair[0], pair[1])), "arm64"); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	if err := managedXMLArchitecture([]byte(arm), "amd64"); err == nil {
		t.Fatal("ARM substituted for native")
	}
	if err := checkIsletExecution("windows", "arm64"); err == nil {
		t.Fatal("Windows ARM accepted")
	}
	if err := checkIsletExecution("linux", "amd64"); err != nil {
		t.Fatal(err)
	}
}
