package main

import (
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/isletdomain"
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
	native := `<domain type='kvm'><os><type arch='x86_64' machine='pc-q35-10.0'>hvm</type></os></domain>`
	for _, machine := range []string{"pc-q35-10.0", "pc-q35-noble", "pc-q35-noble-v2"} {
		if err := managedXMLArchitecture([]byte(strings.ReplaceAll(native, "pc-q35-10.0", machine)), "amd64"); err != nil {
			t.Errorf("%s: %v", machine, err)
		}
	}
	// Without its version, the machine would follow the next QEMU; another
	// one, or none, is not the model of an islet.
	for _, pair := range [][2]string{{"type='kvm'", "type='qemu'"}, {"x86_64", "aarch64"}, {" arch='x86_64'", ""}, {" machine='pc-q35-10.0'", ""},
		{"pc-q35-10.0", "q35"}, {"pc-q35-10.0", "ubuntu-q35"}, {"pc-q35-10.0", "pc-q35-"}, {"pc-q35-10.0", "pc-i440fx-10.0"}, {"pc-q35-10.0", "microvm"}, {"pc-q35-10.0", "virt-10.0"}} {
		if err := managedXMLArchitecture([]byte(strings.ReplaceAll(native, pair[0], pair[1])), "amd64"); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	for _, machine := range []string{"virt", "virt-", "xvirt-10.0"} {
		if err := managedXMLArchitecture([]byte(strings.ReplaceAll(arm, "virt-10.0", machine)), "arm64"); err == nil {
			t.Errorf("accepted %s", machine)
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

// asLibvirt is a definition of isletdomain as libvirt gives it back: the
// machine with its version.
func asLibvirt(definition string) string {
	return strings.NewReplacer("machine='q35'", "machine='pc-q35-10.0'", "machine='virt'", "machine='virt-10.0'").Replace(definition)
}

// The models of isletdomain pass once libvirt gave their machine its
// version, and not before.
func TestManagedArchitectureOfModels(t *testing.T) {
	for _, c := range [][2]string{{"linux", "amd64"}, {"windows", "amd64"}, {"linux", "arm64"}} {
		definition, err := (isletdomain.Domain{ID: "islet-aaaaaaaa", Architecture: c[1], MemoryMiB: 1024, CPUs: 1, Screens: 1}).Definition(c[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := managedXMLArchitecture([]byte(asLibvirt(definition)), c[1]); err != nil {
			t.Errorf("%v: %v", c, err)
		}
		if err := managedXMLArchitecture([]byte(definition), c[1]); err == nil {
			t.Errorf("%v: accepted without its version", c)
		}
	}
}
