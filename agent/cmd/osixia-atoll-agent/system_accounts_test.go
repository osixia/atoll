package main

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/convertvm"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/agentipc"
)

// systemVMDefinitions are the definitions of the system VMs, by the source
// that writes each, with the account of its QEMU. A new system VM is added
// here with its own (ARCHITECTURE.md 11.6, « Un compte par VM système »).
func systemVMDefinitions(t *testing.T) map[string]struct {
	definition string
	uid        int
	devices    bool
} {
	t.Helper()
	pci, err := sysvm.ParsePCI("0000:00:14.0", "test")
	if err != nil {
		t.Fatal(err)
	}
	type vm = struct {
		definition string
		uid        int
		devices    bool
	}
	convert := sysvm.ConvertAccount(3)
	return map[string]vm{
		"agent/internal/usbvm/domain.go":                 {usbvm.DomainXML(usbvm.Config{Name: "usb", Controllers: pci}), sysvm.USBAccount.UID, true},
		"agent/internal/netvm/vm.go":                     {netvm.DomainXML(netvm.Config{Name: "network", Cards: pci, USB: true}), sysvm.NetworkAccount.UID, true},
		"agent/internal/btvm/btvm.go":                    {btvm.DomainXML(btvm.Config{Name: "bluetooth"}), sysvm.BluetoothAccount.UID, false},
		"agent/internal/vpnvm/vm.go":                     {vpnvm.DomainXML(vpnvm.Config{Name: "vpn"}), sysvm.VPNAccount.UID, false},
		"agent/internal/fwvm/vm.go":                      {fwvm.DomainXML(fwvm.Config{Name: "firewall", Environments: []int{0, 1}, Portal: true}), sysvm.FirewallAccount.UID, false},
		"agent/internal/convertvm/convertvm.go":          {convertvm.DomainXML("convert", "/k", "/i", "/o", convert), convert.UID, false},
		"agent/cmd/osixia-atoll-agent/managed_portal.go": {portalDefinition(990, 990), 990, true},
	}
}

// Every system VM runs under an account of its own, and only those given
// something of the computer let libvirt change an owner.
func TestSystemVMAccounts(t *testing.T) {
	seen := map[int]string{}
	for source, vm := range systemVMDefinitions(t) {
		var d struct {
			Labels []struct {
				Type    string `xml:"type,attr"`
				Model   string `xml:"model,attr"`
				Relabel string `xml:"relabel,attr"`
				Label   string `xml:"label"`
			} `xml:"seclabel"`
		}
		if err := xml.Unmarshal([]byte(vm.definition), &d); err != nil {
			t.Fatal(source, err)
		}
		relabel := map[bool]string{true: "yes", false: "no"}[vm.devices]
		if len(d.Labels) != 1 || d.Labels[0].Type != "static" || d.Labels[0].Model != "dac" ||
			d.Labels[0].Label != fmt.Sprintf("+%d:+%d", vm.uid, vm.uid) || d.Labels[0].Relabel != relabel {
			t.Errorf("%s: %+v, want account %d, relabel %s", source, d.Labels, vm.uid, relabel)
		}
		if hostdev := strings.Contains(vm.definition, "<hostdev"); hostdev && !vm.devices {
			t.Errorf("%s: devices QEMU could not open", source)
		}
		if other := seen[vm.uid]; other != "" {
			t.Errorf("%s and %s share account %d", source, other, vm.uid)
		}
		seen[vm.uid] = source
	}
}

// The numbers and the names never meet: the system VMs between them, the
// islets, the people.
func TestSystemVMAccountsApart(t *testing.T) {
	names, numbers := map[string]bool{portalAccount: true}, map[int]bool{}
	for index := range envlist.MaxIndex {
		names[isletIdentityName(isletUIDBase+index)] = true
		numbers[isletUIDBase+index] = true
	}
	for _, a := range sysvm.Accounts() {
		if names[a.Name] || numbers[a.UID] || runtimeIsletUID(a.UID) || a.UID >= personUIDFirst && a.UID <= personUIDLast {
			t.Errorf("account %+v already taken", a)
		}
		// In the same 65536 numbers as the islets, one reserve to keep free.
		if a.UID>>16 != isletUIDBase>>16 {
			t.Errorf("account %+v outside the reserve", a)
		}
		// The bound of useradd and utmp, and no identifier of a person, which
		// has no dash (validPersonID).
		if len(a.Name) > 31 || validPersonID(strings.TrimPrefix(a.Name, "osixia-atoll-")) {
			t.Errorf("name %s", a.Name)
		}
		names[a.Name], numbers[a.UID] = true, true
	}
	if err := prepareSystemVMIdentity(t.Context(), sysvm.Account{Name: "osixia-atoll-vm-new", UID: sysvm.USBAccount.UID + 99}); err == nil {
		t.Error("an account outside the list published")
	}
	if err := prepareSystemVMIdentity(t.Context(), sysvm.Account{Name: sysvm.USBAccount.Name, UID: sysvm.NetworkAccount.UID}); err == nil {
		t.Error("the number of another VM published")
	}
}

// The groups of the system VMs give them neither the islets' references nor
// the graphics node, and are the ones the packages make.
func TestSystemVMGroups(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// The records must be root's: only their names are read here.
	name := sysvm.USBAccount.Name
	if err := publishMemberships(root, name, []string{"kvm", agentipc.SystemVMsGroup}); err != nil {
		t.Fatal(err)
	}
	entries, err := fs.Glob(root.FS(), "*")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{name + ":kvm.membership", name + ":" + agentipc.SystemVMsGroup + ".membership", name + ":" + name + ".membership"}
	slices.Sort(want)
	if !slices.Equal(entries, want) {
		t.Fatalf("records %v, want %v", entries, want)
	}
	for file, line := range map[string]string{
		"agent/deploy/osixia-atoll.sysusers":   "g " + agentipc.SystemVMsGroup + " -\nm " + portalAccount + " " + agentipc.SystemVMsGroup + "\n",
		"debian/osixia-atoll-station.tmpfiles": "group:" + agentipc.SystemVMsGroup + ":--x",
	} {
		data, err := os.ReadFile(filepath.Join("../../..", file))
		if err != nil || !strings.Contains(string(data), line) {
			t.Errorf("%s: %q missing (%v)", file, line, err)
		}
	}
}

// A system VM added without its account fails here: a definition of a VM
// written elsewhere than in the sources known, a VM started past
// sysvm.Create, or a manager that publishes no account.
func TestNoSystemVMWithoutAccount(t *testing.T) {
	known := []string{"contracts/isletdomain/domain.go"}
	for source := range systemVMDefinitions(t) {
		known = append(known, source)
	}
	// The islets and the portal are defined, then started: their account is
	// checked by managed_islets.go and portalVM.account.
	starts := map[string]bool{"agent/internal/sysvm/account.go": true}
	defines := regexp.MustCompile(`"(create|define)", "/dev/stdin"`)
	manager := regexp.MustCompile(`&(usbvm|netvm|btvm|vpnvm|fwvm|convertvm)\.Manager\{`)
	root := "../../.."
	var found []string
	for _, module := range []string{"agent", "contracts"} {
		err := filepath.WalkDir(filepath.Join(root, module), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			source, _ := filepath.Rel(root, path)
			text := string(data)
			if strings.Contains(text, "<domain type=") {
				found = append(found, source)
				if !slices.Contains(known, source) {
					t.Errorf("%s defines a VM without an account known here", source)
				}
			}
			for _, m := range defines.FindAllStringSubmatch(text, -1) {
				if m[1] == "create" && !starts[source] {
					t.Errorf("%s starts a VM past sysvm.Create", source)
				}
			}
			for _, at := range manager.FindAllStringIndex(text, -1) {
				// keptUSB only follows the inputs the computer keeps: it runs no
				// VM, and without Prepare sysvm.Create would refuse to.
				if source == "agent/cmd/osixia-atoll-agent/kept_usb.go" {
					continue
				}
				if end := min(at[1]+200, len(text)); !strings.Contains(text[at[0]:end], "Prepare: prepareSystemVMIdentity") {
					t.Errorf("%s: %s without Prepare", source, text[at[0]:at[1]])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(found)
	slices.Sort(known)
	if !slices.Equal(found, known) {
		t.Errorf("definitions of VMs in %v, want %v", found, known)
	}
}
