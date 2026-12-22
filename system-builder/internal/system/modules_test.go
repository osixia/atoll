package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kernelModules writes the modules.dep and modules.builtin of a kernel
// with modules and builtin, as depmod does.
func kernelModules(t *testing.T, modules, builtin []string) string {
	t.Helper()
	dir := t.TempDir()
	var dep strings.Builder
	for _, m := range modules {
		dep.WriteString(m + ":\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "modules.dep"), []byte(dep.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modules.builtin"), []byte(strings.Join(builtin, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// treeModules are the paths of bootModules in a kernel, with dashes as
// some files have them, the first part of the kernel.
func treeModules() (modules, builtin []string) {
	for i, m := range bootModules {
		p := "kernel/x/" + strings.ReplaceAll(m, "_", "-") + ".ko"
		if i == 0 {
			builtin = append(builtin, p)
			continue
		}
		modules = append(modules, p)
	}
	return modules, builtin
}

func TestBootModulesListsEachModuleAndTheCodecs(t *testing.T) {
	modules, builtin := treeModules()
	modules = append(modules, "kernel/sound/hda/codecs/realtek/snd-hda-codec-alc269.ko", "kernel/sound/hda/codecs/snd-hda-codec-generic.ko", "kernel/sound/core/snd-seq.ko")
	f, err := bootModulesFile(kernelModules(t, modules, builtin))
	if err != nil {
		t.Fatal(err)
	}
	if f.Path != "etc/modules-load.d/osixia-atoll-iso.conf" {
		t.Fatalf("path %q: systemd-modules-load reads it, dracut leaves it out of the initramfs", f.Path)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(f.Content, "\n") {
		lines[l] = true
	}
	for _, m := range append(append([]string{}, bootModules...), "snd_hda_codec_alc269", "snd_hda_codec_generic") {
		if !lines[m] {
			t.Errorf("%s not loaded", m)
		}
	}
	if lines["snd_seq"] {
		t.Error("a module outside the list loaded")
	}
}

func TestBootModulesStopTheBuildWhenOneIsMissing(t *testing.T) {
	modules, builtin := treeModules()
	codec := "kernel/sound/hda/codecs/snd-hda-codec-generic.ko"
	if _, err := bootModulesFile(kernelModules(t, append(modules[1:], codec), builtin)); err == nil || !strings.Contains(err.Error(), bootModules[1]) {
		t.Fatalf("missing module accepted: %v", err)
	}
	if _, err := bootModulesFile(kernelModules(t, modules, builtin)); err == nil || !strings.Contains(err.Error(), bootModuleDirs[0]) {
		t.Fatalf("codecs missing accepted: %v", err)
	}
}

func TestBootModulesLeaveTheUSBDriversToHoldUSB(t *testing.T) {
	if err := checkBootModules(); err != nil {
		t.Fatal(err)
	}
	saved := bootModules
	defer func() { bootModules = saved }()
	for _, m := range append([]string{"xhci-pci", "hci_vhci", "vhci-hcd"}, HostUSBDrivers...) {
		bootModules = append(append([]string{}, saved...), m)
		if checkBootModules() == nil {
			t.Errorf("%s loaded before the lock", m)
		}
	}
}

func TestModulesLockedBeforeTheAgentAfterTheUSBDrivers(t *testing.T) {
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	lock := files["usr/lib/systemd/system/"+modulesLockUnit].Content
	for _, want := range []string{
		"After=systemd-modules-load.service systemd-udev-trigger.service " + holdUSBUnit + "\n",
		"Before=osixia-atoll-agent.service libvirtd.service virtqemud.service systemd-user-sessions.service\n",
		"ConditionKernelCommandLine=!" + InstallFlag + "\n",
		"TimeoutStartSec=3min\n",
		"AppArmorProfile=-osixia-atoll-modules-lock\n",
		"ExecStartPre=-/usr/bin/udevadm settle --timeout=60\nExecStartPre=-/usr/libexec/osixia-atoll/osixia-atoll-agent --wait-sound --installation=iso\nExecStart=",
		"ExecStart=/usr/lib/systemd/systemd-sysctl " + modulesLockConf + "\n",
	} {
		if !strings.Contains(lock, want) {
			t.Errorf("lock unit without %q: %q", want, lock)
		}
	}
	if files[modulesLockConf[1:]].Content != "kernel.modules_disabled = 1\n" || strings.Contains(modulesLockConf, "sysctl.d") {
		t.Fatalf("lock setting %q at %s", files[modulesLockConf[1:]].Content, modulesLockConf)
	}
	hold := files["usr/lib/systemd/system/"+holdUSBUnit].Content
	if !strings.Contains(hold, "Before="+modulesLockUnit+" osixia-atoll-agent.service\n") || !strings.Contains(hold, "--hold-usb --installation=iso\n") || !strings.Contains(hold, "AppArmorProfile=-osixia-atoll-hold-usb\n") {
		t.Fatalf("USB drivers not loaded before the lock: %q", hold)
	}
	for _, unit := range []string{holdUSBUnit, modulesLockUnit} {
		if files["usr/lib/systemd/system/multi-user.target.wants/"+unit].Link != "../"+unit {
			t.Errorf("%s not started", unit)
		}
	}
	if agent := files["usr/lib/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-iso.conf"].Content; strings.Contains(agent, "--hold-usb") {
		t.Fatalf("USB drivers loaded by the agent, after the lock: %q", agent)
	}
}
