package system

import (
	"strings"
	"testing"
)

// The sealing of the disks runs in a unit of its own before the agent, at
// each of its starts, under its own profile, never in the agent's unit.
func TestDisksSealedByTheirOwnUnitBeforeTheAgent(t *testing.T) {
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	agent := files["usr/lib/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-iso.conf"].Content
	for _, want := range []string{"\nWants=osixia-atoll-system-fetch.socket osixia-atoll-mdm-fetch.socket osixia-atoll-dbx.service " + sealDisksUnit + "\n", "\nAfter=osixia-atoll-system-fetch.socket osixia-atoll-mdm-fetch.socket " + sealDisksUnit + "\n"} {
		if !strings.Contains(agent, want) {
			t.Errorf("agent without %q: %q", want, agent)
		}
	}
	if strings.Contains(agent, "ExecStartPre") || strings.Contains(agent, "--seal-disks") {
		t.Fatalf("sealing in the unit of the agent: %q", agent)
	}
	seal := files["usr/lib/systemd/system/"+sealDisksUnit].Content
	for _, want := range []string{
		"\nType=oneshot\n",
		"\nExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --seal-disks --installation=iso\n",
		"\nRefuseManualStart=yes\n",
		"\nConditionKernelCommandLine=!" + InstallFlag + "\n",
		"\nNoNewPrivileges=yes\n",
		"\nAppArmorProfile=-osixia-atoll-seal-disks\n",
		"\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_IPC_LOCK CAP_DAC_OVERRIDE\n",
		"\nProtectSystem=strict\n",
		"\nReadWritePaths=/run/osixia-atoll " + rootLocksLock + " -/run/cryptsetup\n",
		"\nRestrictAddressFamilies=AF_UNIX\n",
	} {
		if !strings.Contains(seal, want) {
			t.Errorf("sealing without %q: %q", want, seal)
		}
	}
	// Run again by each start of the agent, and /sys as the computer's.
	for _, refused := range []string{"RemainAfterExit", "PrivateNetwork", "ExecStart=+", "ExecStart=-"} {
		if strings.Contains(seal, refused) {
			t.Errorf("sealing with %s: %q", refused, seal)
		}
	}
	if got := files["usr/lib/tmpfiles.d/osixia-atoll-root-lock.conf"].Content; got != "f "+rootLocksLock+" 0600 root root -\n" {
		t.Fatalf("lock of the locks of root %q", got)
	}
}
