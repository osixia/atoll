package system

import (
	"strings"
	"testing"
)

// The erasing is put after dracut's last program, whose place it takes; cut,
// it is taken up before any disk but root is opened, or the computer off.
func TestEraseUnits(t *testing.T) {
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	erase, resume := files["usr/lib/systemd/system/"+eraseUnit].Content, files["usr/lib/systemd/system/"+eraseResumeUnit].Content
	for unit, wants := range map[string][]string{
		erase: {"\nBefore=dracut-shutdown.service\n", "\nRemainAfterExit=yes\n", "\nExecStart=" + eraseProgram + " --prepare\n", "\nExecStop=" + eraseProgram + " --arm\n",
			"\nConditionKernelCommandLine=!" + InstallFlag + "\n", "\nAppArmorProfile=-osixia-atoll-erase\n"},
		resume: {"\nDefaultDependencies=no\n", "\nConditionPathExists=" + erasePlan + "\n", "\nWants=cryptsetup-pre.target\n",
			"\nBefore=cryptsetup-pre.target cryptsetup.target var-lib-osixia\\x2datoll.mount local-fs.target\n", "\nFailureAction=poweroff-force\n", "\nExecStart=" + eraseProgram + " --resume\n"},
	} {
		for _, want := range wants {
			if !strings.Contains(unit, want) {
				t.Errorf("no %q in %q", want, unit)
			}
		}
		if strings.Contains(unit, "WantedBy") || strings.Contains(unit, "ExecStart=-") {
			t.Errorf("%q", unit)
		}
	}
	if files["usr/lib/systemd/system/local-fs.target.requires/"+eraseResumeUnit].Link != "../"+eraseResumeUnit {
		t.Error("the resumption not started")
	}
	for path, f := range files {
		if strings.Contains(path, ".wants/"+eraseUnit) || strings.Contains(path, ".requires/"+eraseUnit) || f.Link == "../"+eraseUnit {
			t.Errorf("%s starts the erasing by itself", path)
		}
	}
}
