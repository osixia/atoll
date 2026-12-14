package backups

import (
	"os/exec"
	"syscall"
)

// The managed backup worker is killed when its vault-service parent exits.
// Its disk tools must exit with it too, rather than keep a vault open after
// the worker's lock and connection have gone away.
func keepCommandWithParent(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}
