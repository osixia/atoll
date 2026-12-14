package backups

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

type commandOutput struct{ bytes.Buffer }

func (b *commandOutput) Write(p []byte) (int, error) {
	if len(p)+b.Len() > 64<<10 {
		return 0, errors.New("disk command output exceeded limit")
	}
	return b.Buffer.Write(p)
}

func runCommand(ctx context.Context, executable string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, executable, args...)
	keepCommandWithParent(cmd)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	var out, stderr commandOutput
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}
