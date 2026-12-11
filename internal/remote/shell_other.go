//go:build !linux && !windows

package remote

import (
	"context"
	"os/exec"

	"relayvpn/internal/actas"
)

// shellCommand: elsewhere APN runs as the user, so the shell has the user's rights already.
func shellCommand(ctx context.Context, _ *actas.User) (*exec.Cmd, func(), error) {
	shellBin := "/bin/sh"
	if _, err := exec.LookPath("/bin/bash"); err == nil {
		shellBin = "/bin/bash"
	}
	return exec.CommandContext(ctx, shellBin), func() {}, nil
}
