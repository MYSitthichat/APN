//go:build windows

package remote

import (
	"context"
	"os/exec"
	"syscall"

	"relayvpn/internal/actas"
	"relayvpn/internal/executil"
)

// shellCommand builds the Terminal's PowerShell. With a user it runs with that user's token,
// environment and profile folder, in the user's own session (APN is SYSTEM, which may do that).
// release closes the token once the caller is done.
func shellCommand(ctx context.Context, as *actas.User) (*exec.Cmd, func(), error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-Command", "-")
	executil.HideWindow(cmd)
	if as == nil {
		return cmd, func() {}, nil
	}
	tok, err := as.Token()
	if err != nil {
		return nil, nil, err
	}
	env, err := tok.Environ(false)
	if err != nil {
		_ = tok.Close()
		return nil, nil, err
	}
	cmd.Env = env
	if isDir(as.Home) {
		cmd.Dir = as.Home
	}
	cmd.SysProcAttr.Token = syscall.Token(tok)
	return cmd, func() { _ = tok.Close() }, nil
}
