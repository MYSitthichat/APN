//go:build linux

package remote

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"relayvpn/internal/actas"
)

// shellCommand builds the Terminal's shell. With a user it runs as that user (uid, gid and
// groups) in their home folder with a fresh environment, like "su - user" without a password.
func shellCommand(ctx context.Context, as *actas.User) (*exec.Cmd, func(), error) {
	shellBin := "/bin/sh"
	if _, err := exec.LookPath("/bin/bash"); err == nil {
		shellBin = "/bin/bash"
	}
	cmd := exec.CommandContext(ctx, shellBin)
	if as == nil || os.Geteuid() != 0 {
		return cmd, func() {}, nil
	}
	groups := make([]uint32, 0, len(as.Groups))
	for _, g := range as.Groups {
		groups = append(groups, uint32(g))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(as.UID), Gid: uint32(as.GID), Groups: groups},
	}
	cmd.Env = userShellEnv(as, shellBin)
	cmd.Dir = "/"
	if isDir(as.Home) {
		cmd.Dir = as.Home
	}
	return cmd, func() {}, nil
}

// userShellEnv is the environment of a shell started for as: none of the service's own variables
// apart from language and time zone.
func userShellEnv(as *actas.User, shell string) []string {
	env := []string{
		"HOME=" + as.Home,
		"USER=" + as.Name,
		"LOGNAME=" + as.Name,
		"SHELL=" + shell,
		"PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
	}
	if rt := fmt.Sprintf("/run/user/%d", as.UID); isDir(rt) {
		env = append(env, "XDG_RUNTIME_DIR="+rt)
	}
	for _, k := range []string{"LANG", "LC_ALL", "TZ"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
