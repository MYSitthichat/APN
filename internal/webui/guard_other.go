//go:build !linux && !windows

package webui

import (
	"net/http"

	"relayvpn/internal/actas"
)

// callerAllowed: on macOS the UI is only bound to loopback; per-account checks are not
// implemented yet (macOS hosts are typically single-user and APN does not run as root there).
func callerAllowed(r *http.Request) (bool, *actas.User, string) {
	if _, _, _, ok := localConnPorts(r); !ok {
		return false, nil, "not a loopback connection"
	}
	return true, nil, ""
}
