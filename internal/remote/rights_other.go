//go:build !linux && !windows

package remote

import "relayvpn/internal/actas"

// Elsewhere APN does not run as a service with more rights than the user.
func remoteUser() (*actas.User, error) { return nil, nil }
