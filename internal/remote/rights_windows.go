//go:build windows

package remote

import (
	"errors"

	"relayvpn/internal/actas"
)

func remoteUser() (*actas.User, error) {
	if !actas.RunningAsSystem() {
		return nil, nil
	}
	u, admin, err := actas.Console()
	if errors.Is(err, actas.ErrNobodySignedIn) {
		return nil, ErrSignInFirst
	}
	if err != nil {
		return nil, err
	}
	if admin {
		return nil, nil
	}
	return u, nil
}
