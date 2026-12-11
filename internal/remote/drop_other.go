//go:build !windows && !linux

package remote

import (
	"errors"
	"os"
	"path/filepath"

	"relayvpn/internal/actas"
)

func folderAtPoint(x, y float64, as *actas.User) (string, string, bool) { return "", "", false }

func canDropAtPoint() bool { return false }

func dropAtPoint(x, y float64, paths []string) (string, error) {
	return "", errors.New("not supported on this system")
}

func clipStageBase() string {
	if home := userFolderPath("home"); home != "" {
		return filepath.Join(home, ".cache", "apn-clipboard")
	}
	return filepath.Join(os.TempDir(), "apn-clipboard")
}
