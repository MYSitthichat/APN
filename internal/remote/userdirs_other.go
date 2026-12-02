//go:build !windows && !linux

package remote

import (
	"os"
	"path/filepath"
	"runtime"
)

// userFolders lists the usual folders in the home of the account APN runs as.
func userFolders() []userFolder {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil
	}
	videos := "Videos"
	if runtime.GOOS == "darwin" {
		videos = "Movies"
	}
	list := []userFolder{
		{"home", "🏠 Home", home},
		{"desktop", "🖥 Desktop", filepath.Join(home, "Desktop")},
		{"downloads", "📥 Downloads", filepath.Join(home, "Downloads")},
		{"documents", "📄 Documents", filepath.Join(home, "Documents")},
		{"pictures", "🖼 Pictures", filepath.Join(home, "Pictures")},
		{"videos", "🎬 " + videos, filepath.Join(home, videos)},
		{"music", "🎵 Music", filepath.Join(home, "Music")},
	}
	if runtime.GOOS == "darwin" {
		list = append(list,
			userFolder{"apps", "🧩 Applications", "/Applications"},
			userFolder{"media", "💽 Volumes", "/Volumes"})
	}
	return list
}
