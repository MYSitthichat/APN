//go:build linux

package remote

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadXDGUserDirs(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	content := `# comment
XDG_DESKTOP_DIR="$HOME/เดสก์ท็อป"
XDG_DOWNLOAD_DIR="$HOME/ดาวน์โหลด"
XDG_TEMPLATES_DIR="$HOME/"
XDG_MUSIC_DIR="/srv/music"
XDG_VIDEOS_DIR="relative/videos"
XDG_PICTURES_DIR="$HOME/a\"b"
`
	if err := os.WriteFile(filepath.Join(cfg, "user-dirs.dirs"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readXDGUserDirs(home)
	want := map[string]string{
		"DESKTOP":  filepath.Join(home, "เดสก์ท็อป"),
		"DOWNLOAD": filepath.Join(home, "ดาวน์โหลด"),
		"MUSIC":    "/srv/music",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// The file is the user's and read as root: a link to another file or a FIFO is not followed.
func TestReadXDGUserDirsRefusesLinksAndFIFOs(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config")
	_ = os.MkdirAll(cfg, 0o755)
	other := filepath.Join(t.TempDir(), "other")
	_ = os.WriteFile(other, []byte(`XDG_DESKTOP_DIR="/etc"`), 0o644)
	if err := os.Symlink(other, filepath.Join(cfg, "user-dirs.dirs")); err != nil {
		t.Fatal(err)
	}
	if got := readXDGUserDirs(home); len(got) != 0 {
		t.Fatalf("followed a link: %v", got)
	}
	_ = os.Remove(filepath.Join(cfg, "user-dirs.dirs"))
	if err := syscall.Mkfifo(filepath.Join(cfg, "user-dirs.dirs"), 0o644); err != nil {
		t.Skip(err)
	}
	done := make(chan map[string]string, 1)
	go func() { done <- readXDGUserDirs(home) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("read a FIFO: %v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked on a FIFO")
	}
}
