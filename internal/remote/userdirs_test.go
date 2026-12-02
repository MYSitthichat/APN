package remote

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func resetUserFolderCache() {
	userFolderCache.mu.Lock()
	userFolderCache.at = time.Time{}
	userFolderCache.mu.Unlock()
}

// The file window opens in the user's home and offers the user's folders, then the drives or /.
func TestFileShortcutsAndStartFolder(t *testing.T) {
	t.Setenv("APN_SERVICE_WORKER", "")
	resetUserFolderCache()
	t.Cleanup(resetUserFolderCache)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	resp := buildListResponse("")
	if !resp.OK || !strings.EqualFold(filepath.Clean(resp.Path), filepath.Clean(home)) {
		t.Fatalf("start folder = %q (%s), want %q", resp.Path, resp.Error, home)
	}
	labels := map[string]string{}
	for _, s := range resp.Shortcuts {
		labels[s.Label] = s.Path
		if s.Path != "/" && !isDir(s.Path) {
			t.Errorf("shortcut %s points at a missing folder %q", s.Label, s.Path)
		}
	}
	if _, ok := labels["🏠 Home"]; !ok {
		t.Fatalf("no Home button: %v", labels)
	}
	if runtime.GOOS == "windows" {
		if _, ok := labels["💾 C:"]; !ok {
			t.Errorf("no C: button: %v", labels)
		}
	} else if labels["🗂 /"] != "/" {
		t.Errorf("no / button: %v", labels)
	}
	// Shortcuts that exist on this machine are there.
	for label, dir := range map[string]string{"🖥 Desktop": "Desktop", "📥 Downloads": "Downloads", "📄 Documents": "Documents"} {
		if runtime.GOOS == "windows" {
			continue // may be redirected (OneDrive); checked by the Windows test
		}
		if isDir(filepath.Join(home, dir)) && labels[label] == "" {
			t.Errorf("%s exists but has no button", dir)
		}
	}
}
