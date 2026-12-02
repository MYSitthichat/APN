package remote

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// userFolder is one of the signed-in user's folders (Desktop, Downloads, ...). key names it
// for code ("home", "downloads"); label is what the file window shows.
type userFolder struct {
	key   string
	label string
	path  string
}

// isDir reports an existing folder (following links, as opening it does).
func isDir(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// existingFolders keeps the folders that exist, once each.
func existingFolders(in []userFolder) []userFolder {
	seen := map[string]bool{}
	var out []userFolder
	for _, f := range in {
		if f.path == "" {
			continue
		}
		f.path = filepath.Clean(f.path)
		if seen[f.path] || !isDir(f.path) {
			continue
		}
		seen[f.path] = true
		out = append(out, f)
	}
	return out
}

// The folder list is asked for on every folder opened in the file window; finding the signed-in
// user (a session token on Windows, the desktop session on Linux) is kept for a few seconds.
var userFolderCache struct {
	mu   sync.Mutex
	at   time.Time
	list []userFolder
}

// signedInUserFolders returns the folders of the user signed in on this machine's screen, which
// is not the account the service runs as (SYSTEM or root). Empty when nobody is signed in.
func signedInUserFolders() []userFolder {
	userFolderCache.mu.Lock()
	defer userFolderCache.mu.Unlock()
	if !userFolderCache.at.IsZero() && time.Since(userFolderCache.at) < 5*time.Second {
		return userFolderCache.list
	}
	userFolderCache.list = existingFolders(userFolders())
	userFolderCache.at = time.Now()
	return userFolderCache.list
}

// userFolderPath returns the folder with this key, or "".
func userFolderPath(key string) string {
	for _, f := range signedInUserFolders() {
		if f.key == key {
			return f.path
		}
	}
	return ""
}
