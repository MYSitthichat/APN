//go:build windows

package remote

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// userFolders asks Windows where the signed-in user's folders are, so a Desktop or Documents
// moved into OneDrive or onto another drive is found. The service worker runs as SYSTEM in the
// user's session: it uses that user's token, since its own profile is
// C:\Windows\System32\config\systemprofile.
func userFolders() []userFolder {
	tok := windows.Token(0) // the account this process runs as
	if os.Getenv("APN_SERVICE_WORKER") == "1" {
		t, ok := sessionUserToken()
		if !ok {
			return nil // nobody is signed in
		}
		defer t.Close()
		tok = windows.Token(t)
	}
	return foldersForToken(tok)
}

// foldersForToken lists the known folders of the user tok belongs to (0: this process's user).
func foldersForToken(tok windows.Token) []userFolder {
	get := func(id *windows.KNOWNFOLDERID) string {
		p, err := tok.KnownFolderPath(id, 0)
		if err != nil {
			return ""
		}
		return p
	}
	return []userFolder{
		{"home", "🏠 Home", get(windows.FOLDERID_Profile)},
		{"desktop", "🖥 Desktop", get(windows.FOLDERID_Desktop)},
		{"downloads", "📥 Downloads", get(windows.FOLDERID_Downloads)},
		{"documents", "📄 Documents", get(windows.FOLDERID_Documents)},
		{"pictures", "🖼 Pictures", get(windows.FOLDERID_Pictures)},
		{"videos", "🎬 Videos", get(windows.FOLDERID_Videos)},
		{"music", "🎵 Music", get(windows.FOLDERID_Music)},
		{"onedrive", "☁ OneDrive", get(windows.FOLDERID_SkyDrive)},
		{"public", "👥 Public", get(windows.FOLDERID_Public)},
	}
}

// driveRoots lists the drives that can be opened now (C:\, D:\, a USB stick; not an empty DVD
// drive).
func driveRoots() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		p, _ := windows.UTF16PtrFromString(root)
		switch windows.GetDriveType(p) {
		case windows.DRIVE_UNKNOWN, windows.DRIVE_NO_ROOT_DIR:
			continue
		}
		if isDir(root) {
			out = append(out, root)
		}
	}
	return out
}

// rootShortcuts are the drive buttons after the user's folders.
func rootShortcuts() []FileShortcut {
	var out []FileShortcut
	for _, r := range driveRoots() {
		out = append(out, FileShortcut{Label: "💾 " + r[:2], Path: r})
	}
	return out
}
