//go:build !windows

package remote

// rootShortcuts is the file system root after the user's folders.
func rootShortcuts() []FileShortcut {
	return []FileShortcut{{Label: "🗂 /", Path: "/"}}
}

// driveRoots: Windows only.
func driveRoots() []string { return nil }
