package webui

import (
	"context"
	"os"
	"path/filepath"
)

// Local file access for the file window. Every open, create, rename and delete of a path on this
// machine runs with the rights of the user who asked (asCaller): when APN is a SYSTEM or root
// service and that user is a standard account, the user must not reach files they could not
// reach without APN. Reading and writing an open file needs no such care.

func openAs(ctx context.Context, path string) (f *os.File, err error) {
	err = asCaller(ctx, func() error {
		f, err = os.Open(path)
		return err
	})
	return f, err
}

func statAs(ctx context.Context, path string) (fi os.FileInfo, err error) {
	err = asCaller(ctx, func() error {
		fi, err = os.Stat(path)
		return err
	})
	return fi, err
}

// createNewAs creates a file that must not exist yet: an existing file, or a link planted at
// that name, is never opened and overwritten.
func createNewAs(ctx context.Context, path string) (f *os.File, err error) {
	err = asCaller(ctx, func() error {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		return err
	})
	return f, err
}

func mkdirAllAs(ctx context.Context, path string) error {
	return asCaller(ctx, func() error { return os.MkdirAll(path, 0o755) })
}

func renameAs(ctx context.Context, from, to string) error {
	return asCaller(ctx, func() error { return os.Rename(from, to) })
}

func removeAs(ctx context.Context, path string) {
	_ = asCaller(ctx, func() error { return os.Remove(path) })
}

// downloadsDir is where a pull with no folder chosen lands: the caller's Downloads folder.
func downloadsDir(ctx context.Context) string {
	home := limitedUser(ctx).HomeDir()
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return os.TempDir()
	}
	return filepath.Join(home, "Downloads")
}
