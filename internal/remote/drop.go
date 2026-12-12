package remote

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"relayvpn/internal/actas"
)

// Where files dropped on the remote screen go (FileResponse.Target).
const (
	dropFolder   = "folder"   // an open folder window under the pointer
	dropDesktop  = "desktop"  // the desktop
	dropFallback = "fallback" // nothing that takes files: Downloads, and the clipboard lists them
	// dropStage (Linux): send the files into Path, a fresh stage, then ask "dropfiles" to hand
	// them to what is at the point. Its answer is one of:
	dropStage   = "drop"
	dropDropped = "dropped" // X11: the window there took the drop
	dropPasted  = "pasted"  // Wayland: clicked there and pasted
)

// dropTarget finds the folder for files dropped at (x, y) on the remote screen: the folder an
// Explorer window there shows, or the desktop (Windows); on Linux a stage for "dropfiles";
// otherwise Downloads.
func dropTarget(x, y float64, as *actas.User) (path, kind string, err error) {
	if p, k, ok := folderAtPoint(x, y, as); ok && isDirAs(p, as) {
		return p, k, nil
	}
	if canDropAtPoint() {
		if stage, err := NewClipboardStage(as.Do); err == nil {
			return stage, dropStage, nil
		}
	}
	for _, key := range []string{"downloads", "home"} {
		if p := userFolderPath(key); p != "" {
			return p, dropFallback, nil
		}
	}
	return "", "", errors.New("ไม่พบโฟลเดอร์ปลายทางบนเครื่องนั้น")
}

// dropFiles hands files sent into a stage to what is at (x, y). When nothing there takes them
// they move to Downloads and onto this machine's clipboard (Ctrl+V pastes them anywhere).
func dropFiles(x, y float64, paths []string, as *actas.User) (FileResponse, error) {
	staged, err := stagedPaths(paths)
	if err != nil {
		return FileResponse{}, err
	}
	kind, err := dropAtPoint(x, y, staged)
	if err == nil && kind != "" {
		return FileResponse{OK: true, Target: kind}, nil
	}
	why := "" // shown to the viewer: why the files went to Downloads instead
	if err != nil {
		why = err.Error()
	}
	dir := userFolderPath("downloads")
	if dir == "" {
		dir = userFolderPath("home")
	}
	moved := make([]string, 0, len(staged))
	for _, p := range staged {
		dst := p
		if dir != "" {
			_ = as.Do(func() error {
				st, err := os.Lstat(p)
				if err != nil {
					return err
				}
				c := freeNameAs(filepath.Join(dir, filepath.Base(p)), !st.IsDir())
				if err := os.Rename(p, c); err != nil {
					return err // another file system: the files stay in the stage
				}
				dst = c
				return nil
			})
		}
		moved = append(moved, dst)
	}
	if dir == "" {
		dir = filepath.Dir(staged[0])
	}
	if cerr := ApplyClipboardPayload(ClipKindFiles, EncodeClipFiles(moved)); cerr != nil && why == "" {
		why = cerr.Error()
	}
	return FileResponse{OK: true, Target: dropFallback, Path: dir, Error: why}, nil
}

// stagedPaths accepts only paths inside a clipboard stage (a remote device can drop only what it
// sent there).
func stagedPaths(paths []string) ([]string, error) {
	base := clipStageBaseOverride
	if base == "" {
		base = clipStageBase()
	}
	if base == "" || len(paths) == 0 || len(paths) > clipMaxPaths {
		return nil, errors.New("ไม่มีไฟล์ที่จะวาง")
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = filepath.Clean(p)
		rel, err := filepath.Rel(base, p)
		if err != nil || !filepath.IsAbs(p) || !filepath.IsLocal(rel) || !strings.ContainsRune(filepath.ToSlash(rel), '/') {
			return nil, fmt.Errorf("วางได้เฉพาะไฟล์ที่เพิ่งส่งมา: %s", p)
		}
		out = append(out, p)
	}
	return out, nil
}

func isDirAs(p string, as *actas.User) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	var ok bool
	_ = as.Do(func() error {
		st, err := os.Stat(p)
		ok = err == nil && st.IsDir()
		return nil
	})
	return ok
}

// freeName returns p, or "name (2).ext", "name (3).ext" ... when p is taken (Explorer's way).
func freeName(p string) string { return freeNameAs(p, true) }

// freeNameAs: with keepExt false the number goes at the very end ("my.project (2)"), as
// Explorer names a folder.
func freeNameAs(p string, keepExt bool) string {
	if _, err := os.Lstat(p); err != nil {
		return p
	}
	dir, base := filepath.Split(p)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if ext == base || !keepExt { // ".bashrc": no extension, all name
		stem, ext = base, ""
	}
	for i := 2; i < 10000; i++ {
		c := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Lstat(c); err != nil {
			return c
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, time.Now().UnixNano(), ext))
}

// mkdirUnique creates the folder p, or "p (2)" ... when p is taken, and returns the one made.
func mkdirUnique(p string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	for i := 0; i < 100; i++ {
		c := freeNameAs(p, false)
		err := os.Mkdir(c, 0o755)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("ตั้งชื่อโฟลเดอร์ใหม่ไม่ได้")
}

// clipStageMaxAge: pasted files are copied out of the stage by the app pasting them; older stages
// are removed when a new one is made.
const clipStageMaxAge = 24 * time.Hour

// clipStageBaseOverride replaces the user's temporary folder in tests.
var clipStageBaseOverride string

// NewClipboardStage makes a fresh folder for files copied from the other machine, inside the
// signed-in user's temporary folder (APN-Clipboard), and removes stages older than a day. as runs
// file operations with the right account's rights.
func NewClipboardStage(as func(func() error) error) (string, error) {
	if as == nil {
		as = func(fn func() error) error { return fn() }
	}
	base := clipStageBaseOverride
	if base == "" {
		base = clipStageBase()
	}
	if base == "" {
		return "", errors.New("ไม่พบโฟลเดอร์ชั่วคราวของผู้ใช้")
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	dir := filepath.Join(base, time.Now().Format("20060102-150405")+"-"+hex.EncodeToString(b[:]))
	err := as(func() error {
		if entries, err := os.ReadDir(base); err == nil {
			for _, e := range entries {
				if info, err := e.Info(); err == nil && e.IsDir() && time.Since(info.ModTime()) > clipStageMaxAge {
					_ = os.RemoveAll(filepath.Join(base, e.Name()))
				}
			}
		}
		return os.MkdirAll(dir, 0o755)
	})
	if err != nil {
		return "", err
	}
	return dir, nil
}
