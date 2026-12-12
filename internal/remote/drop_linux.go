//go:build linux

package remote

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"relayvpn/internal/actas"
)

// folderAtPoint: a Linux file manager does not tell which folder a window shows. Instead the
// files are dropped onto whatever is at the point (dropAtPoint), which also reaches the desktop
// and other apps.
func folderAtPoint(x, y float64, as *actas.User) (string, string, bool) { return "", "", false }

// canDropAtPoint: a desktop is on the screen (X11, or Wayland).
func canDropAtPoint() bool {
	s := getActiveLinuxSession()
	return s.Display != "" || s.WaylandDisplay != ""
}

// dropAtPoint hands staged files to what is at (x, y) on the screen:
//   - X11: a real drop (XDND) onto the window there; "" when nothing there takes files.
//   - Wayland: no program may drop into another's window there, so the files go on the
//     clipboard, the point is clicked (that window comes to the front) and Ctrl+V pastes them:
//     a file manager into its folder, the desktop onto the desktop, a chat app as attachments.
func dropAtPoint(x, y float64, paths []string) (string, error) {
	if isLinuxWayland() {
		return dropPasted, clickPaste(x, y, paths)
	}
	ok, err := xdndDrop(x, y, paths)
	if err != nil {
		return "", fmt.Errorf("ส่งไฟล์ให้หน้าต่างตรงนั้นไม่ได้ (X11): %w", err)
	}
	if !ok {
		return "", errors.New("หน้าต่างตรงที่ปล่อยไม่รับไฟล์ที่ลากมาวาง (X11)")
	}
	return dropDropped, nil
}

func clickPaste(x, y float64, paths []string) error {
	if err := ApplyClipboardPayload(ClipKindFiles, EncodeClipFiles(paths)); err != nil {
		return fmt.Errorf("ใส่ไฟล์ในคลิปบอร์ดของเครื่องนั้นไม่ได้ (Wayland): %w", err)
	}
	time.Sleep(200 * time.Millisecond) // wl-copy takes the selection (on GNOME it needs focus briefly)
	_ = ApplyInputEvent(InputEvent{Type: "mouse_move", X: x, Y: y})
	time.Sleep(30 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "mouse_down", X: x, Y: y, Button: "left"})
	time.Sleep(40 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "mouse_up", X: x, Y: y, Button: "left"})
	time.Sleep(250 * time.Millisecond) // the window under the point takes focus
	pasteKeys()
	return nil
}

// clipStageBase is ~/.cache/apn-clipboard of the user signed in on the screen.
func clipStageBase() string {
	if home := userFolderPath("home"); home != "" {
		return filepath.Join(home, ".cache", "apn-clipboard")
	}
	return filepath.Join(os.TempDir(), "apn-clipboard")
}
