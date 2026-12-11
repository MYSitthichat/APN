//go:build windows

package remote

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"relayvpn/internal/actas"
	"relayvpn/internal/executil"
)

var (
	procWindowFromPoint = user32.NewProc("WindowFromPoint")
	procGetAncestor     = user32.NewProc("GetAncestor")
	procGetClassNameW   = user32.NewProc("GetClassNameW")
	procGetWindowTextW  = user32.NewProc("GetWindowTextW")
)

const gaRoot = 2

// Windows finds the folder under the point (folderAtPoint) instead of dropping onto a window.
func canDropAtPoint() bool { return false }

func dropAtPoint(x, y float64, paths []string) (string, error) { return "", nil }

// folderAtPoint looks at the window under (x, y) on the primary screen (the one input goes
// to): the desktop gives the Desktop folder, an Explorer window the folder it shows.
func folderAtPoint(x, y float64, as *actas.User) (string, string, bool) {
	hwnd, cls, title := windowAtPoint(x, y)
	switch cls {
	case "Progman", "WorkerW":
		if p := userFolderPath("desktop"); p != "" {
			return p, dropDesktop, true
		}
	case "CabinetWClass", "ExploreWClass":
		if p := explorerFolder(hwnd, title); p != "" {
			return p, dropFolder, true
		}
	}
	return "", "", false
}

// windowAtPoint returns the top-level window under the point with its class and title. Nothing
// on the sign-in screen, lock screen or a UAC prompt.
func windowAtPoint(x, y float64) (uintptr, string, string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	attachToInputDesktop()
	if !strings.EqualFold(inputDesktopName(), "Default") {
		return 0, "", ""
	}
	w, h := ScreenSize()
	if w <= 0 || h <= 0 {
		return 0, "", ""
	}
	px := clamp(int(x*float64(w)), 0, w-1)
	py := clamp(int(y*float64(h)), 0, h-1)
	// WindowFromPoint takes a POINT by value: both int32s in one 64-bit register.
	pt := uintptr(uint64(uint32(int32(px))) | uint64(uint32(int32(py)))<<32)
	hwnd, _, _ := procWindowFromPoint.Call(pt)
	if hwnd == 0 {
		return 0, "", ""
	}
	if root, _, _ := procGetAncestor.Call(hwnd, gaRoot); root != 0 {
		hwnd = root
	}
	var buf [512]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	cls := syscall.UTF16ToString(buf[:n])
	n, _, _ = procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return hwnd, cls, syscall.UTF16ToString(buf[:n])
}

// explorerFolderScript asks the shell which folder the Explorer window APN_HWND shows. With tabs
// (Windows 11) every tab shares the window: the one whose name starts the window title is in
// front. The path is printed as base64 UTF-8 so Thai names survive the console code page.
const explorerFolderScript = `$ErrorActionPreference='SilentlyContinue'
$h=[int64]$env:APN_HWND; $t=[string]$env:APN_TITLE
$w=@((New-Object -ComObject Shell.Application).Windows() | Where-Object { [int64]$_.HWND -eq $h })
if($w.Count -gt 1){ $m=@($w | Where-Object { $t -eq $_.LocationName -or $t.StartsWith($_.LocationName + ' - ') }); if($m.Count -gt 0){ $w=$m } }
if($w.Count -gt 0){ $p=$w[0].Document.Folder.Self.Path; if($p){ [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($p)) } }`

// explorerFolder runs the script as the signed-in user: only their own session sees their
// Explorer windows (APN's SYSTEM service cannot).
func explorerFolder(hwnd uintptr, title string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", explorerFolderScript)
	executil.HideWindow(cmd)
	env := os.Environ()
	if actas.RunningAsSystem() {
		u, _, err := actas.Console()
		if err != nil {
			return ""
		}
		tok, err := u.Token()
		if err != nil {
			return ""
		}
		defer tok.Close()
		if env, err = tok.Environ(false); err != nil {
			return ""
		}
		cmd.SysProcAttr.Token = syscall.Token(tok)
	}
	cmd.Env = append(env, "APN_HWND="+strconv.FormatUint(uint64(hwnd), 10), "APN_TITLE="+title)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return ""
	}
	p := string(raw)
	if !filepath.IsAbs(p) {
		return "" // "::{...}": This PC, Network and other folders that are not on disk
	}
	return p
}

// clipStageBase is <the signed-in user's LocalAppData>\Temp\APN-Clipboard: a folder that user
// can read, so the app they paste into can copy the files out of it.
func clipStageBase() string {
	tok := windows.Token(0)
	if os.Getenv("APN_SERVICE_WORKER") == "1" {
		t, ok := sessionUserToken()
		if !ok {
			return ""
		}
		defer t.Close()
		tok = windows.Token(t)
	}
	local, err := tok.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || local == "" {
		return ""
	}
	return filepath.Join(local, "Temp", "APN-Clipboard")
}
