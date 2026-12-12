//go:build !windows

package remote

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"relayvpn/internal/bootstrap"
)

// ReadClipboard reads the current Linux/macOS system clipboard (PNG screenshot or UTF-8 text).
func ReadClipboard() (byte, []byte, error) {
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("pbpaste").Output(); err == nil && len(out) > 0 {
			return 0, out, nil
		}
		return 0, nil, errors.New("คลิปบอร์ดว่างเปล่า")
	}

	// Linux Wayland: wl-paste
	if isLinuxWayland() && !hasCmd("wl-paste") {
		bootstrap.EnsureWaylandClipboardTools(context.Background())
	}
	if isLinuxWayland() && hasCmd("wl-paste") {
		typesCmd := exec.Command("wl-paste", "--list-types")
		typesCmd.Env = linuxCmdEnv()
		applyLinuxUserCred(typesCmd)
		if typesOut, err := typesCmd.Output(); err == nil && strings.Contains(string(typesOut), "image/png") {
			imgCmd := exec.Command("wl-paste", "--type", "image/png")
			imgCmd.Env = linuxCmdEnv()
			applyLinuxUserCred(imgCmd)
			if out, err := imgCmd.Output(); err == nil && len(out) > 16 {
				return 1, out, nil
			}
		}
		txtCmd := exec.Command("wl-paste", "--no-newline")
		txtCmd.Env = linuxCmdEnv()
		applyLinuxUserCred(txtCmd)
		if out, err := txtCmd.Output(); err == nil && len(out) > 0 {
			return 0, out, nil
		}
	}

	// Linux X11: 100% pure-Go native X11 CLIPBOARD first (ZERO xclip/xsel dependency!)
	if kind, data, err := x11ReadClipboard(); err == nil && len(data) > 0 {
		return kind, data, nil
	}

	// Fallback: xclip
	if hasCmd("xclip") {
		tCmd := exec.Command("xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")
		tCmd.Env = linuxCmdEnv()
		if tOut, err := tCmd.Output(); err == nil && strings.Contains(string(tOut), "image/png") {
			imgCmd := exec.Command("xclip", "-selection", "clipboard", "-t", "image/png", "-o")
			imgCmd.Env = linuxCmdEnv()
			if out, err := imgCmd.Output(); err == nil && len(out) > 16 {
				return 1, out, nil
			}
		}
		txtCmd := exec.Command("xclip", "-selection", "clipboard", "-o")
		txtCmd.Env = linuxCmdEnv()
		if out, err := txtCmd.Output(); err == nil && len(out) > 0 {
			return 0, out, nil
		}
	}

	// Fallback: xsel (text)
	if hasCmd("xsel") {
		txtCmd := exec.Command("xsel", "--clipboard", "--output")
		txtCmd.Env = linuxCmdEnv()
		if out, err := txtCmd.Output(); err == nil && len(out) > 0 {
			return 0, out, nil
		}
	}

	return 0, nil, errors.New("คลิปบอร์ดว่างเปล่า หรือยังไม่ได้ติดตั้ง xclip / wl-clipboard บน Linux")
}

// ApplyClipboardPayload writes text or a PNG image into the Linux/macOS system clipboard
// and optionally triggers Ctrl+V immediately!
func ApplyClipboardPayload(kind byte, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	isImage := kind == 1 || kind == 3
	var err error
	clipApplyMu.Lock()
	switch kind {
	case ClipKindFiles, ClipKindFilesPaste:
		var paths []string
		if paths, err = decodeClipFiles(data); err == nil {
			err = setUnixClipboardFiles(paths)
		}
	case 0, 1, 2, 3:
		err = setUnixClipboard(isImage, data)
	}
	clipApplyMu.Unlock()
	if err != nil {
		return err
	}
	if kind == 2 || kind == 3 || kind == ClipKindFilesPaste {
		pasteKeys()
	}
	return nil
}

// pasteKeys presses Ctrl+V for the focused window, after a moment to see the new clipboard.
func pasteKeys() {
	time.Sleep(55 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "key_down", Code: "ControlLeft", Key: "Control", Ctrl: true})
	time.Sleep(12 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "key_down", Code: "KeyV", Key: "v", Ctrl: true})
	time.Sleep(25 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "key_up", Code: "KeyV", Key: "v", Ctrl: true})
	time.Sleep(12 * time.Millisecond)
	_ = ApplyInputEvent(InputEvent{Type: "key_up", Code: "ControlLeft", Key: "Control"})
}

// ReadClipboardFiles returns the files copied in a Linux file manager (text/uri-list or
// x-special/gnome-copied-files); nil when the clipboard holds no file list.
func ReadClipboardFiles() ([]string, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	if isLinuxWayland() && hasCmd("wl-paste") {
		typesCmd := exec.Command("wl-paste", "--list-types")
		typesCmd.Env = linuxCmdEnv()
		applyLinuxUserCred(typesCmd)
		if out, err := typesCmd.Output(); err == nil {
			for _, typ := range []string{"x-special/gnome-copied-files", "text/uri-list"} {
				if !strings.Contains(string(out), typ) {
					continue
				}
				cmd := exec.Command("wl-paste", "--no-newline", "--type", typ)
				cmd.Env = linuxCmdEnv()
				applyLinuxUserCred(cmd)
				if data, err := cmd.Output(); err == nil {
					if paths := parseURIList(string(data)); len(paths) > 0 {
						return paths, nil
					}
				}
			}
			return nil, nil
		}
	}
	if paths, ok := x11ReadClipboardFiles(); ok {
		return paths, nil
	}
	if hasCmd("xclip") {
		tCmd := exec.Command("xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")
		tCmd.Env = linuxCmdEnv()
		if out, err := tCmd.Output(); err == nil && strings.Contains(string(out), "text/uri-list") {
			cmd := exec.Command("xclip", "-selection", "clipboard", "-t", "text/uri-list", "-o")
			cmd.Env = linuxCmdEnv()
			if data, err := cmd.Output(); err == nil {
				return parseURIList(string(data)), nil
			}
		}
	}
	return nil, nil
}

// setUnixClipboardFiles puts a file list on the Linux clipboard as a file manager's Copy does.
func setUnixClipboardFiles(paths []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("การคัดลอกไฟล์ผ่านคลิปบอร์ดยังไม่รองรับบนระบบนี้")
	}
	uris := strings.Join(fileURIs(paths), "\r\n") + "\r\n"
	// GNOME Files and the GNOME desktop icons paste x-special/gnome-copied-files ("copy", then
	// one URI per line, no empty line at the end); KDE's Dolphin and others take text/uri-list.
	gnome := "copy\n" + strings.Join(fileURIs(paths), "\n")
	if isLinuxWayland() {
		// GNOME: through Mutter's remote-desktop clipboard, with every type at once.
		if setWaylandSelection(map[string][]byte{
			"x-special/gnome-copied-files": []byte(gnome),
			"text/uri-list":                []byte(uris),
			"text/plain;charset=utf-8":     []byte(strings.Join(paths, "\n")),
		}) {
			return nil
		}
		if hasCmd("wl-copy") {
			// wl-copy offers one type.
			typ, data := "x-special/gnome-copied-files", gnome
			if kdeDesktopRunning() {
				typ, data = "text/uri-list", uris
			}
			cmd := exec.Command("wl-copy", "--type", typ)
			cmd.Env = linuxCmdEnv()
			applyLinuxUserCred(cmd)
			cmd.Stdin = strings.NewReader(data)
			return cmd.Start()
		}
		// Installed only when a Wayland session existed when APN started: ask again now.
		bootstrap.EnsureWaylandClipboardTools(context.Background())
	}
	if err := x11WriteClipboardFiles(paths); err == nil {
		return nil
	}
	if hasCmd("xclip") {
		cmd := exec.Command("xclip", "-selection", "clipboard", "-t", "text/uri-list", "-i")
		cmd.Env = linuxCmdEnv()
		cmd.Stdin = strings.NewReader(uris)
		return cmd.Run()
	}
	return errors.New("ไม่สามารถเขียนคลิปบอร์ดบน Linux ได้ (แนะนำติดตั้ง sudo apt install xclip)")
}

// kdeDesktopRunning reports a KDE Plasma desktop (plasmashell is running).
func kdeDesktopRunning() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if c := e.Name()[0]; c < '0' || c > '9' {
			continue
		}
		if comm, err := os.ReadFile("/proc/" + e.Name() + "/comm"); err == nil && strings.TrimSpace(string(comm)) == "plasmashell" {
			return true
		}
	}
	return false
}

func setUnixClipboard(isImage bool, data []byte) error {
	if runtime.GOOS == "darwin" {
		if !isImage {
			cmd := exec.Command("pbcopy")
			cmd.Stdin = bytes.NewReader(data)
			return cmd.Run()
		}
		return nil
	}

	// Linux: wl-copy (Wayland) -> pure-Go native X11 CLIPBOARD (zero deps!) -> xclip -> xsel
	if isLinuxWayland() && !hasCmd("wl-copy") {
		bootstrap.EnsureWaylandClipboardTools(context.Background())
	}
	if isLinuxWayland() && hasCmd("wl-copy") {
		args := []string{}
		if isImage {
			args = []string{"--type", "image/png"}
		}
		cmd := exec.Command("wl-copy", args...)
		cmd.Env = linuxCmdEnv()
		applyLinuxUserCred(cmd)
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Start()
	}
	if err := x11WriteClipboard(isImage, data); err == nil {
		return nil
	}
	if hasCmd("xclip") {
		args := []string{"-selection", "clipboard", "-i"}
		if isImage {
			args = []string{"-selection", "clipboard", "-t", "image/png", "-i"}
		}
		cmd := exec.Command("xclip", args...)
		cmd.Env = linuxCmdEnv()
		cmd.Stdin = bytes.NewReader(data)
		cmd.Stdout = nil
		cmd.Stderr = nil
		return cmd.Run()
	}
	if !isImage && hasCmd("xsel") {
		cmd := exec.Command("xsel", "--clipboard", "--input")
		cmd.Env = linuxCmdEnv()
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Run()
	}
	return errors.New("ไม่สามารถเขียนคลิปบอร์ดบน Linux ได้ (แนะนำติดตั้ง sudo apt install xclip)")
}
