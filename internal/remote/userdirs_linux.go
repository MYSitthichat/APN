//go:build linux

package remote

import (
	"bufio"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// userFolders finds the folders of the user signed in on the desktop. The service runs as root,
// whose home is /root; the desktop user's home comes from the active graphical session. Folder
// names follow the user's ~/.config/user-dirs.dirs, so a Thai desktop's localized names work.
func userFolders() []userFolder {
	home, name := "", ""
	if os.Geteuid() == 0 {
		if s := getActiveLinuxSession(); s.UID >= 1000 && s.Home != "" {
			home = s.Home
			if u, err := user.LookupId(strconv.FormatUint(uint64(s.UID), 10)); err == nil {
				name = u.Username
			}
		}
	}
	if home == "" {
		home, _ = os.UserHomeDir()
		if u, err := user.Current(); err == nil {
			name = u.Username
		}
	}
	if !filepath.IsAbs(home) {
		return nil
	}
	xdg := readXDGUserDirs(home)
	dir := func(key, def string) string {
		if p, ok := xdg[key]; ok {
			return p
		}
		return filepath.Join(home, def)
	}
	list := []userFolder{
		{"home", "🏠 Home", home},
		{"desktop", "🖥 Desktop", dir("DESKTOP", "Desktop")},
		{"downloads", "📥 Downloads", dir("DOWNLOAD", "Downloads")},
		{"documents", "📄 Documents", dir("DOCUMENTS", "Documents")},
		{"pictures", "🖼 Pictures", dir("PICTURES", "Pictures")},
		{"videos", "🎬 Videos", dir("VIDEOS", "Videos")},
		{"music", "🎵 Music", dir("MUSIC", "Music")},
	}
	if name != "" && !strings.ContainsAny(name, "/\x00") && name != "." && name != ".." {
		// USB sticks and other disks the desktop mounted.
		list = append(list,
			userFolder{"media", "💽 USB/Media", "/media/" + name},
			userFolder{"media", "💽 USB/Media", "/run/media/" + name})
	}
	return append(list,
		userFolder{"mnt", "🗄 /mnt", "/mnt"},
		userFolder{"tmp", "⏳ /tmp", "/tmp"})
}

// readXDGUserDirs reads the user's folder names (XDG_DESKTOP_DIR="$HOME/Desktop" and so on).
// The file belongs to the user and is read as root: no links followed, no FIFOs waited on, at
// most 64 KB read; only absolute paths are taken.
func readXDGUserDirs(home string) map[string]string {
	out := map[string]string{}
	f, err := os.OpenFile(filepath.Join(home, ".config", "user-dirs.dirs"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return out
	}
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "XDG_") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.HasSuffix(k, "_DIR") {
			continue
		}
		key := strings.TrimSuffix(strings.TrimPrefix(k, "XDG_"), "_DIR")
		v = strings.TrimSpace(v)
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			continue
		}
		v = v[1 : len(v)-1]
		if strings.ContainsAny(v, "\\\"\x00") {
			continue // escapes: not worth parsing
		}
		switch {
		case v == "$HOME" || v == "$HOME/":
			continue // set to home: the folder is turned off
		case strings.HasPrefix(v, "$HOME/"):
			v = filepath.Join(home, v[len("$HOME/"):])
		case strings.HasPrefix(v, "/"):
			v = filepath.Clean(v)
		default:
			continue
		}
		out[key] = v
	}
	return out
}
