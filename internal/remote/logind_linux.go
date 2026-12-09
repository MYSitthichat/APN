//go:build linux

package remote

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// The desktop session as systemd-logind knows it (system bus, org.freedesktop.login1). GNOME on
// Wayland starts Xwayland only when an X11 application asks for it, so looking for X servers and
// their auth files finds no session for the first seconds after sign-in, or at all. logind knows
// the session from the start, and whether its screen is locked.

const (
	login1Name    = "org.freedesktop.login1"
	login1Path    = "/org/freedesktop/login1"
	login1Manager = "org.freedesktop.login1.Manager"
	login1Session = "org.freedesktop.login1.Session"
)

type logindSession struct {
	ID     string
	UID    uint32
	Seat   string
	Path   dbus.ObjectPath
	Type   string // wayland, x11, tty, ...
	Class  string // user, greeter, ...
	Active bool
	Remote bool
	Locked bool
}

// logindCall runs a logind method or property read with a short deadline: discovery must not
// hang on a system bus that does not answer.
func logindCall(obj dbus.BusObject, method string, args ...interface{}) *dbus.Call {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return obj.CallWithContext(ctx, method, 0, args...)
}

// logindSessions lists the sessions logind has (nil when there is no logind or system bus).
func logindSessions() []logindSession {
	conn, err := dbus.SystemBus() // shared connection: not closed here
	if err != nil {
		return nil
	}
	var list []struct {
		ID   string
		UID  uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	if err := logindCall(conn.Object(login1Name, login1Path), login1Manager+".ListSessions").Store(&list); err != nil {
		return nil
	}
	var out []logindSession
	for _, e := range list {
		props := map[string]dbus.Variant{}
		if err := logindCall(conn.Object(login1Name, e.Path), "org.freedesktop.DBus.Properties.GetAll", login1Session).Store(&props); err != nil {
			continue
		}
		str := func(k string) string { s, _ := props[k].Value().(string); return s }
		boolean := func(k string) bool { b, _ := props[k].Value().(bool); return b }
		out = append(out, logindSession{
			ID: e.ID, UID: e.UID, Seat: e.Seat, Path: e.Path,
			Type: str("Type"), Class: str("Class"),
			Active: boolean("Active"), Remote: boolean("Remote"), Locked: boolean("LockedHint"),
		})
	}
	return out
}

// pickDesktopSession chooses the graphical session of a signed-in user that is in front: active,
// local, on seat0 first. The login screen (class greeter) is not one.
func pickDesktopSession(all []logindSession) (logindSession, bool) {
	var cands []logindSession
	for _, s := range all {
		if s.Active && !s.Remote && s.Class == "user" && (s.Type == "wayland" || s.Type == "x11") && s.UID > 0 {
			cands = append(cands, s)
		}
	}
	if len(cands) == 0 {
		return logindSession{}, false
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Seat == "seat0" && cands[j].Seat != "seat0" })
	return cands[0], true
}

// logindDesktopSession is the active local desktop session, if logind has one.
func logindDesktopSession() (logindSession, bool) {
	return pickDesktopSession(logindSessions())
}

// waylandSocketIn returns the Wayland socket name in a user's runtime directory ("wayland-0"
// first), or "".
func waylandSocketIn(runtimeDir string) string {
	matches, _ := filepath.Glob(filepath.Join(runtimeDir, "wayland-*"))
	var names []string
	for _, m := range matches {
		name := filepath.Base(m)
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		if fi, err := os.Stat(m); err != nil || fi.Mode()&os.ModeSocket == 0 {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names) // wayland-0 before wayland-1
	return names[0]
}

// logindWaylandEnv describes the active Wayland desktop session from logind and the user's
// runtime directory, without waiting for Xwayland.
func logindWaylandEnv() (linuxSessionEnv, bool) {
	s, ok := logindDesktopSession()
	if !ok || s.Type != "wayland" {
		return linuxSessionEnv{}, false
	}
	runtimeDir := "/run/user/" + strconv.FormatUint(uint64(s.UID), 10)
	sock := waylandSocketIn(runtimeDir)
	bus := filepath.Join(runtimeDir, "bus")
	if sock == "" {
		return linuxSessionEnv{}, false
	}
	if _, err := os.Stat(bus); err != nil {
		return linuxSessionEnv{}, false
	}
	env := linuxSessionEnv{
		WaylandDisplay: sock,
		SessionType:    "wayland",
		RuntimeDir:     runtimeDir,
		DBusAddr:       "unix:path=" + bus,
		UID:            s.UID,
		HasUserCred:    true,
		Priority:       1000, // logind's own answer beats every guess from processes and sockets
	}
	if u, err := user.LookupId(strconv.FormatUint(uint64(s.UID), 10)); err == nil {
		env.Home = u.HomeDir
		if g, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
			env.GID = uint32(g)
		}
	}
	return env, true
}

// desktopSessionLocked reports whether the active desktop session of uid has its screen locked,
// and the session to unlock. ok is false when logind cannot tell.
func desktopSessionLocked(uid uint32) (path dbus.ObjectPath, locked, ok bool) {
	s, found := logindDesktopSession()
	if !found || s.UID != uid {
		return "", false, false
	}
	return s.Path, s.Locked, true
}

// setSessionLocked asks logind to unlock (or lock) a session. GNOME Shell follows logind's
// Unlock and Lock signals. Only root (the APN service) may do this for another user's session.
func setSessionLocked(path dbus.ObjectPath, lock bool) error {
	conn, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	method := login1Session + ".Unlock"
	if lock {
		method = login1Session + ".Lock"
	}
	return logindCall(conn.Object(login1Name, path), method).Err
}
