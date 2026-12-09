//go:build linux

package remote

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The active local desktop of a signed-in user is picked; the login screen, remote (SSH) and
// inactive sessions are not; seat0 comes first.
func TestPickDesktopSession(t *testing.T) {
	all := []logindSession{
		{ID: "c1", UID: 120, Type: "wayland", Class: "greeter", Active: true, Seat: "seat0"},
		{ID: "5", UID: 1000, Type: "tty", Class: "user", Active: true, Remote: true},
		{ID: "3", UID: 1001, Type: "wayland", Class: "user", Active: false, Seat: "seat0"},
		{ID: "7", UID: 1002, Type: "x11", Class: "user", Active: true, Seat: "seat1"},
		{ID: "2", UID: 1000, Type: "wayland", Class: "user", Active: true, Seat: "seat0", Locked: true},
	}
	s, ok := pickDesktopSession(all)
	if !ok || s.ID != "2" || !s.Locked {
		t.Fatalf("picked %+v %v, want session 2", s, ok)
	}
	if _, ok := pickDesktopSession(all[:3]); ok {
		t.Fatal("picked a greeter, remote or inactive session")
	}
}

// The Wayland socket is found in the runtime directory without Xwayland; lock files and plain
// files are not sockets.
func TestWaylandSocketIn(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "apnrt") // unix socket paths must stay short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if got := waylandSocketIn(dir); got != "" {
		t.Fatalf("empty dir: %q", got)
	}
	_ = os.WriteFile(filepath.Join(dir, "wayland-0.lock"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "wayland-9"), nil, 0o600) // not a socket
	for _, name := range []string{"wayland-1", "wayland-0"} {
		l, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}
	if got := waylandSocketIn(dir); got != "wayland-0" {
		t.Fatalf("got %q, want wayland-0", got)
	}
}

// A Wayland session found through logind takes its user's Xwayland display once it runs, and
// not another user's.
func TestFillXwaylandDisplay(t *testing.T) {
	out := []linuxSessionEnv{
		{WaylandDisplay: "wayland-0", UID: 1000, HasUserCred: true, Priority: 1000},
		{Display: ":1", XAuthority: "/run/user/1001/xauth", UID: 1001, HasUserCred: true},
		{Display: ":0", XAuthority: "/run/user/1000/.mutter-Xwaylandauth.X", UID: 1000, HasUserCred: true},
	}
	fillXwaylandDisplay(out)
	if out[0].Display != ":0" || out[0].XAuthority != "/run/user/1000/.mutter-Xwaylandauth.X" {
		t.Fatalf("got %q %q", out[0].Display, out[0].XAuthority)
	}
	only := []linuxSessionEnv{{WaylandDisplay: "wayland-0", UID: 1000, HasUserCred: true}}
	fillXwaylandDisplay(only)
	if only[0].Display != "" {
		t.Fatal("invented a display")
	}
}

func TestMutterErrorKinds(t *testing.T) {
	inhibited := "Mutter RemoteDesktop.CreateSession: GDBus.Error:org.freedesktop.DBus.Error.Failed: Session creation inhibited"
	absent := "Mutter RemoteDesktop.CreateSession: The name org.gnome.Mutter.RemoteDesktop was not provided by any .service files"
	if !mutterInhibited(inhibited) || mutterInhibited(absent) {
		t.Error("mutterInhibited")
	}
	if !mutterAbsent(absent) || mutterAbsent(inhibited) || !mutterAbsent("org.freedesktop.DBus.Error.ServiceUnknown") {
		t.Error("mutterAbsent")
	}
}

// Unlocking needs both a viewer allowed to control and the host setting.
func TestUnlockAllowed(t *testing.T) {
	defer SetUnlockOnConnect(true)
	ctl, view := withUnlockAllowed(context.Background(), true), withUnlockAllowed(context.Background(), false)
	SetUnlockOnConnect(true)
	if !unlockAllowed(ctl) || unlockAllowed(view) || unlockAllowed(context.Background()) {
		t.Fatal("with the setting on")
	}
	SetUnlockOnConnect(false)
	if unlockAllowed(ctl) {
		t.Fatal("unlocked with the setting off")
	}
}

// TestLogindDiag lists what logind reports on this machine (APN_DIAG_LOGIND=1).
func TestLogindDiag(t *testing.T) {
	if os.Getenv("APN_DIAG_LOGIND") != "1" {
		t.Skip("set APN_DIAG_LOGIND=1")
	}
	all := logindSessions()
	if len(all) == 0 {
		t.Fatal("no sessions from logind")
	}
	for _, s := range all {
		t.Logf("%+v", s)
	}
	s, ok := pickDesktopSession(all)
	t.Logf("desktop: %+v %v", s, ok)
	env, ok := logindWaylandEnv()
	t.Logf("wayland env: %+v %v", env, ok)
}
