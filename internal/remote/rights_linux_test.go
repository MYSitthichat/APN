//go:build linux

package remote

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"relayvpn/internal/actas"
)

func TestScreenAccount(t *testing.T) {
	desktop := logindSession{UID: 1000, Seat: "seat0", Type: "wayland", Class: "user", Active: true}
	greeter := logindSession{UID: 120, Seat: "seat0", Type: "wayland", Class: "greeter", Active: true}
	ssh := logindSession{UID: 1001, Type: "tty", Class: "user", Active: true, Remote: true}
	cases := []struct {
		name       string
		sessions   []logindSession
		display    linuxSessionEnv
		uid        int
		signInShow bool
	}{
		{"signed-in desktop", []logindSession{greeter, desktop}, linuxSessionEnv{}, 1000, false},
		{"sign-in screen", []logindSession{greeter, ssh}, linuxSessionEnv{Display: ":0", UID: 120, HasUserCred: true}, 0, true},
		{"server with ssh only", []logindSession{ssh}, linuxSessionEnv{}, 0, false},
		{"no logind, user's X display", nil, linuxSessionEnv{Display: ":0", UID: 1001, HasUserCred: true}, 1001, false},
		{"no logind, display manager's X", nil, linuxSessionEnv{Display: ":0", XAuthority: "/var/run/lightdm/root/:0"}, 0, true},
		{"no logind, no display", nil, linuxSessionEnv{}, 0, false},
	}
	for _, c := range cases {
		uid, signIn := screenAccount(c.sessions, c.display)
		if uid != c.uid || signIn != c.signInShow {
			t.Errorf("%s: got uid %d sign-in %v, want uid %d sign-in %v", c.name, uid, signIn, c.uid, c.signInShow)
		}
	}
}

// TestRemoteDeviceGetsTheScreenUsersRights (as root): with a standard user at the screen, a
// connected device opens, writes and deletes files, and runs the Terminal, as that user only.
func TestRemoteDeviceGetsTheScreenUsersRights(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (APN's Linux service)")
	}
	u, err := actas.ByUID(65534)
	if err != nil {
		t.Skipf("no uid 65534: %v", err)
	}
	defer setRemoteUserForTest(func() (*actas.User, error) { return u, nil })()

	base, err := os.MkdirTemp("", "apn-rights-") // not t.TempDir: its parent is root-only
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(base, 0o755))
	secret := filepath.Join(base, "secret.txt")
	must(os.WriteFile(secret, []byte("root only"), 0o600))
	shared := filepath.Join(base, "shared")
	must(os.Mkdir(shared, 0o777))
	must(os.Chmod(shared, 0o777))
	private := filepath.Join(base, "private")
	must(os.Mkdir(private, 0o700))

	if resp := fileRequest(t, FileRequest{Action: "download", Path: secret}); resp.OK {
		t.Error("downloaded a root-only file as the standard user")
	}
	if resp := fileRequest(t, FileRequest{Action: "list", Path: private}); resp.OK {
		t.Error("listed a root-only folder as the standard user")
	}
	resp := fileRequest(t, FileRequest{Action: "list", Path: shared})
	if !resp.OK || resp.As != u.Name {
		t.Errorf("list of a shared folder: got %+v, want OK with as=%q", resp, u.Name)
	}
	if _, ok := uploadFile(t, private, "x.txt", []byte("hello")); ok {
		t.Error("uploaded into a root-only folder as the standard user")
	}
	if done, ok := uploadFile(t, shared, "x.txt", []byte("hello")); !ok {
		t.Errorf("upload into a shared folder failed: %+v", done)
	} else if st, err := os.Stat(filepath.Join(shared, "x.txt")); err != nil {
		t.Error(err)
	} else if owner := st.Sys().(*syscall.Stat_t).Uid; owner != 65534 {
		t.Errorf("uploaded file owned by uid %d, want 65534", owner)
	}
	if resp := fileRequest(t, FileRequest{Action: "mkdir", Path: base, Name: "made"}); resp.OK {
		t.Error("created a folder in a root-owned folder as the standard user")
	}
	if resp := fileRequest(t, FileRequest{Action: "delete", Path: secret}); resp.OK {
		t.Error("deleted a file in a root-owned folder as the standard user")
	}
	if _, err := os.Stat(secret); err != nil {
		t.Errorf("root's file is gone: %v", err)
	}

	out := runShellScript(t, "id -u\nexit\n")
	if !strings.Contains(out, "\n65534\n") || !strings.Contains(out, "สิทธิ์ของผู้ใช้ "+u.Name) {
		t.Errorf("Terminal as the standard user: got %q", out)
	}
}
