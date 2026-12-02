//go:build windows

package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// enableRestorePrivilege lets this (elevated) test give files an owner other than itself, to
// stand in for files a standard user planted.
func enableRestorePrivilege(t *testing.T) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Skip(err)
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeRestorePrivilege"), &luid); err != nil {
		t.Skip(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil); err != nil {
		t.Skip(err)
	}
}

// ownAs makes sid the owner of p and lets Everyone in, like a file a standard user planted.
func ownAs(t *testing.T, p string, sid *windows.SID) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, info, sid, nil, dacl, nil); err != nil {
		t.Fatalf("set owner of %s: %v", p, err)
	}
}

func sddlOf(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func elevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated shell")
	}
}

// New folders are created with their permissions in place; existing ones get them back, lose
// links inside and keep only inherited entries.
func TestEnsureProtectedDir(t *testing.T) {
	elevated(t)
	base := t.TempDir()
	data, bin := filepath.Join(base, "data"), filepath.Join(base, "bin")
	if err := ensureProtectedDir(data, dataDirSDDL); err != nil {
		t.Fatal(err)
	}
	if d := sddlOf(t, data); !strings.Contains(d, "D:P") || strings.Contains(d, ";;;BU)") || strings.Contains(d, ";;;WD)") {
		t.Fatalf("data: %s", d)
	}
	// bin exists already with an open DACL and a junction inside.
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	ownAs(t, bin, mustSid(t, windows.WinBuiltinAdministratorsSid)) // admin-owned but open to Everyone
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.MkdirAll(victim, 0o755)
	_ = os.WriteFile(filepath.Join(victim, "keep.txt"), []byte("keep"), 0o644)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(bin, "j"), victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	_ = os.WriteFile(filepath.Join(bin, "ffmpeg.exe"), []byte("ff"), 0o644)
	if err := ensureProtectedDir(bin, binDirSDDL); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(bin, "j")); err == nil {
		t.Error("junction in bin survived")
	}
	if _, err := os.Stat(filepath.Join(victim, "keep.txt")); err != nil {
		t.Fatal("junction target lost its file")
	}
	ff := sddlOf(t, filepath.Join(bin, "ffmpeg.exe"))
	if !strings.Contains(ff, "0x1200a9;;;BU)") || strings.Contains(ff, "FA;;;BU)") || strings.Contains(ff, ";;;WD)") {
		t.Errorf("ffmpeg.exe must be readable, not writable, by Users: %s", ff)
	}
	// A junction where the folder should be is replaced by a real folder.
	jdir := filepath.Join(base, "jdata")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", jdir, victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := ensureProtectedDir(jdir, dataDirSDDL); err != nil {
		t.Fatal(err)
	}
	if isReparsePoint(jdir) {
		t.Fatal("still a junction")
	}
	if _, err := os.Stat(filepath.Join(victim, "keep.txt")); err != nil {
		t.Fatal("junction target lost its file")
	}
}

func mustSid(t *testing.T, w windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	s, err := windows.CreateWellKnownSid(w)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWorkerConfigPath(t *testing.T) {
	// Points ProgramData and ProgramFiles at a temp folder for the decision.
	base := t.TempDir()
	t.Setenv("ProgramData", filepath.Join(base, "pd"))
	t.Setenv("ProgramFiles", filepath.Join(base, "pf"))
	legacy := filepath.Join(legacyDataDir(), "peer.json")
	// Neither exists: the new path.
	if got := WorkerConfigPath(strings.ToUpper(legacy)); got != SystemConfigPath() {
		t.Fatalf("fresh: %q", got)
	}
	// Only the old one exists (the move failed): keep using it, no new identity.
	_ = os.MkdirAll(filepath.Dir(legacy), 0o755)
	_ = os.WriteFile(legacy, []byte("{}"), 0o644)
	if got := WorkerConfigPath(SystemConfigPath()); got != legacy {
		t.Fatalf("move failed: %q, want the old file", got)
	}
	// Both exist: the new one.
	_ = os.MkdirAll(filepath.Dir(SystemConfigPath()), 0o755)
	_ = os.WriteFile(SystemConfigPath(), []byte("{}"), 0o644)
	if got := WorkerConfigPath(legacy); got != SystemConfigPath() {
		t.Fatalf("moved: %q", got)
	}
	if got := WorkerConfigPath(`D:\custom\peer.json`); got != `D:\custom\peer.json` {
		t.Fatalf("custom path changed: %q", got)
	}
	if !strings.HasSuffix(SystemConfigPath(), `APN\data\peer.json`) || !strings.HasSuffix(SystemBinDir(), `APN\bin`) {
		t.Fatalf("paths: %s %s", SystemConfigPath(), SystemBinDir())
	}
}
