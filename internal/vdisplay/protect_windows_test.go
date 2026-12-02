//go:build windows

package vdisplay

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The driver folder is recreated with a protected DACL, so whatever was planted in it is gone
// and only SYSTEM and Administrators may write.
func TestMakeProtectedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vdd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "option.txt"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := makeProtectedDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "option.txt")); !os.IsNotExist(err) {
		t.Fatalf("planted file survived: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sddl := sd.String()
	if !strings.Contains(sddl, "D:P") {
		t.Fatalf("DACL inherits from the parent: %s", sddl)
	}
	for _, sid := range []string{";;;BU)", ";;;AU)", ";;;IU)"} {
		if strings.Contains(sddl, "FA"+sid) || strings.Contains(sddl, "0x1301bf"+sid) {
			t.Fatalf("users may write: %s", sddl)
		}
	}
	t.Logf("DACL %s", sddl)
}

// A junction planted where the folder goes is replaced, and what it pointed to is left alone.
func TestMakeProtectedDirReplacesJunction(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "victim")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(target, "important.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "vdd")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v %s", err, out)
	}
	if err := makeProtectedDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("the junction target lost its file: %v", err)
	}
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(dir))
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		t.Fatalf("folder is still a junction (attrs %#x, %v)", attrs, err)
	}
}
