//go:build linux

package actas

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// As root: inside Do the user's rights apply (a root-only folder cannot be read, a new file
// belongs to the user), and afterwards this program has root's rights again.
func TestDoUsesTheUsersRights(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	u := &User{UID: 65534, GID: 65534, Groups: []int{65534}}
	// Directly in /tmp: t.TempDir's parent folder is root-only.
	dir, err := os.MkdirTemp("", "actas")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "secret")
	if err := os.Mkdir(secret, 0o700); err != nil {
		t.Fatal(err)
	}

	err = u.Do(func() error {
		_, err := os.ReadDir(secret)
		return err
	})
	if err == nil {
		t.Fatal("the user read a root-only folder")
	}

	made := filepath.Join(dir, "made")
	if err := u.Do(func() error {
		f, err := os.Create(made)
		if err != nil {
			return err
		}
		return f.Close()
	}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(made)
	if err != nil {
		t.Fatal(err)
	}
	if sys := st.Sys().(*syscall.Stat_t); sys.Uid != 65534 {
		t.Fatalf("file owned by uid %d, want 65534", sys.Uid)
	}

	// Many calls: no thread may stay with the user's identity.
	for i := 0; i < 50; i++ {
		_ = u.Do(func() error { return nil })
		if _, err := os.ReadDir(secret); err != nil {
			t.Fatalf("root lost its rights after Do: %v", err)
		}
	}
}

func TestNilUserRunsDirectly(t *testing.T) {
	var u *User
	ran := false
	if err := u.Do(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatal("nil user did not run fn")
	}
}
