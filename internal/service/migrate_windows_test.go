//go:build windows

package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type legacyFixture struct {
	t         *testing.T
	old, data string
}

func newLegacyFixture(t *testing.T) *legacyFixture {
	t.Helper()
	elevated(t)
	enableRestorePrivilege(t)
	base := t.TempDir()
	f := &legacyFixture{t: t, old: filepath.Join(base, "ProgramData-APN"), data: filepath.Join(base, "data")}
	for _, d := range []string{filepath.Join(f.old, "bin"), f.data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.write(filepath.Join(f.old, "peer.json"), `{"device_id":"real"}`)
	f.write(filepath.Join(f.old, "peer.key"), "REAL-KEY")
	f.write(filepath.Join(f.old, "peer.crt"), "REAL-CERT")
	f.write(filepath.Join(f.old, "bin", "ffmpeg.exe"), "ffmpeg")
	return f
}

func (f *legacyFixture) write(p, s string) {
	f.t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func readOr(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

// The device's files move over; helpers do not (the service downloads its own); the new folder
// wins; with removeOld the old folder goes.
func TestMigrateLegacyMovesConfigOnly(t *testing.T) {
	f := newLegacyFixture(t)
	f.write(filepath.Join(f.data, "security-events.json"), "NEW")
	f.write(filepath.Join(f.old, "security-events.json"), "OLD")
	if err := migrateLegacyDataDir(f.old, f.data, true); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"peer.json": `{"device_id":"real"}`, "peer.key": "REAL-KEY", "peer.crt": "REAL-CERT", "security-events.json": "NEW", "ffmpeg.exe": "<missing>"} {
		if got := readOr(filepath.Join(f.data, name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if _, err := os.Lstat(f.old); err == nil {
		t.Error("the old folder was not removed")
	}
}

// A file a standard user planted, or hard-linked in, is not taken (the move goes on without it
// when it is not the key or certificate); a link target is untouched.
func TestMigrateLegacySkipsPlantedAndLinked(t *testing.T) {
	for _, mode := range []string{"planted", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			f := newLegacyFixture(t)
			events := filepath.Join(f.old, "security-events.json")
			outside := filepath.Join(t.TempDir(), "admin-file.json")
			f.write(outside, "SOMEONE-ELSES")
			before := sddlOf(t, outside)
			if mode == "planted" {
				f.write(events, "PLANTED")
				ownAs(t, events, mustSid(t, windows.WinBuiltinUsersSid))
			} else if err := os.Link(outside, events); err != nil {
				t.Fatal(err)
			}
			if err := migrateLegacyDataDir(f.old, f.data, false); err != nil {
				t.Fatal(err)
			}
			if got := readOr(filepath.Join(f.data, "security-events.json")); got != "<missing>" {
				t.Errorf("%s file taken: %q", mode, got)
			}
			if readOr(filepath.Join(f.data, "peer.key")) != "REAL-KEY" || readOr(filepath.Join(f.data, "peer.json")) == "<missing>" {
				t.Error("the device's own files were not moved")
			}
			if after := sddlOf(t, outside); after != before {
				t.Fatalf("the link target's permissions changed:\n%s\n%s", before, after)
			}
		})
	}
}

// While an update may still roll back, the old folder stays, but its key is no longer readable
// by Users.
func TestMigrateLegacyKeepsLockedOldFolderDuringRollbackWindow(t *testing.T) {
	f := newLegacyFixture(t)
	if err := migrateLegacyDataDir(f.old, f.data, false); err != nil {
		t.Fatal(err)
	}
	if readOr(filepath.Join(f.old, "peer.key")) != "REAL-KEY" {
		t.Fatal("the old key must stay for a rollback")
	}
	if d := sddlOf(t, filepath.Join(f.old, "peer.key")); !strings.Contains(d, "D:P") || strings.Contains(d, ";;;BU)") || strings.Contains(d, ";;;WD)") {
		t.Errorf("old key still readable by others: %s", d)
	}
	// Confirmed later: now it goes.
	if err := migrateLegacyDataDir(f.old, f.data, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(f.old); err == nil {
		t.Error("the old folder was not removed after confirmation")
	}
}

// A key that cannot be read (held open without sharing) stops the move before peer.json, so
// the service keeps using the old folder instead of starting with a new identity.
func TestMigrateLegacyStopsBeforeConfigWhenKeyLocked(t *testing.T) {
	f := newLegacyFixture(t)
	key, _ := windows.UTF16PtrFromString(filepath.Join(f.old, "peer.key"))
	h, err := windows.CreateFile(key, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = migrateLegacyDataDir(f.old, f.data, true)
	windows.CloseHandle(h)
	if err == nil {
		t.Fatal("a locked key must stop the move")
	}
	if readOr(filepath.Join(f.data, "peer.json")) != "<missing>" {
		t.Fatal("peer.json moved without the key")
	}
	if _, err := os.Lstat(f.old); err != nil {
		t.Fatal("the old folder must stay while the move is incomplete")
	}
	// Unlocked: the next start finishes it.
	if err := migrateLegacyDataDir(f.old, f.data, true); err != nil {
		t.Fatal(err)
	}
	if readOr(filepath.Join(f.data, "peer.key")) != "REAL-KEY" || readOr(filepath.Join(f.data, "peer.json")) == "<missing>" {
		t.Fatal("the second start did not finish the move")
	}
}

// A junction where the old folder was: the name is removed, the target untouched.
func TestMigrateLegacyJunctionIsNotFollowed(t *testing.T) {
	elevated(t)
	base := t.TempDir()
	old, data := filepath.Join(base, "old"), filepath.Join(base, "data")
	_ = os.MkdirAll(data, 0o755)
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.MkdirAll(victim, 0o755)
	_ = os.WriteFile(filepath.Join(victim, "peer.key"), []byte("NOT-OURS"), 0o644)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", old, victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := migrateLegacyDataDir(old, data, true); err != nil {
		t.Fatal(err)
	}
	if readOr(filepath.Join(data, "peer.key")) != "<missing>" || readOr(filepath.Join(victim, "peer.key")) != "NOT-OURS" {
		t.Fatal("the junction was followed")
	}
	if _, err := os.Lstat(old); err == nil {
		t.Fatal("the junction name was not removed")
	}
}

// A key that is not APN's own stops the move: peer.json without its key would give the device
// a new TLS identity.
func TestMigrateLegacyUntrustedKeyStopsTheMove(t *testing.T) {
	f := newLegacyFixture(t)
	ownAs(t, filepath.Join(f.old, "peer.key"), mustSid(t, windows.WinBuiltinUsersSid))
	if err := migrateLegacyDataDir(f.old, f.data, true); err == nil {
		t.Fatal("an untrusted key must stop the move")
	}
	if readOr(filepath.Join(f.data, "peer.json")) != "<missing>" {
		t.Fatal("peer.json moved without a trusted key")
	}
	if _, err := os.Lstat(f.old); err != nil {
		t.Fatal("the old folder must stay")
	}
}

// After a rollback, the old version kept writing the old peer.json; when this version runs
// again, the newer old copy replaces the one moved before.
func TestMigrateLegacyNewerOldConfigAfterRollbackWins(t *testing.T) {
	f := newLegacyFixture(t)
	if err := migrateLegacyDataDir(f.old, f.data, false); err != nil {
		t.Fatal(err)
	}
	// The rolled-back version (SYSTEM) rewrites its config later.
	newCfg := filepath.Join(f.data, "peer.json")
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(newCfg, past, past)
	f.write(filepath.Join(f.old, "peer.json"), `{"device_id":"real","password":"changed"}`)
	if err := migrateLegacyDataDir(f.old, f.data, false); err != nil {
		t.Fatal(err)
	}
	if got := readOr(newCfg); !strings.Contains(got, "changed") {
		t.Fatalf("newer old config not taken: %s", got)
	}
	// An older old config does not overwrite newer settings.
	f.write(newCfg, `{"device_id":"real","password":"newest"}`)
	_ = os.Chtimes(filepath.Join(f.old, "peer.json"), past, past)
	if err := migrateLegacyDataDir(f.old, f.data, false); err != nil {
		t.Fatal(err)
	}
	if got := readOr(newCfg); !strings.Contains(got, "newest") {
		t.Fatalf("an older old config overwrote the new one: %s", got)
	}
}

// An old config that cannot be read right now keeps the old path (no new identity); one that is
// not APN's own does not.
func TestWorkerConfigPathLockedOrPlantedLegacy(t *testing.T) {
	elevated(t)
	enableRestorePrivilege(t)
	base := t.TempDir()
	t.Setenv("ProgramData", filepath.Join(base, "pd"))
	t.Setenv("ProgramFiles", filepath.Join(base, "pf"))
	legacy := filepath.Join(legacyDataDir(), "peer.json")
	_ = os.MkdirAll(filepath.Dir(legacy), 0o755)
	_ = os.WriteFile(legacy, []byte("{}"), 0o644)
	lp, _ := windows.UTF16PtrFromString(legacy)
	h, err := windows.CreateFile(lp, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := WorkerConfigPath(legacy)
	windows.CloseHandle(h)
	if got != legacy {
		t.Fatalf("locked old config: %q, want the old path", got)
	}
	ownAs(t, legacy, mustSid(t, windows.WinBuiltinUsersSid))
	if got := WorkerConfigPath(legacy); got != SystemConfigPath() {
		t.Fatalf("planted old config: %q, want the new path", got)
	}
}
