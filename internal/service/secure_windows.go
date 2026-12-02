//go:build windows

package service

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Where the System Service keeps its files, and why not in ProgramData any more.
//
// Until v1.3.47 the service kept its config, keys and helper tools in C:\ProgramData\APN with
// ProgramData's default permissions: every local user could read peer.key and peer.json and
// create files next to the ffmpeg.exe and cloudflared.exe that SYSTEM runs (a planted DLL would
// load with SYSTEM rights). Locking that folder down afterwards cannot be made safe: any user
// may create folders and files in ProgramData, so a folder prepared before the install would be
// adopted, files could be slipped in while it is being locked, and files a user keeps open cannot
// be removed.
//
// The service now uses folders under C:\Program Files\APN, where standard users cannot create
// anything:
//
//   - data: config, keys and logs. SYSTEM and Administrators only.
//   - bin:  the helper tools. Also read and execute for Users: FFmpeg runs with the signed-in
//     user's token for Windows Graphics Capture.
//
// On the first start the config files are copied over from C:\ProgramData\APN, but only
// regular files with a single link, owned by SYSTEM, Administrators, TrustedInstaller or a
// member of the local Administrators group, checked and read through one handle (nothing a
// standard user planted or linked in is taken). The helpers are not copied: the service
// downloads its own pinned copies. The old files are then locked to SYSTEM and Administrators,
// and the old folder is removed once the update is confirmed (a rollback still needs it).
const (
	dataDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	binDirSDDL  = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
)

// legacyDataDir is C:\ProgramData\APN, used until v1.3.47.
func legacyDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "APN")
}

// WorkerConfigPath picks the System Service's config file. A service host from before v1.3.48
// passes the old path (C:\ProgramData\APN\peer.json); either way the new one is used once it
// exists. While it does not and the old one still does (the move failed, e.g. a file was
// locked), the old one stays in use: starting from an empty new folder would give the device a
// new ID and lose its password and known peers. Other paths are returned as is.
func WorkerConfigPath(p string) string {
	legacy := filepath.Join(legacyDataDir(), "peer.json")
	cur := SystemConfigPath()
	if !strings.EqualFold(filepath.Clean(p), filepath.Clean(legacy)) && !strings.EqualFold(filepath.Clean(p), filepath.Clean(cur)) {
		return p
	}
	if _, err := os.Stat(cur); err == nil {
		return cur
	}
	if _, err := os.Lstat(legacy); err != nil {
		return cur // no old install
	}
	h, err := openTrustedLegacy(legacy, windows.GENERIC_READ)
	if err == nil {
		windows.CloseHandle(h)
		return legacy
	}
	if errors.Is(err, errUntrustedLegacy) {
		return cur // planted, not APN's: start clean
	}
	// Unreadable for now (e.g. held open by another program): keep the old path. Reading it
	// fails and the service host starts the worker again later, which beats a new device ID.
	return legacy
}

// legacyConfigFiles are the only files taken over from the old folder, in this order: the
// device's certificate and key before peer.json, whose presence in the new folder marks the move
// as done (WorkerConfigPath).
var legacyConfigFiles = []string{"peer.crt", "peer.key", "security-events.json", "peer.json"}

// SecureSystemDataDir creates the service's data and bin folders with their permissions (or
// re-applies them) and moves an install from before v1.3.48 over. removeOld deletes the old
// folder once the move is done; pass false while a self-update may still be rolled back. It
// needs SYSTEM or Administrator rights; the service worker calls it on every start and the
// installer before it copies files in.
func SecureSystemDataDir(removeOld bool) error {
	base := filepath.Dir(SystemBinaryPath())
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	if isReparsePoint(base) {
		return fmt.Errorf("%s is a link or junction, not a folder: not using it", base)
	}
	if !ownedByAdmins(base) {
		return fmt.Errorf("%s is not owned by an administrator: not using it", base)
	}
	if err := ensureProtectedDir(SystemDataDir(), dataDirSDDL); err != nil {
		return err
	}
	if err := ensureProtectedDir(SystemBinDir(), binDirSDDL); err != nil {
		return err
	}
	return migrateLegacyDataDir(legacyDataDir(), SystemDataDir(), removeOld)
}

// ensureProtectedDir makes dir a real folder with the protected DACL from sddl and drops
// explicit entries on everything inside. A missing folder is created with the DACL in place.
func ensureProtectedDir(dir, sddl string) error {
	if isReparsePoint(dir) {
		if err := os.Remove(dir); err != nil { // removes the link, never its target
			return fmt.Errorf("remove link %s: %w", dir, err)
		}
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := createDirWithSDDL(dir, sddl); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if !ownedByAdmins(dir) {
		return fmt.Errorf("%s is not owned by an administrator: not using it", dir)
	}
	if err := setDirDACL(dir, sddl); err != nil {
		return err
	}
	var errs []error
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		if isReparsePoint(p) {
			if rerr := os.Remove(p); rerr != nil {
				errs = append(errs, fmt.Errorf("remove link %s: %w", p, rerr))
			}
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rerr := resetToInherited(p); rerr != nil {
			errs = append(errs, rerr)
		}
		return nil
	})
	return errors.Join(errs...)
}

// migrateLegacyDataDir copies the config files from the old folder into data (never
// overwriting), stopping at the first file that exists but cannot be taken, so peer.json, copied
// last, only arrives together with the key and certificate. The old files are locked to SYSTEM
// and Administrators so the key stops being readable by everyone, and with removeOld the old
// folder is deleted once peer.json is in the new folder.
func migrateLegacyDataDir(old, data string, removeOld bool) error {
	fi, err := os.Lstat(old)
	if err != nil {
		return nil // nothing to move
	}
	if isReparsePoint(old) || !fi.IsDir() {
		// Not APN's folder (a link someone made): remove the name, never follow it.
		return os.Remove(old)
	}
	newConfig := filepath.Join(data, "peer.json")
	// After a rollback the previous version kept writing the old peer.json (a new password, new
	// peers); when this version runs again, that newer copy replaces the one moved before.
	replace := false
	if nfi, err := os.Lstat(newConfig); err == nil {
		if ofi, err := os.Lstat(filepath.Join(old, "peer.json")); err == nil && ofi.ModTime().After(nfi.ModTime()) {
			replace = true
		}
	}
	if _, err := os.Lstat(newConfig); err != nil || replace {
		for _, name := range legacyConfigFiles {
			src, dst := filepath.Join(old, name), filepath.Join(data, name)
			if _, err := os.Lstat(dst); err == nil && !replace {
				continue // already there: the new folder wins
			}
			if _, err := os.Lstat(src); err != nil {
				continue // the old install did not have it
			}
			if err := copyTrustedLegacy(src, dst, replace); err != nil {
				if errors.Is(err, errUntrustedLegacy) && (name == "peer.key" || name == "peer.crt") {
					// The device's key is not APN's own file: moving peer.json without it would
					// give the device a new TLS identity. Stop; the old folder stays in use.
					return fmt.Errorf("%s in %s is not a file APN wrote: not moving the config", name, old)
				}
				if errors.Is(err, errUntrustedLegacy) {
					continue // planted or linked in: not taken
				}
				return fmt.Errorf("move %s (the old folder stays in use): %w", name, err)
			}
		}
	}
	for _, name := range legacyConfigFiles {
		_ = lockTrustedLegacy(filepath.Join(old, name))
	}
	if !removeOld {
		return nil
	}
	if _, err := os.Lstat(newConfig); err != nil {
		return nil // nothing was moved (no usable config in the old folder): leave it
	}
	if err := os.RemoveAll(old); err != nil {
		return fmt.Errorf("remove the old folder %s (the copies are in place): %w", old, err)
	}
	return nil
}

// errUntrustedLegacy marks an old file that is not APN's own: a link, a second hard link,
// something other than a regular file, or owned by a standard user.
var errUntrustedLegacy = errors.New("not a file APN wrote")

// openTrustedLegacy opens p without following links and checks, on that same handle, that it
// is a regular file with one link, owned by an administrator, whose real path is p. Checking by
// handle means nothing can be swapped in between the check and the use.
func openTrustedLegacy(p string, access uint32) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(ptr, access|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(h)
		}
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.NumberOfLinks != 1 {
		return 0, errUntrustedLegacy
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return 0, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trustedOwner(owner) {
		return 0, errUntrustedLegacy
	}
	// The file must really be this name in this folder, not reached another way. The folder's
	// own final path is the reference, so a ProgramData moved elsewhere by the administrator
	// still matches.
	final, err := finalPath(h)
	if err != nil {
		return 0, err
	}
	dirFinal, err := finalPathOf(filepath.Dir(p))
	if err != nil {
		return 0, err
	}
	if !strings.EqualFold(filepath.Clean(final), filepath.Join(filepath.Clean(dirFinal), filepath.Base(p))) {
		return 0, errUntrustedLegacy
	}
	ok = true
	return h, nil
}

// finalPath returns the path a handle really refers to, without the \\?\ prefix.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("path too long")
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}

// finalPathOf returns the real path of the folder dir.
func finalPathOf(dir string) (string, error) {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(ptr, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return finalPath(h)
}

// copyTrustedLegacy copies src, checked by openTrustedLegacy, to dst (replacing it only when
// replace is set).
func copyTrustedLegacy(src, dst string, replace bool) error {
	h, err := openTrustedLegacy(src, windows.GENERIC_READ)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(h), src)
	defer in.Close()
	return copyNewFile(in, dst, replace)
}

// lockTrustedLegacy limits an old file APN wrote to SYSTEM and Administrators, through the
// same checked handle, so the key is no longer readable by everyone while it is kept.
func lockTrustedLegacy(p string) error {
	h, err := openTrustedLegacy(p, windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}

// copyNewFile copies in into a new file dst, which takes the permissions of its folder. It
// fails rather than overwrite an existing dst unless replace is set.
func copyNewFile(in io.Reader, dst string, replace bool) error {
	tmp := dst + ".migrating"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	tp, _ := windows.UTF16PtrFromString(tmp)
	dp, _ := windows.UTF16PtrFromString(dst)
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err := windows.MoveFileEx(tp, dp, flags); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func isReparsePoint(p string) bool {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(ptr)
	return err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// ownedByAdmins reports whether the owner of p is trusted (trustedOwner).
func ownedByAdmins(p string) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	return trustedOwner(owner)
}

// trustedOwner reports SYSTEM, TrustedInstaller, the Administrators group or a direct member
// of it (an administrator installing APN owns what the install writes). Anything else, a
// standard user's file, counts as planted.
func trustedOwner(owner *windows.SID) bool {
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	if ti, err := windows.StringToSid(trustedInstallerSID); err == nil && owner.Equals(ti) {
		return true
	}
	for _, m := range localAdministrators() {
		if owner.Equals(m) {
			return true
		}
	}
	return inAdministratorsIndirectly(owner)
}

var procNetUserGetLocalGroups = netapi32.NewProc("NetUserGetLocalGroups")

// inAdministratorsIndirectly reports a user who is in the local Administrators group through
// another group (e.g. a domain administrator via Domain Admins).
func inAdministratorsIndirectly(owner *windows.SID) bool {
	account, domain, _, err := owner.LookupAccount("")
	if err != nil || account == "" {
		return false
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	adminsName, _, _, err := admins.LookupAccount("")
	if err != nil {
		return false
	}
	name := account
	if domain != "" {
		name = domain + `\` + account
	}
	user, _ := windows.UTF16PtrFromString(name)
	var buf *byte
	var read, total uint32
	const lgIncludeIndirect = 1
	const maxPreferredLength = 0xFFFFFFFF
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(user)), 0, lgIncludeIndirect,
		uintptr(unsafe.Pointer(&buf)), maxPreferredLength, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if r != 0 || buf == nil {
		return false
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	// LOCALGROUP_USERS_INFO_0 is a single LPWSTR name per group.
	for _, g := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) {
		if g != nil && strings.EqualFold(windows.UTF16PtrToString(g), adminsName) {
			return true
		}
	}
	return false
}

// trustedInstallerSID is NT SERVICE\TrustedInstaller.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetAPIBufferFree        = netapi32.NewProc("NetApiBufferFree")
)

// localAdministrators lists the direct members of the local Administrators group (its name
// depends on the Windows language, so it is looked up from the well-known SID).
func localAdministrators() []*windows.SID {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil
	}
	name, _, _, err := admins.LookupAccount("")
	if err != nil {
		return nil
	}
	group, _ := windows.UTF16PtrFromString(name)
	var buf *byte
	var read, total uint32
	const maxPreferredLength = 0xFFFFFFFF
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(group)), 0,
		uintptr(unsafe.Pointer(&buf)), maxPreferredLength, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), 0)
	if r != 0 || buf == nil {
		return nil
	}
	defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	// LOCALGROUP_MEMBERS_INFO_0 is a single PSID per member.
	entries := unsafe.Slice((**windows.SID)(unsafe.Pointer(buf)), read)
	out := make([]*windows.SID, 0, read)
	for _, sid := range entries {
		if sid != nil && sid.IsValid() {
			if c, err := sid.Copy(); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// createDirWithSDDL creates dir with the security descriptor from sddl in place from the start.
func createDirWithSDDL(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, &sa); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

// setDirDACL gives dir the protected DACL from sddl (owner Administrators); inheritable entries
// propagate to what is inside.
func setDirDACL(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION | windows.OWNER_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, admins, nil, dacl, nil); err != nil {
		return fmt.Errorf("set permissions of %s: %w", dir, err)
	}
	return nil
}

// resetToInherited replaces the DACL of p with nothing but what its folder passes down.
func resetToInherited(p string) error {
	sd, err := windows.SecurityDescriptorFromString("D:") // an empty, unprotected DACL
	if err != nil {
		return err
	}
	empty, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, info, nil, nil, empty, nil); err != nil {
		return fmt.Errorf("reset permissions of %s: %w", p, err)
	}
	return nil
}
