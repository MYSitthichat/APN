//go:build linux

package actas

import (
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

// User is a local account, identified by its uid.
type User struct {
	UID    int
	GID    int
	Groups []int
	Name   string
	Home   string
}

var adminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}

// IsAdminUID reports whether the account uid may become root (a member of sudo, wheel or admin).
func IsAdminUID(uid int) bool {
	if uid == 0 {
		return true
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range gids {
		if g, err := user.LookupGroupId(gid); err == nil && adminGroups[g.Name] {
			return true
		}
	}
	return false
}

// ByUID looks up the account uid.
func ByUID(uid int) (*User, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, err
	}
	var groups []int
	if ids, err := u.GroupIds(); err == nil {
		for _, s := range ids {
			if g, err := strconv.Atoi(s); err == nil {
				groups = append(groups, g)
			}
		}
	}
	if !slices.Contains(groups, gid) {
		groups = append(groups, gid)
	}
	return &User{UID: uid, GID: gid, Groups: groups, Name: u.Username, Home: u.HomeDir}, nil
}

// do switches only this thread's file-system identity (setfsuid, setfsgid and setgroups are
// per-thread system calls here; Go's syscall package would change every thread). Leaving uid 0
// for fsuid also drops the capabilities that bypass file permissions.
func (u *User) do(fn func() error) error {
	if os.Geteuid() != 0 {
		return fn() // not root: APN has no more rights than the user to give up
	}
	euid, egid := os.Geteuid(), os.Getegid()
	var saved []int
	enter := func() error {
		var err error
		if saved, err = unix.Getgroups(); err != nil {
			return err
		}
		if err := unix.Setgroups(u.Groups); err != nil {
			return err
		}
		_, _ = unix.SetfsgidRetGid(u.GID)
		_, _ = unix.SetfsuidRetUid(u.UID)
		// setfsuid/setfsgid report no error: read the values back (-1 changes nothing).
		if g, _ := unix.SetfsgidRetGid(-1); g != u.GID {
			return fmt.Errorf("setfsgid %d failed", u.GID)
		}
		if id, _ := unix.SetfsuidRetUid(-1); id != u.UID {
			return fmt.Errorf("setfsuid %d failed", u.UID)
		}
		return nil
	}
	leave := func() error {
		_, _ = unix.SetfsuidRetUid(euid)
		_, _ = unix.SetfsgidRetGid(egid)
		if id, _ := unix.SetfsuidRetUid(-1); id != euid {
			return fmt.Errorf("restore fsuid failed")
		}
		if g, _ := unix.SetfsgidRetGid(-1); g != egid {
			return fmt.Errorf("restore fsgid failed")
		}
		if saved != nil {
			return unix.Setgroups(saved)
		}
		return nil
	}
	return onThread(enter, leave, fn)
}
