// Package actas runs file operations with the rights of a signed-in user instead of the rights
// of APN itself.
//
// APN can run as a SYSTEM (Windows) or root (Linux) service, and the user at the screen may be
// a standard account. Without this, that user could read or replace any file on the machine
// through APN's file window: a way to become administrator.
//
// A User's Do runs fn on its own OS thread that carries the user's identity for file access
// (Windows: impersonation; Linux: fsuid, fsgid and groups) and returns it afterwards. Only the
// moment a file or folder is opened, created, renamed or deleted is checked; reading and writing
// an already open file afterwards needs no Do.
package actas

import (
	"errors"
	"fmt"
	"runtime"
)

// ErrUserChanged: the signed-in user is no longer the one the request came from.
var ErrUserChanged = errors.New("ผู้ใช้ที่ลงชื่อเข้าใช้หน้าจอเปลี่ยนไปแล้ว กรุณาเปิดหน้าต่างใหม่")

// ErrNobodySignedIn: the machine shows its sign-in screen; there is no user to act as.
var ErrNobodySignedIn = errors.New("ยังไม่มีผู้ใช้ลงชื่อเข้าใช้เครื่องนี้")

// DisplayName is the account name for messages ("" for nil).
func (u *User) DisplayName() string {
	if u == nil {
		return ""
	}
	return u.Name
}

// Do runs fn with u's file rights; with a nil u it runs fn with APN's own rights.
func (u *User) Do(fn func() error) error {
	if u == nil {
		return fn()
	}
	return u.do(fn)
}

// Home is the user's home folder ("" when unknown).
func (u *User) HomeDir() string {
	if u == nil {
		return ""
	}
	return u.Home
}

// onThread runs fn on a locked OS thread between enter and leave. When leave fails the thread
// keeps the user's identity, so it is never handed back to the Go scheduler: it ends together
// with this goroutine.
func onThread(enter, leave func() error, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		var ferr error
		if err := enter(); err != nil {
			ferr = fmt.Errorf("cannot act as the signed-in user: %w", err)
		} else {
			func() {
				defer func() {
					if p := recover(); p != nil {
						ferr = fmt.Errorf("panic while acting as the signed-in user: %v", p)
					}
				}()
				ferr = fn()
			}()
		}
		if leave() == nil {
			runtime.UnlockOSThread()
		}
		errc <- ferr
	}()
	return <-errc
}
