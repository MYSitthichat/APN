//go:build windows

package actas

import (
	"errors"

	"golang.org/x/sys/windows"
)

var procImpersonateLoggedOnUser = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateLoggedOnUser")

const (
	sidLocalSystem    = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// User is the account signed in at the console, identified by its SID.
type User struct {
	SID  string
	Name string // DOMAIN\name, for messages
	Home string
}

// consoleToken returns the token of the user signed in at the console (APN must run as SYSTEM).
func consoleToken() (windows.Token, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err != nil {
		return 0, err
	}
	return tok, nil
}

// RunningAsSystem reports whether APN runs as LocalSystem (the System Service).
func RunningAsSystem() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && tu.User.Sid.String() == sidLocalSystem
}

// TokenIsAdmin reports whether a token lists the Administrators group, enabled or deny-only
// (an administrator's normal, non-elevated token has it deny-only).
func TokenIsAdmin(tok windows.Token) bool {
	tg, err := tok.GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range tg.AllGroups() {
		if g.Sid.String() == sidAdministrators {
			return true
		}
	}
	return false
}

func userFromToken(tok windows.Token) (*User, error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	u := &User{SID: tu.User.Sid.String()}
	if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
		u.Name = acct
		if dom != "" {
			u.Name = dom + `\` + acct
		}
	}
	u.Home, _ = tok.GetUserProfileDirectory()
	return u, nil
}

// Console returns the user signed in at the console and whether that account is an
// administrator. ErrNobodySignedIn while the sign-in screen is shown. APN must run as SYSTEM.
func Console() (*User, bool, error) {
	tok, err := consoleToken()
	if err != nil {
		return nil, false, ErrNobodySignedIn
	}
	defer tok.Close()
	u, err := userFromToken(tok)
	if err != nil {
		return nil, false, err
	}
	return u, TokenIsAdmin(tok), nil
}

// ConsoleUser returns the user signed in at the console when that is the account sid.
func ConsoleUser(sid string) (*User, error) {
	tok, err := consoleToken()
	if err != nil {
		return nil, err
	}
	defer tok.Close()
	u, err := userFromToken(tok)
	if err != nil {
		return nil, err
	}
	if u.SID != sid {
		return nil, ErrUserChanged
	}
	return u, nil
}

// Token returns the console user's primary token, for starting a process as that user, while
// u is still the one signed in. The caller closes it.
func (u *User) Token() (windows.Token, error) {
	tok, err := consoleToken()
	if err != nil {
		return 0, ErrUserChanged
	}
	if tu, err := tok.GetTokenUser(); err != nil || tu.User.Sid.String() != u.SID {
		_ = tok.Close()
		return 0, ErrUserChanged
	}
	return tok, nil
}

func (u *User) do(fn func() error) error {
	tok, err := u.Token()
	if err != nil {
		return err
	}
	defer tok.Close()
	return AsToken(tok, fn)
}

// AsToken runs fn on a dedicated OS thread impersonating tok, so files fn touches are opened
// with that user's rights instead of SYSTEM's. The caller keeps ownership of tok.
func AsToken(tok windows.Token, fn func() error) error {
	enter := func() error {
		if r, _, e := procImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
			if e == nil {
				e = errors.New("ImpersonateLoggedOnUser failed")
			}
			return e
		}
		return nil
	}
	return onThread(enter, windows.RevertToSelf, fn)
}
