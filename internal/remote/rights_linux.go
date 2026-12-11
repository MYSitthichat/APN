//go:build linux

package remote

import (
	"os"

	"relayvpn/internal/actas"
)

func remoteUser() (*actas.User, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	uid, signIn := screenAccount(logindSessions(), getActiveLinuxSession())
	switch {
	case uid > 0:
		if actas.IsAdminUID(uid) {
			return nil, nil
		}
		return actas.ByUID(uid)
	case signIn:
		return nil, ErrSignInFirst
	}
	return nil, nil // no screen: a server
}

// screenAccount returns the uid of the user signed in on the screen (0: nobody) and whether the
// sign-in screen is showing. A machine with neither has no screen at all.
func screenAccount(sessions []logindSession, display linuxSessionEnv) (uid int, signIn bool) {
	if s, ok := pickDesktopSession(sessions); ok {
		return int(s.UID), false
	}
	for _, s := range sessions {
		if s.Active && !s.Remote && s.Class == "greeter" {
			return 0, true
		}
	}
	// Without logind (or a desktop started some other way, e.g. startx), the display found for
	// the remote screen tells: a user's own (uid 1000 and up), or a display manager's.
	if display.Display == "" && display.WaylandDisplay == "" {
		return 0, false
	}
	if display.HasUserCred && display.UID >= 1000 {
		return int(display.UID), false
	}
	return 0, true
}
