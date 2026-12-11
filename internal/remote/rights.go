package remote

import (
	"errors"
	"sync"
	"time"

	"relayvpn/internal/actas"
)

// ErrSignInFirst: the machine shows its sign-in screen, so files and the Terminal are closed to
// devices connected over the network until someone signs in (through the remote screen too).
var ErrSignInFirst = errors.New("เครื่องปลายทางยังอยู่ที่หน้าลงชื่อเข้าใช้ ลงชื่อเข้าใช้ผ่านหน้าจอระยะไกลก่อน แล้วจึงเปิดไฟล์หรือ Terminal")

// RemoteUser decides whose rights a device connected over the network gets for this machine's
// files and Terminal (nil: APN's own rights).
//
// When APN runs as the SYSTEM (Windows) or root (Linux) service:
//   - an administrator is signed in at the screen: APN's own rights, as before;
//   - a standard account is signed in: that account's rights. That user can see the PIN, approve
//     a request or set a password; without this they could connect from another machine and
//     get SYSTEM or root.
//   - the sign-in screen is shown: ErrSignInFirst. Full rights there would undo the rule above:
//     a standard user could just sign out through the remote screen.
//   - no screen at all (a Linux server): APN's own rights.
//
// When APN runs as the user (not as a service) it has only that user's rights anyway: nil.
func RemoteUser() (*actas.User, error) {
	rightsCache.Lock()
	defer rightsCache.Unlock()
	// A folder copy opens one file stream per file; the answer is kept for a moment so finding
	// the screen user (logind, /proc on Linux) is not repeated for each.
	if !rightsCache.at.IsZero() && time.Since(rightsCache.at) < 2*time.Second {
		return rightsCache.user, rightsCache.err
	}
	rightsCache.user, rightsCache.err = remoteUserFn()
	rightsCache.at = time.Now()
	return rightsCache.user, rightsCache.err
}

var (
	remoteUserFn = remoteUser // replaced in tests
	rightsCache  struct {
		sync.Mutex
		at   time.Time
		user *actas.User
		err  error
	}
)

// setRemoteUserForTest replaces the decision until the returned func restores it.
func setRemoteUserForTest(fn func() (*actas.User, error)) func() {
	rightsCache.Lock()
	prev := remoteUserFn
	remoteUserFn, rightsCache.at = fn, time.Time{}
	rightsCache.Unlock()
	return func() {
		rightsCache.Lock()
		remoteUserFn, rightsCache.at = prev, time.Time{}
		rightsCache.Unlock()
	}
}
