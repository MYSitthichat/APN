//go:build !linux && !windows

package actas

// User: on other systems APN does not run as a service with more rights than the user.
type User struct {
	Name string
	Home string
}

func (u *User) do(fn func() error) error { return fn() }
