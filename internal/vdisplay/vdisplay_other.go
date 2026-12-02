//go:build !windows

package vdisplay

// Supported reports whether this OS can get a virtual display from APN.
func Supported() bool { return false }

// GetStatus reports the virtual display state.
func GetStatus() Status { return Status{} }

// Install is not available on this OS.
func Install() error { return ErrUnsupported }

// Uninstall is not available on this OS.
func Uninstall() error { return ErrUnsupported }

// SetEnabled is not available on this OS.
func SetEnabled(bool) error { return ErrUnsupported }

// PhysicalMonitors is not known on this OS.
func PhysicalMonitors() int { return -1 }
