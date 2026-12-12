//go:build !linux

package bootstrap

import (
	"context"
	"log/slog"
)

// EnsureLinuxClipboardTools is a no-op outside Linux.
func EnsureLinuxClipboardTools(_ context.Context, _ *slog.Logger) {}

// EnsureWaylandClipboardTools is a no-op outside Linux.
func EnsureWaylandClipboardTools(_ context.Context) {}

// EnsureWaylandCaptureTools is a no-op outside Linux.
func EnsureWaylandCaptureTools(_ context.Context, _ *slog.Logger) {}

// WaylandCaptureToolsInstalling is always false outside Linux.
func WaylandCaptureToolsInstalling() bool { return false }
