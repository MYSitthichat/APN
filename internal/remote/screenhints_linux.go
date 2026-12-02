//go:build linux

package remote

// hostScreenHints lists reasons the captured screen may be black or blank (see screenhints.go).
func hostScreenHints() []string {
	var hints []string
	// Wayland is a cause of a black picture only when capture could not use Mutter's screen cast.
	switch {
	case waylandToolsMissing():
		hints = append(hints, hintWaylandGst)
	case (isLinuxWayland() || waylandDesktop()) && !waylandCaptureActive():
		hints = append(hints, hintWayland)
	}
	if s := getActiveLinuxSession(); s.HasUserCred && s.UID < 1000 {
		hints = append(hints, hintLoginScreen)
	}
	for _, h := range linuxDisplayHints("/") {
		// No monitor is not a problem while capture runs on Mutter's virtual monitor.
		if h == hintNoDisplay && waylandVirtualMonitor() {
			continue
		}
		hints = append(hints, h)
	}
	return hints
}
