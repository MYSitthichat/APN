package p2p

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Downgrade protection for the 443 fallback.
//
// Viewers first try the end-to-end endpoint (wsE2EPath). A TLS-inspecting firewall can answer
// 404 there to push the viewer onto the old /ws/peer path, whose encryption ends at the tunnel:
// the password and the session would then be readable on the way. So:
//   - a host that is known to support the end-to-end endpoint (it ran v1.3.41 or later when we
//     last connected) is never reached the old way: a 404 there means someone is in the middle;
//   - any other host is reached the old way only after the user agrees (the UI asks and retries
//     with WithLegacyWSAllowed).
// Hosts no longer serve the old endpoint at all, so newer viewers and hosts never use it.

// refuseLegacyWS answers the old /ws/peer endpoint: older viewers see why and update.
func refuseLegacyWS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUpgradeRequired)
	_, _ = w.Write([]byte("APN: this host accepts only end-to-end encrypted connections; update APN on the viewer (v" + e2eMinVersion + "+)\n"))
}

// e2eMinVersion is the first version that serves wsE2EPath.
const e2eMinVersion = "1.3.41"

// legacyConsentMarker tags the error that asks the user to allow an unencrypted 443 path. The
// web UI looks for it (errors are joined as text across connection paths).
const legacyConsentMarker = "[APN-LEGACY-443]"

var errLegacyNeedsConsent = errors.New(legacyConsentMarker + " เครื่องปลายทางเป็น APN เวอร์ชันเก่า: ทางสำรอง 443 ของเครื่องนั้นไม่เข้ารหัสระหว่างสองเครื่อง (ตัวกลางหรือ firewall ที่ถอดรหัส HTTPS อ่านรหัสผ่านและข้อมูลได้)")

var errE2EDowngrade = errors.New("เครื่องปลายทางรองรับการเข้ารหัสระหว่างสองเครื่องบนทางสำรอง 443 (v" + e2eMinVersion + "+) แต่ครั้งนี้ทางนั้นตอบว่าไม่มี: อาจมีคนดักกลางทาง เช่น firewall ที่ถอดรหัส HTTPS จึงไม่เชื่อมต่อเพื่อไม่ให้รหัสผ่านรั่ว")

type legacyWSKey struct{}

// WithLegacyWSAllowed marks ctx so that a host without the end-to-end 443 endpoint (an older
// APN) may be reached over the old, not end-to-end encrypted path. Only the user's explicit
// consent should set it.
func WithLegacyWSAllowed(ctx context.Context) context.Context {
	return context.WithValue(ctx, legacyWSKey{}, true)
}

func legacyWSAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(legacyWSKey{}).(bool)
	return v
}

// IsLegacyConsentError reports an error (possibly joined with others as text) that asks the
// user whether to connect to an older host without end-to-end encryption on the 443 path.
func IsLegacyConsentError(err error) bool {
	return err != nil && strings.Contains(err.Error(), legacyConsentMarker)
}

// LegacyConsentMessage is the user-facing text of a consent error, without the marker.
func LegacyConsentMessage() string {
	return strings.TrimSpace(strings.TrimPrefix(errLegacyNeedsConsent.Error(), legacyConsentMarker))
}

// knownE2ECapable reports whether the device with this certificate fingerprint ran a version
// with the end-to-end 443 endpoint when we last connected to it.
func (n *Node) knownE2ECapable(fingerprint string) bool {
	if fingerprint == "" {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, kp := range n.cfg.KnownPeers {
		if strings.EqualFold(kp.Fingerprint, fingerprint) && versionAtLeast(kp.Version, e2eMinVersion) {
			return true
		}
	}
	return false
}

// versionAtLeast compares dotted versions ("1.3.41", "v1.3.41-beta"); an empty or unparsable
// version is never at least anything.
func versionAtLeast(v, min string) bool {
	a, okA := parseVersion(v)
	b, okB := parseVersion(min)
	if !okA || !okB {
		return false
	}
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) == 0 || parts[0] == "" {
		return out, false
	}
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
