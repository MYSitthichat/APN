package p2p

import (
	"fmt"
	"strings"
)

// A hello names the device (device ID, peer ID, VPN IP) and its certificate fingerprint. Only
// the fingerprint is proven, by the TLS handshake underneath; the rest is a claim. Everything
// that trusts a device by its ID (saved devices with their saved password, the approval prompt,
// VPN routing, the connected-device list) must also check that the certificate is the one
// already known for that ID. Otherwise a device the user connects to once could claim to be
// another saved device and later receive that device's saved password.

// bindHelloToTLS replaces the hello's fingerprint with the one proven in the handshake. It
// reports whether the fingerprint is proven; legacy WebSocket sessions without end-to-end TLS
// prove nothing.
func bindHelloToTLS(sess MuxSession, hello *peerHello) (verified bool, err error) {
	fp := sess.PeerFingerprint()
	if fp == "" {
		return false, nil
	}
	if hello.Fingerprint != "" && !strings.EqualFold(hello.Fingerprint, fp) {
		return false, fmt.Errorf("hello names certificate %s but the TLS session proved %s", short(hello.Fingerprint), short(fp))
	}
	hello.Fingerprint = fp
	return true, nil
}

// identityConflict refuses a hello that claims the device ID, peer ID or VPN IP of a device
// connected now with another certificate, or this machine's own VPN IP.
func (n *Node) identityConflict(hello peerHello) error {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if hello.VPNIP != "" && hello.VPNIP == n.vpnIP {
		return fmt.Errorf("the device claims this machine's VPN address %s", hello.VPNIP)
	}
	devID := NormalizeDeviceID(hello.DeviceID)
	for _, p := range n.peers {
		if hello.Fingerprint != "" && strings.EqualFold(p.fingerprint, hello.Fingerprint) {
			continue // the same device again (reconnect)
		}
		switch {
		case devID != "" && NormalizeDeviceID(p.deviceID) == devID:
			return fmt.Errorf("device %s is already connected with another certificate", FormatDeviceID(devID))
		case hello.PeerID != "" && p.id == hello.PeerID:
			return fmt.Errorf("a device named %q is already connected", hello.PeerID)
		case hello.VPNIP != "" && p.vpnIP == hello.VPNIP:
			return fmt.Errorf("VPN address %s belongs to another connected device", hello.VPNIP)
		}
	}
	return nil
}

// knownDeviceLocked reports whether devID is a saved device and whether fp is its saved
// certificate. n.mu must be held.
func (n *Node) knownDeviceLocked(devID, fp string) (saved, sameCert bool) {
	devID = NormalizeDeviceID(devID)
	if devID == "" {
		return false, false
	}
	for _, kp := range n.cfg.KnownPeers {
		if NormalizeDeviceID(kp.DeviceID) == devID {
			return true, kp.Fingerprint != "" && fp != "" && strings.EqualFold(kp.Fingerprint, fp)
		}
	}
	return false, false
}

// savedWithoutCertLocked reports a saved device stored without a certificate fingerprint.
func (n *Node) savedWithoutCertLocked(devID string) bool {
	for _, kp := range n.cfg.KnownPeers {
		if NormalizeDeviceID(kp.DeviceID) == devID {
			return kp.Fingerprint == ""
		}
	}
	return false
}

func short(fp string) string {
	fp = strings.TrimPrefix(fp, "sha256:")
	if len(fp) > 16 {
		return fp[:16] + "…"
	}
	return fp
}
