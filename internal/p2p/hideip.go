package p2p

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// Hide-IP mode.
//
// A direct connection shows each machine's public address to the other. With hide_ip on:
//   - this machine publishes no addresses (rendezvous entry, hello, tickets) and sends no hole
//     punches toward callers;
//   - its UDP port ignores knocks from internet addresses (udpgate.go), so a viewer that
//     remembers an old address cannot connect directly;
//   - as a viewer it connects to internet hosts only through the rendezvous relay, never
//     directly and never through the host's 443 tunnel (Cloudflare passes the viewer's address
//     on to the host);
//   - LAN and overlay-VPN addresses keep working directly.
// The cost is latency and the relay's bandwidth.

func (n *Node) hideIPEnabled() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.cfg.HideIP
}

// SetHideIP turns hide-IP mode on or off and re-registers with the rendezvous server so the
// published addresses follow at once.
func (n *Node) SetHideIP(hide bool) {
	n.mu.Lock()
	n.cfg.HideIP = hide
	if hide {
		n.publicUDPAddr = ""
	}
	n.persistConfigLocked()
	ctx := n.rootCtx
	n.mu.Unlock()
	if ctx != nil {
		go n.registerWithRendezvous(ctx)
		if !hide {
			go func() { _, _ = n.RefreshSTUN(ctx) }()
		}
	}
}

func localishHostPort(addr string) bool {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return localishAddr(ip)
}

func localishOnly(addrs []string) []string {
	var out []string
	for _, a := range addrs {
		if localishHostPort(a) {
			out = append(out, a)
		}
	}
	return out
}

type knockFPKey struct{}

// withKnockFingerprint lets a dial without a pinned certificate still knock (udpgate.go) with
// a fingerprint remembered for that address.
func withKnockFingerprint(ctx context.Context, fp string) context.Context {
	if fp == "" {
		return ctx
	}
	return context.WithValue(ctx, knockFPKey{}, fp)
}

func knockFingerprintFrom(ctx context.Context) string {
	v, _ := ctx.Value(knockFPKey{}).(string)
	return v
}

// knownFingerprintForAddr returns the certificate fingerprint of a remembered device at this
// host address (QUIC address or VPN IP), or "".
func (n *Node) knownFingerprintForAddr(addr string) string {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, kp := range n.cfg.KnownPeers {
		if kp.Fingerprint == "" {
			continue
		}
		if strings.EqualFold(kp.VPNIP, host) {
			return kp.Fingerprint
		}
		if h, _, err := net.SplitHostPort(kp.QUICAddr); err == nil && strings.EqualFold(strings.Trim(h, "[]"), host) {
			return kp.Fingerprint
		}
	}
	return ""
}
