package p2p

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Silent UDP port.
//
// A QUIC listener answers anyone who sends it an Initial packet, so an internet-wide scan finds
// every APN host. The gate below sits between the UDP socket and QUIC and drops, without any
// answer, every packet from an internet address that has not earned it:
//
//   - addresses this machine sent to recently (its own dials, STUN, hole punches toward a caller
//     the rendezvous server announced, replies to an existing connection);
//   - addresses that sent a valid knock: a 33-byte datagram that proves the sender knows this
//     machine's certificate fingerprint (from the rendezvous lookup, a LAN beacon or an earlier
//     connection). It reads as random bytes, like the hole-punch packets;
//   - LAN, loopback and overlay-VPN addresses (Radmin, Hamachi, Tailscale), where users type IPs.
//
// To a scanner the port looks closed. APN_QUIC_OPEN=1 turns the gate off.
//
// In hide-IP mode knocks from internet addresses are ignored too, so a viewer who remembers an
// old address of this machine cannot reach it directly.

const (
	knockBytes     = 33 // 0x00 | nonce (16) | mac (16)
	knockWindow    = 2  // minutes either side of now a knock stays valid
	gateAllowTTL   = 2 * time.Minute
	gateMaxEntries = 4096
	quicOpenEnv    = "APN_QUIC_OPEN"
)

// knockMAC is the 16-byte proof for nonce in minute m, keyed by the host's fingerprint.
func knockMAC(fingerprint string, nonce []byte, m int64) []byte {
	h := hmac.New(sha256.New, []byte("APN-KNOCK-v1\n"+strings.ToLower(fingerprint)))
	h.Write(nonce)
	var mb [8]byte
	binary.BigEndian.PutUint64(mb[:], uint64(m))
	h.Write(mb[:])
	return h.Sum(nil)[:16]
}

// knockPacket builds a knock for the host with this certificate fingerprint. Without a
// fingerprint it returns a plain random hole-punch packet of the same size.
func knockPacket(fingerprint string) []byte {
	b := make([]byte, knockBytes)
	_, _ = rand.Read(b)
	b[0] = 0
	if fingerprint != "" {
		copy(b[17:], knockMAC(fingerprint, b[1:17], time.Now().Unix()/60))
	}
	return b
}

func validKnock(fingerprint string, b []byte, now time.Time) bool {
	if len(b) != knockBytes || b[0] != 0 || fingerprint == "" {
		return false
	}
	m := now.Unix() / 60
	for d := int64(-knockWindow); d <= knockWindow; d++ {
		if hmac.Equal(b[17:], knockMAC(fingerprint, b[1:17], m+d)) {
			return true
		}
	}
	return false
}

// localishAddr reports addresses that are not reachable from the open internet: loopback,
// private and link-local ranges, and the overlay VPN ranges users type by hand.
func localishAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		switch {
		case b[0] == 100 && b[1] >= 64 && b[1] <= 127: // CGNAT / Tailscale / NetBird
			return true
		case b[0] == 25 || b[0] == 26: // Hamachi / Radmin VPN
			return true
		}
	}
	return false
}

// udpGate wraps the QUIC socket. It is a plain net.PacketConn, so quic-go reads one packet at a
// time through ReadFrom (no batch reads that would bypass the filter).
type udpGate struct {
	conn        *net.UDPConn
	fingerprint string
	open        bool
	hideIP      func() bool
	now         func() time.Time

	mu      sync.Mutex
	allowed map[netip.Addr]time.Time // address -> allowed until
	nonces  map[[16]byte]time.Time   // knocks already used, against replays from elsewhere
	dropped uint64
}

func newUDPGate(conn *net.UDPConn, fingerprint string, hideIP func() bool) *udpGate {
	return &udpGate{
		conn:        conn,
		fingerprint: fingerprint,
		open:        os.Getenv(quicOpenEnv) == "1",
		hideIP:      hideIP,
		now:         time.Now,
		allowed:     make(map[netip.Addr]time.Time),
		nonces:      make(map[[16]byte]time.Time),
	}
}

func (g *udpGate) allow(ip netip.Addr, now time.Time) {
	until := now.Add(gateAllowTTL)
	g.mu.Lock()
	if cur, ok := g.allowed[ip]; !ok || cur.Before(until.Add(-5*time.Second)) {
		if len(g.allowed) >= gateMaxEntries {
			g.pruneLocked(now)
		}
		g.allowed[ip] = until
	}
	g.mu.Unlock()
}

func (g *udpGate) pruneLocked(now time.Time) {
	for ip, until := range g.allowed {
		if now.After(until) {
			delete(g.allowed, ip)
		}
	}
	for n, until := range g.nonces {
		if now.After(until) {
			delete(g.nonces, n)
		}
	}
	// Still full (a flood of distinct addresses we sent to): drop the oldest half by expiry.
	if len(g.allowed) >= gateMaxEntries {
		i := 0
		for ip := range g.allowed {
			if i%2 == 0 {
				delete(g.allowed, ip)
			}
			i++
		}
	}
}

func (g *udpGate) permitted(ip netip.Addr, now time.Time) bool {
	if g.open || localishAddr(ip) {
		return true
	}
	g.mu.Lock()
	until, ok := g.allowed[ip]
	g.mu.Unlock()
	return ok && now.Before(until)
}

// acceptKnock checks a knock from ip and remembers its nonce.
func (g *udpGate) acceptKnock(ip netip.Addr, b []byte, now time.Time) bool {
	if g.hideIP != nil && g.hideIP() && !localishAddr(ip) {
		return false
	}
	if !validKnock(g.fingerprint, b, now) {
		return false
	}
	var nonce [16]byte
	copy(nonce[:], b[1:17])
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, used := g.nonces[nonce]; used {
		return false
	}
	if len(g.nonces) >= gateMaxEntries {
		g.pruneLocked(now)
	}
	g.nonces[nonce] = now.Add(time.Duration(2*knockWindow+1) * time.Minute)
	return true
}

func (g *udpGate) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, ap, err := g.conn.ReadFromUDPAddrPort(b)
		if err != nil {
			return n, nil, err
		}
		ip := ap.Addr().Unmap()
		now := g.now()
		if n == knockBytes && b[0] == 0 {
			if !g.open && !localishAddr(ip) && g.acceptKnock(ip, b[:n], now) {
				g.allow(ip, now)
			}
			continue // knocks and punch noise are never passed on (STUN answers start with 0x01)
		}
		if g.permitted(ip, now) {
			return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, ap.Port())), nil
		}
		g.mu.Lock()
		g.dropped++
		g.mu.Unlock()
	}
}

func (g *udpGate) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ua.IP); ok {
			ip = ip.Unmap()
			if !localishAddr(ip) {
				g.allow(ip, g.now())
			}
		}
	}
	return g.conn.WriteTo(b, addr)
}

func (g *udpGate) Close() error                       { return g.conn.Close() }
func (g *udpGate) LocalAddr() net.Addr                { return g.conn.LocalAddr() }
func (g *udpGate) SetDeadline(t time.Time) error      { return g.conn.SetDeadline(t) }
func (g *udpGate) SetReadDeadline(t time.Time) error  { return g.conn.SetReadDeadline(t) }
func (g *udpGate) SetWriteDeadline(t time.Time) error { return g.conn.SetWriteDeadline(t) }
func (g *udpGate) SetReadBuffer(n int) error          { return g.conn.SetReadBuffer(n) }
func (g *udpGate) SetWriteBuffer(n int) error         { return g.conn.SetWriteBuffer(n) }

// SyscallConn lets quic-go set the don't-fragment bit (path MTU discovery) on the real socket.
func (g *udpGate) SyscallConn() (syscall.RawConn, error) { return g.conn.SyscallConn() }

// Dropped is how many packets from unknown internet addresses were dropped.
func (g *udpGate) Dropped() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dropped
}
