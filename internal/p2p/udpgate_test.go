package p2p

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestKnockProvesFingerprint(t *testing.T) {
	fp := "sha256:" + "ab12"
	now := time.Now()
	k := knockPacket(fp)
	if len(k) != knockBytes || k[0] != 0 {
		t.Fatalf("knock shape %d %x", len(k), k[0])
	}
	if !validKnock(fp, k, now) {
		t.Fatal("a fresh knock for the right fingerprint must be valid")
	}
	if !validKnock("SHA256:AB12", k, now) {
		t.Fatal("fingerprint case must not matter")
	}
	if validKnock("sha256:other", k, now) {
		t.Fatal("a knock for another certificate must be invalid")
	}
	if validKnock(fp, k, now.Add(10*time.Minute)) {
		t.Fatal("an old knock must be invalid")
	}
	if validKnock(fp, punchPacket(), now) {
		t.Fatal("hole-punch noise must not pass as a knock")
	}
}

func TestUDPGateSilentToStrangers(t *testing.T) {
	fp := "sha256:hostcert"
	hide := false
	g := newUDPGate(nil, fp, func() bool { return hide })
	g.open = false
	now := time.Now()
	g.now = func() time.Time { return now }
	stranger := netip.MustParseAddr("203.0.113.7")
	viewer := netip.MustParseAddr("198.51.100.9")

	for _, local := range []string{"127.0.0.1", "192.168.1.20", "10.99.0.3", "100.80.1.1", "26.1.2.3", "fd00::1", "fe80::1"} {
		if !g.permitted(netip.MustParseAddr(local), now) {
			t.Errorf("%s must be allowed (LAN/overlay)", local)
		}
	}
	if g.permitted(stranger, now) {
		t.Fatal("an unknown internet address must be dropped")
	}

	k := knockPacket(fp)
	if !g.acceptKnock(viewer, k, now) {
		t.Fatal("a valid knock must be accepted")
	}
	g.allow(viewer, now)
	if !g.permitted(viewer, now) {
		t.Fatal("a knocked address must be allowed")
	}
	if g.permitted(viewer, now.Add(gateAllowTTL+time.Second)) {
		t.Fatal("the allowance must expire")
	}
	if g.acceptKnock(stranger, k, now) {
		t.Fatal("a replayed knock must be refused")
	}
	if g.acceptKnock(stranger, knockPacket("sha256:wrong"), now) {
		t.Fatal("a knock for another certificate must be refused")
	}

	hide = true
	if g.acceptKnock(netip.MustParseAddr("192.0.2.44"), knockPacket(fp), now) {
		t.Fatal("hide-IP mode must ignore knocks from internet addresses")
	}
	if !g.acceptKnock(netip.MustParseAddr("192.168.5.5"), knockPacket(fp), now) {
		t.Fatal("hide-IP mode still accepts LAN knocks")
	}
}

// TestUDPGateOverSockets runs the gate on real sockets: knocks are swallowed, packets from an
// address we sent to pass, and the knock allowance lets the next packet through.
func TestUDPGateOverSockets(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	g := newUDPGate(srv, "sha256:x", nil)
	g.open = false
	cli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_, _ = cli.WriteTo(knockPacket("sha256:x"), srv.LocalAddr())
	_, _ = cli.WriteTo([]byte{0x40, 1, 2, 3}, srv.LocalAddr())
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, from, err := g.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 || from.String() != cli.LocalAddr().String() {
		t.Fatalf("got %d bytes from %v; the knock must be swallowed and the data passed", n, from)
	}
}
