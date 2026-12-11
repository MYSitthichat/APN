package p2p

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"relayvpn/internal/config"
)

// A device that proves another certificate but claims the ID of a saved device must not take
// over the saved entry: not its certificate, not its address, not its saved password.
func TestClaimedIDDoesNotTakeOverSavedDevice(t *testing.T) {
	n := &Node{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: &config.PeerConfig{KnownPeers: []config.KnownPeer{{
			DeviceID: "111222333", Name: "office", Fingerprint: "sha256:aaaa", QUICAddr: "203.0.113.5:443", SavedPassword: "s3cret",
		}}},
		peers: map[string]*connectedPeer{},
	}
	n.rememberPeerLocked(&connectedPeer{
		deviceID: "111222333", name: "evil", fingerprint: "sha256:bbbb", fpVerified: true,
		transport: "QUIC/UDP (TLS 1.3)", remoteAddr: "198.51.100.9:443",
	})
	got := n.cfg.KnownPeers[0]
	if got.Fingerprint != "sha256:aaaa" || got.QUICAddr != "203.0.113.5:443" || got.SavedPassword != "s3cret" || got.Name != "office" {
		t.Fatalf("saved device was taken over: %+v", got)
	}

	// The real device (same certificate) still updates its entry and keeps the password.
	n.rememberPeerLocked(&connectedPeer{
		deviceID: "111222333", name: "office-pc", fingerprint: "sha256:AAAA", fpVerified: true,
		transport: "QUIC/UDP (TLS 1.3)", remoteAddr: "203.0.113.7:443",
	})
	got = n.cfg.KnownPeers[0]
	if got.QUICAddr != "203.0.113.7:443" || got.SavedPassword != "s3cret" {
		t.Fatalf("real device not updated: %+v", got)
	}

	// An unproven certificate is never pinned, and never inherits a saved password.
	n.cfg.KnownPeers = append(n.cfg.KnownPeers, config.KnownPeer{DeviceID: "444555666", SavedPassword: "old"})
	n.rememberPeerLocked(&connectedPeer{deviceID: "444555666", fingerprint: "sha256:cccc"})
	if kp := n.cfg.KnownPeers[1]; kp.Fingerprint != "" || kp.SavedPassword != "" {
		t.Fatalf("unproven certificate pinned or password kept: %+v", kp)
	}
}

func TestIdentityConflict(t *testing.T) {
	n := &Node{vpnIP: "10.66.0.1", peers: map[string]*connectedPeer{
		"office": {id: "office", deviceID: "111222333", vpnIP: "10.66.1.2", fingerprint: "sha256:aaaa"},
	}}
	cases := []struct {
		hello peerHello
		bad   bool
	}{
		{peerHello{PeerID: "office", DeviceID: "111222333", VPNIP: "10.66.1.2", Fingerprint: "sha256:aaaa"}, false}, // reconnect
		{peerHello{PeerID: "x", DeviceID: "111 222 333", Fingerprint: "sha256:bbbb"}, true},                       // same ID, other cert
		{peerHello{PeerID: "office", DeviceID: "999888777", Fingerprint: "sha256:bbbb"}, true},
		{peerHello{PeerID: "x", DeviceID: "999888777", VPNIP: "10.66.1.2", Fingerprint: "sha256:bbbb"}, true},
		{peerHello{PeerID: "x", DeviceID: "999888777", VPNIP: "10.66.0.1", Fingerprint: "sha256:bbbb"}, true}, // our own IP
		{peerHello{PeerID: "x", DeviceID: "999888777", VPNIP: "10.66.3.3", Fingerprint: "sha256:bbbb"}, false},
	}
	for i, c := range cases {
		if err := n.identityConflict(c.hello); (err != nil) != c.bad {
			t.Errorf("case %d: err=%v, want bad=%v", i, err, c.bad)
		}
	}
}

type fpSession struct {
	MuxSession
	fp string
}

func (s fpSession) PeerFingerprint() string { return s.fp }

func TestBindHelloToTLS(t *testing.T) {
	h := peerHello{Fingerprint: "sha256:aaaa"}
	if ok, err := bindHelloToTLS(fpSession{fp: "sha256:AAAA"}, &h); !ok || err != nil {
		t.Fatalf("matching: %v %v", ok, err)
	}
	h = peerHello{Fingerprint: "sha256:aaaa"}
	if _, err := bindHelloToTLS(fpSession{fp: "sha256:bbbb"}, &h); err == nil || !strings.Contains(err.Error(), "proved") {
		t.Fatalf("mismatch accepted: %v", err)
	}
	h = peerHello{}
	if ok, _ := bindHelloToTLS(fpSession{fp: "sha256:cccc"}, &h); !ok || h.Fingerprint != "sha256:cccc" {
		t.Fatalf("empty hello fingerprint not filled: %+v", h)
	}
	h = peerHello{Fingerprint: "sha256:dddd"}
	if ok, err := bindHelloToTLS(fpSession{}, &h); ok || err != nil {
		t.Fatalf("legacy session claimed proven: %v %v", ok, err)
	}
}
