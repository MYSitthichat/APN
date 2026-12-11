package p2p

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"relayvpn/internal/config"
	"relayvpn/internal/remote"
)

func testLogNode() *Node {
	return &Node{cfg: &config.PeerConfig{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func kinds(n *Node) []string {
	var out []string
	for _, e := range n.SecurityEvents(0) {
		out = append(out, e.Kind)
	}
	return out
}

// Screen streams that follow each other within the grace period are one use: one start entry,
// and one end entry once nothing is open for the grace period.
func TestActivityCoalescesStreams(t *testing.T) {
	old := activityGrace
	activityGrace = 80 * time.Millisecond
	defer func() { activityGrace = old }()
	n := testLogNode()
	p := &connectedPeer{deviceID: "123456789", name: "viewer"}

	n.activityStart(p, secEventScreen, "control")
	n.activityEnd(p, secEventScreen)
	time.Sleep(20 * time.Millisecond)
	n.activityStart(p, secEventScreen, "control") // reconnect: same use
	n.activityStart(p, secEventScreen, "control") // a second stream at once
	n.activityEnd(p, secEventScreen)
	n.activityEnd(p, secEventScreen)
	time.Sleep(200 * time.Millisecond)

	got := kinds(n) // newest first
	if len(got) != 2 || got[0] != secEventSessionEnd || got[1] != secEventScreen {
		t.Fatalf("events %v", got)
	}
	if d := n.SecurityEvents(1)[0].Detail; d != "screen:control" {
		t.Fatalf("end detail %q", d)
	}

	// After the grace period a new use is a new entry.
	n.activityStart(p, secEventScreen, "view")
	if got := kinds(n); len(got) != 3 || got[0] != secEventScreen {
		t.Fatalf("second use %v", got)
	}
}

func TestActivityLogSwitch(t *testing.T) {
	n := testLogNode()
	p := &connectedPeer{deviceID: "123456789"}
	n.recordSecurityEvent(SecurityEvent{Kind: secEventIncoming, DeviceID: p.deviceID})
	n.fileActivity(p)(remote.FileOp{Action: "download", Path: "/etc/passwd", Bytes: 10})
	if got := kinds(n); len(got) != 2 || got[0] != secEventFile {
		t.Fatalf("with log on %v", got)
	}
	n.SetActivityLog(false)
	if got := kinds(n); len(got) != 1 || got[0] != secEventIncoming {
		t.Fatalf("switching off kept activity: %v", got)
	}
	n.fileActivity(p)(remote.FileOp{Action: "delete", Path: "/tmp/x"})
	n.activityStart(p, secEventTerminal, "")
	if got := kinds(n); len(got) != 1 {
		t.Fatalf("logged while off: %v", got)
	}
}

func TestPruneOld(t *testing.T) {
	now := time.Now().UTC()
	ev := []SecurityEvent{
		{Time: now.Add(-31 * 24 * time.Hour), Kind: "old"},
		{Time: now.Add(-29 * 24 * time.Hour), Kind: "keep1"},
		{Time: now, Kind: "keep2"},
	}
	got := pruneOld(ev, now)
	if len(got) != 2 || got[0].Kind != "keep1" {
		t.Fatalf("pruned %v", got)
	}
	many := make([]SecurityEvent, maxSecurityEvents+5)
	for i := range many {
		many[i].Time = now
	}
	if len(pruneOld(many, now)) != maxSecurityEvents {
		t.Fatal("not capped")
	}
}
