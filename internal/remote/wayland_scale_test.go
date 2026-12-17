package remote

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

// The struct must decode Mutter's logical monitor array exactly (LOGICAL_MONITOR_FORMAT in
// meta-monitor-manager.c), or GetCurrentState fails and the scale falls back to 1.
func TestLogicalMonitorMatchesMutterFormat(t *testing.T) {
	if got := dbus.SignatureOf([]dcLogicalMonitor{}).String(); got != "a(iiduba(ssss)a{sv})" {
		t.Fatalf("signature %s, Mutter sends a(iiduba(ssss)a{sv})", got)
	}
}

func TestStreamPixelScale(t *testing.T) {
	mon := func(conn string, scale float64, primary bool) dcLogicalMonitor {
		return dcLogicalMonitor{Scale: scale, Primary: primary, Monitors: []dcMonitorSpec{{Connector: conn}}}
	}
	two := []dcLogicalMonitor{mon("eDP-1", 1.5, true), mon("DP-2", 2, false)}
	cases := []struct {
		name   string
		mons   []dcLogicalMonitor
		layout uint32
		conn   string
		want   float64
	}{
		{"logical layout, recorded monitor by connector", two, mutterLayoutLogical, "DP-2", 2},
		{"logical layout, unknown connector uses primary", two, mutterLayoutLogical, "HDMI-9", 1.5},
		{"logical layout, no connector uses primary", two, mutterLayoutLogical, "", 1.5},
		{"physical layout keeps stream = logical pixels", two, mutterLayoutPhysical, "DP-2", 1},
		{"layout not reported", two, 0, "DP-2", 1},
		{"no monitors", nil, mutterLayoutLogical, "DP-2", 1},
		{"nonsense scale", []dcLogicalMonitor{mon("DP-1", 0, true)}, mutterLayoutLogical, "DP-1", 1},
		{"125%", []dcLogicalMonitor{mon("DP-1", 1.25, true)}, mutterLayoutLogical, "DP-1", 1.25},
	}
	for _, c := range cases {
		if got := streamPixelScale(c.mons, c.layout, c.conn); got != c.want {
			t.Errorf("%s: scale %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLayoutModeOf(t *testing.T) {
	if got := layoutModeOf(map[string]dbus.Variant{"layout-mode": dbus.MakeVariant(uint32(1))}); got != mutterLayoutLogical {
		t.Fatalf("layout-mode u: %d", got)
	}
	if got := layoutModeOf(map[string]dbus.Variant{"layout-mode": dbus.MakeVariant(int32(2))}); got != mutterLayoutPhysical {
		t.Fatalf("layout-mode i: %d", got)
	}
	if got := layoutModeOf(nil); got != 0 {
		t.Fatalf("missing: %d", got)
	}
}

// Mutter divides pointer positions by the scale (meta_stream_monitor_transform_position). After
// the conversion the far corner of the picture must land on the far corner of the monitor, not
// at 1/scale of it as before the fix.
func TestStreamPointerReachesWholeScreen(t *testing.T) {
	for _, c := range []struct {
		w, h  int
		scale float64
	}{{1536, 864, 1.25}, {1280, 720, 1.5}, {1097, 617, 1.75}, {960, 540, 2}, {1920, 1080, 1}} {
		lx, ly := float64(c.w-1), float64(c.h-1)
		sx, sy := streamPointer(lx, ly, c.scale)
		mx, my := sx/c.scale, sy/c.scale // what Mutter does with it
		if mx < lx-0.01 || mx > lx+0.01 || my < ly-0.01 || my > ly+0.01 {
			t.Errorf("%dx%d @%v: corner maps to %.2f,%.2f, want %.0f,%.0f", c.w, c.h, c.scale, mx, my, lx, ly)
		}
	}
	if x, y := streamPointer(10, 20, 0); x != 10 || y != 20 {
		t.Fatalf("scale 0 must mean 1: %v,%v", x, y)
	}
}

// An odd capture size (GNOME fractional scaling can give one) must be scaled to the even output
// size; before, the encoder got the odd picture and refused it.
func TestOddSourceSizeIsScaled(t *testing.T) {
	cands := videoEncoderCandidates("h264", 60, 1097, 617, 1096, 616, 82, true)
	found := false
	for _, c := range cands {
		if strings.Contains(strings.Join(c.args, " "), "1096") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no candidate scales 1097x617 to 1096x616")
	}
	// An even size needs no scaling: no candidate mentions another size.
	for _, c := range videoEncoderCandidates("h264", 60, 1920, 1080, 1920, 1080, 82, true) {
		if strings.Contains(strings.Join(c.args, " "), "scale=1920:1080") {
			t.Fatalf("%s scales an even source to its own size", c.name)
		}
	}
}

func TestSourceVerdict(t *testing.T) {
	ctx := context.Background()
	calls := 0
	dead := &candidateSource{name: "Wayland", probe: func(context.Context) error {
		calls++
		return errors.New("GNOME ไม่ส่งภาพ 1280x720 มา")
	}}
	checked := map[*candidateSource]bool{}
	f, isDead := sourceVerdict(ctx, dead, checked)
	if !isDead || !strings.Contains(f.reason, "GNOME ไม่ส่งภาพ") || !f.capture {
		t.Fatalf("dead source: %+v dead=%v", f, isDead)
	}
	if _, again := sourceVerdict(ctx, dead, checked); again || calls != 1 {
		t.Fatalf("probe must run once per stream: calls=%d again=%v", calls, again)
	}

	alive := &candidateSource{name: "Wayland", probe: func(context.Context) error { return nil }}
	if _, isDead := sourceVerdict(ctx, alive, map[*candidateSource]bool{}); isDead {
		t.Fatal("a source that delivers frames is not dead (the encoder was slow)")
	}
	if _, isDead := sourceVerdict(ctx, &candidateSource{name: "x"}, map[*candidateSource]bool{}); isDead {
		t.Fatal("a source without probe is never dead")
	}
	if _, isDead := sourceVerdict(ctx, nil, map[*candidateSource]bool{}); isDead {
		t.Fatal("x11grab candidates have no source")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, isDead := sourceVerdict(cctx, dead, map[*candidateSource]bool{}); isDead {
		t.Fatal("a closed session is not a dead source")
	}
}
