package remote

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestSendQueueDepth(t *testing.T) {
	for fps, want := range map[int]int{60: 30, 30: 15, 24: 12, 10: 12} {
		if got := sendQueueDepth(fps); got != want {
			t.Errorf("sendQueueDepth(%d) = %d, want %d", fps, got, want)
		}
	}
}

// rateKbit parses an FFmpeg rate such as "7M" or "3500k".
func rateKbit(t *testing.T, v string) int {
	t.Helper()
	switch {
	case strings.HasSuffix(v, "M"):
		f, err := strconv.ParseFloat(strings.TrimSuffix(v, "M"), 64)
		if err == nil {
			return int(f * 1000)
		}
	case strings.HasSuffix(v, "k"):
		n, err := strconv.Atoi(strings.TrimSuffix(v, "k"))
		if err == nil {
			return n
		}
	}
	t.Fatalf("cannot parse rate %q", v)
	return 0
}

// TestCandidatesKeepFullRateBuffer: every encoder that takes a rate buffer gets about a second
// of its maximum bitrate. A buffer of 150 ms (v1.3.31-v1.3.32) left the lower part of every
// keyframe unreadable, because the encoder ran out of bits partway down the picture.
func TestCandidatesKeepFullRateBuffer(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("candidate list differs on this OS")
	}
	checked := 0
	for _, codec := range []string{"h264", "hevc"} {
		for _, q := range []int{60, 82, 90, 95} {
			for _, c := range videoEncoderCandidates(codec, 60, 1920, 1080, 1920, 1080, q, true) {
				maxRate, buf := "", ""
				for i, a := range c.args {
					if i+1 >= len(c.args) {
						break
					}
					switch a {
					case "-maxrate":
						maxRate = c.args[i+1]
					case "-bufsize":
						buf = c.args[i+1]
					}
				}
				if buf == "" {
					continue
				}
				if maxRate == "" {
					t.Errorf("%s q%d %s: -bufsize %s without -maxrate", codec, q, c.name, buf)
					continue
				}
				checked++
				if b, m := rateKbit(t, buf), rateKbit(t, maxRate); b*100 < m*85 {
					t.Errorf("%s q%d %s: -bufsize %s is under 85%% of -maxrate %s", codec, q, c.name, buf, maxRate)
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no candidate with a rate buffer was checked")
	}
}

// TestNVENCUsesQualityTargetForSparseFrames: WGC sends a frame only when the screen changes, so
// NVENC above economy runs constant-quality VBR with a high peak (a lone frame after a change
// gets the bits it needs); economy keeps strict CBR for congested networks.
func TestNVENCUsesQualityTargetForSparseFrames(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("candidate list differs on this OS")
	}
	for _, codec := range []string{"h264", "hevc"} {
		for q, wantCQ := range map[int]string{65: "", 82: "26", 90: "23", 95: "20"} {
			found := false
			for _, c := range videoEncoderCandidates(codec, 60, 1920, 1080, 1920, 1080, q, true) {
				if !strings.Contains(strings.Join(c.args, " "), "_nvenc") {
					continue
				}
				found = true
				args := " " + strings.Join(c.args, " ") + " "
				if wantCQ == "" {
					if !strings.Contains(args, " -rc cbr ") || strings.Contains(args, " -cq ") {
						t.Errorf("%s q%d %s: economy must stay CBR: %s", codec, q, c.name, args)
					}
					continue
				}
				if !strings.Contains(args, " -rc vbr -cq "+wantCQ+" ") {
					t.Errorf("%s q%d %s: want VBR with -cq %s: %s", codec, q, c.name, wantCQ, args)
				}
			}
			if !found {
				t.Errorf("%s q%d: no NVENC candidate", codec, q)
			}
		}
	}
}

// Every NVENC command line must ask for zero output delay; without -delay 0 FFmpeg holds three
// encoded frames (50 ms at 60 FPS) before writing any. Linux missed it until v1.3.44.
func TestNVENCHasNoOutputDelay(t *testing.T) {
	check := func(where string, args []string) {
		s := " " + strings.Join(args, " ") + " "
		if !strings.Contains(s, " -delay 0 ") || !strings.Contains(s, " -rc-lookahead 0 ") {
			t.Errorf("%s: NVENC without -delay 0 / -rc-lookahead 0: %s", where, s)
		}
	}
	for _, codec := range []string{"h264", "hevc"} {
		check("linux "+codec, linuxNVENCArgs(codec, []string{"-rc", "cbr"}, "120"))
		for _, c := range videoEncoderCandidates(codec, 60, 1920, 1080, 1920, 1080, 82, true) {
			if strings.Contains(strings.Join(c.args, " "), "_nvenc") {
				check(c.name, c.args)
			}
		}
	}
}

// A stream on software x264 re-tries the GPU encoders ranked above it on the same capture path.
func TestGPUUpgradeCandidates(t *testing.T) {
	ordered := []encoderCandidate{
		{name: "X11 + NVENC GPU (GPU color)"}, {name: "X11 + NVENC GPU"}, {name: "X11 + VAAPI GPU"},
		{name: "x264 ZeroLatency"},
		{name: "DXGI + NVENC GPU", tier: "DXGI"},
	}
	got := gpuUpgradeCandidates(ordered, ordered[3])
	if len(got) != 3 || got[0].name != "X11 + NVENC GPU (GPU color)" || got[2].name != "X11 + VAAPI GPU" {
		t.Fatalf("linux x264: got %v", got)
	}
	win := []encoderCandidate{
		{name: "WGC + NVENC GPU", tier: "WGC"}, {name: "WGC + x264 ZeroLatency", tier: "WGC"},
		{name: "WGC + Hardware GPU (MF)", tier: "WGC"}, {name: "DXGI + NVENC GPU", tier: "DXGI"},
	}
	if got := gpuUpgradeCandidates(win, win[1]); len(got) != 1 || got[0].name != "WGC + NVENC GPU" {
		t.Fatalf("windows x264: got %v", got)
	}
	wl := encoderCandidate{name: "Wayland + x264 ZeroLatency", source: &candidateSource{name: "wayland"}}
	if got := gpuUpgradeCandidates(append(ordered, wl), wl); got != nil {
		t.Fatalf("wayland must not probe: %v", got)
	}
	m := mergeFailures([]videoFailure{{name: "a", reason: "old"}, {name: "b", reason: "keep"}}, []videoFailure{{name: "a", reason: "new"}})
	if len(m) != 2 || m[0].reason != "new" || m[1].reason != "keep" {
		t.Fatalf("merge: %v", m)
	}
}

func TestHasLibVA(t *testing.T) {
	root := t.TempDir()
	if hasLibVA(root) {
		t.Fatal("empty root has no libva")
	}
	dir := filepath.Join(root, "usr/lib/x86_64-linux-gnu")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "libva.so.2.2200.0"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasLibVA(root) {
		t.Fatal("libva in the Debian/Ubuntu directory not found")
	}
	other := t.TempDir()
	if err := os.MkdirAll(filepath.Join(other, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "etc/ld.so.cache"), []byte("..libva.so.2\x00/nix/store/x/libva.so.2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasLibVA(other) {
		t.Fatal("libva named in ld.so.cache not found")
	}
}

// The H.265 failure shown to the user names the preferred encoder's problem, not the last one tried.
func TestMainFailurePrefersDriverThenFirst(t *testing.T) {
	fails := []videoFailure{
		{name: "X11 + H.265 NVENC GPU", reason: "OpenEncodeSessionEx failed"},
		{name: "X11 + H.265 VAAPI GPU", reason: "Error parsing global options: Input/output error"},
	}
	if f, _ := mainFailure(fails); f.name != "X11 + H.265 NVENC GPU" {
		t.Fatalf("want NVENC, got %v", f)
	}
	fails = append(fails, videoFailure{name: "X11 + H.265 NVENC GPU (GPU color)", reason: "ต้องอัปเดต driver NVIDIA เป็น 610 ขึ้นไปจึงจะใช้ NVENC ได้"})
	if f, _ := mainFailure(fails); !strings.Contains(f.reason, "driver NVIDIA") {
		t.Fatalf("want driver hint, got %v", f)
	}
	if _, ok := mainFailure(nil); ok {
		t.Fatal("no failures")
	}
}
