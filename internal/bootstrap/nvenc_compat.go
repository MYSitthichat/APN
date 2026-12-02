package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NVENC needs an NVIDIA driver at least as new as the NVENC SDK FFmpeg was built with. The main
// Linux build (FFmpeg 9.0, SDK 13.x) needs driver 610, so machines on 570 or 595 fell back to
// x264 on the CPU and had no H.265 at all. For those, APN downloads an older pinned FFmpeg that
// is used for the NVENC encoders only. The minimum drivers below were read from each binary
// (the string FFmpeg prints in "minimum required Nvidia driver for nvenc is ...").
// Update together with FFmpegLinuxAMD64 / these pins, and test on real machines.
var (
	MainFFmpegLinuxMinNVIDIADriver = "610.00"

	NVENCCompatBuilds = []NVENCCompatBuild{
		{
			Name:      "8.1",
			MinDriver: "570.0",
			Pin: pinnedDownload{
				URL:    "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/autobuild-2026-10-31-12-59/ffmpeg-n8.1.3-27-g8dca1586f4-linux64-gpl-8.1.tar.xz",
				SHA256: "41e9c565594c390622cf968d82fa4135d9e9a11d06c1515644288cbc844e3380",
			},
		},
		{
			Name:      "7.1",
			MinDriver: "470.57.02",
			Pin: pinnedDownload{
				URL:    "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/autobuild-2026-07-31-14-10/ffmpeg-n7.1.5-12-g1fdbca85aa-linux64-gpl-7.1.tar.xz",
				SHA256: "c1e6caf48923dd8e6bc5e54d51ba70c321175b8162ae9c414c392990e72f0e79",
			},
		},
	}
)

// nvencCompatRetry is how long after a failed download the next session tries again.
const nvencCompatRetry = 30 * time.Minute

// The download is continued up to nvencCompatAttempts times, nvencCompatPause apart, within
// nvencCompatMaxTime: about 150 MB from GitHub can take a long time on a slow link.
var (
	nvencCompatAttempts = 20
	nvencCompatPause    = 20 * time.Second
	nvencCompatMaxTime  = 3 * time.Hour
)

// NVENCCompatProgress returns the bytes downloaded so far and the full size (0 if unknown)
// while the compat FFmpeg downloads.
func NVENCCompatProgress() (done, total int64) {
	nvencCompatMu.Lock()
	m := nvencCompatMgr
	running := nvencCompatState == "running"
	nvencCompatMu.Unlock()
	if m == nil || !running {
		return 0, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.totalBytes < 0 {
		return m.dlBytes, 0
	}
	return m.dlBytes, m.totalBytes
}

// NVENCCompatBuild is an FFmpeg build for NVIDIA drivers older than the main build needs.
type NVENCCompatBuild struct {
	Name      string // FFmpeg branch, also the install folder suffix
	MinDriver string // oldest NVIDIA driver its NVENC works with
	Pin       pinnedDownload
}

var (
	nvencCompatMu     sync.Mutex
	nvencCompatState  string // "", "running", "done", "failed: ..."
	nvencCompatFailAt time.Time
	nvencCompatMgr    *Manager // the running download, for its progress
	driverReadRoot    = "/"    // tests point this at a fake root
)

// NVENCCompatState describes the compat FFmpeg download for the stats panel: "" (not needed or
// not started), "running", "done" or "failed: <reason>".
func NVENCCompatState() string {
	nvencCompatMu.Lock()
	defer nvencCompatMu.Unlock()
	return nvencCompatState
}

// Matches both "Kernel Module  570.133.07" and "Open Kernel Module for x86_64  595.44".
var nvidiaVersionRe = regexp.MustCompile(`NVRM version:.*?\s([0-9]{3,}(?:\.[0-9]+)+)\s`)

// NVIDIADriverVersion returns the loaded NVIDIA kernel driver version on Linux ("570.133.07"),
// or "" when there is none.
func NVIDIADriverVersion() string {
	return nvidiaDriverVersionAt(driverReadRoot)
}

func nvidiaDriverVersionAt(root string) string {
	if data, err := os.ReadFile(filepath.Join(root, "proc/driver/nvidia/version")); err == nil {
		if m := nvidiaVersionRe.FindStringSubmatch(string(data)); len(m) == 2 {
			return m[1]
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, "sys/module/nvidia/version")); err == nil {
		v := strings.TrimSpace(string(data))
		if _, ok := parseDriverVersion(v); ok {
			return v
		}
	}
	return ""
}

// parseDriverVersion splits "570.133.07" into numbers.
func parseDriverVersion(v string) ([]int, bool) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, len(out) > 0
}

// driverAtLeast reports whether driver version have >= want (missing parts count as 0).
func driverAtLeast(have, want string) bool {
	h, ok1 := parseDriverVersion(have)
	w, ok2 := parseDriverVersion(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < len(h) || i < len(w); i++ {
		var a, b int
		if i < len(h) {
			a = h[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// nvencCompatFor picks the newest compat build that works with the driver, or nil when the main
// build works with it (or no build does, or the version is unknown).
func nvencCompatFor(driver string) *NVENCCompatBuild {
	if driver == "" || driverAtLeast(driver, MainFFmpegLinuxMinNVIDIADriver) {
		return nil
	}
	for i := range NVENCCompatBuilds {
		if driverAtLeast(driver, NVENCCompatBuilds[i].MinDriver) {
			return &NVENCCompatBuilds[i]
		}
	}
	return nil
}

// NVENCCompatAvailable reports a Linux NVIDIA driver too old for the main FFmpeg for which a
// compat build exists, i.e. NVENC works once NVENCFFmpeg has it.
func NVENCCompatAvailable() bool {
	return runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && nvencCompatFor(NVIDIADriverVersion()) != nil
}

func nvencCompatPath(b *NVENCCompatBuild) string {
	return filepath.Join(BinDir(), "ffmpeg-nvenc-"+b.Name, "ffmpeg")
}

// NVENCFFmpeg returns the FFmpeg to run NVENC encoders with when the installed NVIDIA driver is
// too old for the main build: the compat build's path once it is installed, else "" (use the
// main FFmpeg). The first call on such a machine starts downloading the compat build.
func NVENCFFmpeg() string {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return ""
	}
	b := nvencCompatFor(NVIDIADriverVersion())
	if b == nil {
		return ""
	}
	p := nvencCompatPath(b)
	if info, err := os.Stat(p); err == nil && info.Mode()&0o111 != 0 {
		return p
	}
	requestNVENCCompat(b)
	return ""
}

func requestNVENCCompat(b *NVENCCompatBuild) {
	nvencCompatMu.Lock()
	// A failed download (network down at boot) is tried again after nvencCompatRetry.
	if nvencCompatState == "running" || nvencCompatState == "done" ||
		(strings.HasPrefix(nvencCompatState, "failed") && time.Since(nvencCompatFailAt) < nvencCompatRetry) {
		nvencCompatMu.Unlock()
		return
	}
	nvencCompatState = "running"
	nvencCompatMu.Unlock()

	go func() {
		logger := slog.Default()
		ctx, cancel := context.WithTimeout(context.Background(), nvencCompatMaxTime)
		defer cancel()
		dest := nvencCompatPath(b)
		mgr := NewManager(logger)
		nvencCompatMu.Lock()
		nvencCompatMgr = mgr
		nvencCompatMu.Unlock()
		err := os.MkdirAll(filepath.Dir(dest), 0o755)
		// A slow or interrupted download continues where it stopped (downloadResumable), so it
		// is tried again a few times before giving up until nvencCompatRetry.
		for attempt := 1; err == nil; attempt++ {
			err = mgr.downloadAndExtractLinuxFFmpeg(ctx, b.Pin, dest, "กำลังดาวน์โหลด FFmpeg "+b.Name+" สำหรับ driver NVIDIA รุ่นเก่า...")
			if err == nil || attempt >= nvencCompatAttempts || ctx.Err() != nil || errors.Is(err, errHashMismatch) {
				break
			}
			logger.Info("ffmpeg for older NVIDIA drivers: download interrupted, continuing", "attempt", attempt, "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(nvencCompatPause):
			}
			err = nil
		}
		nvencCompatMu.Lock()
		if err != nil {
			nvencCompatState = "failed: " + err.Error()
			nvencCompatFailAt = time.Now()
		} else {
			nvencCompatState = "done"
		}
		nvencCompatMu.Unlock()
		if err != nil {
			logger.Warn("ffmpeg for older NVIDIA drivers failed to install", "build", b.Name, "err", err)
			return
		}
		logger.Info("ffmpeg for older NVIDIA drivers installed", "build", b.Name, "driver", NVIDIADriverVersion(), "path", dest)
		ffmpegUpdatedMu.Do(func() { close(ffmpegUpdatedCh) })
	}()
}
