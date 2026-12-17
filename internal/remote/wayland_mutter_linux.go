//go:build linux

package remote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"io"
	"math"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"relayvpn/internal/bootstrap"
)

// requestWaylandCaptureTools starts the background install of GStreamer's PipeWire source.
func requestWaylandCaptureTools() {
	bootstrap.EnsureWaylandCaptureTools(context.Background(), nil)
}

// GNOME on Wayland: capture and input through Mutter's own remote-desktop D-Bus API.
//
// x11grab and XTest only reach Xwayland, which on a Wayland session is an empty root window: the
// picture is black and the mouse cannot reach native Wayland windows. Mutter offers the same API
// that GNOME's built-in Remote Desktop uses (org.gnome.Mutter.RemoteDesktop + ScreenCast). It needs
// no confirmation on the remote screen, so unattended access keeps working. GNOME marks it private,
// so other desktops (KDE, wlroots) fall back to the X11 path.
//
// The D-Bus calls have to come from the desktop user's session, so APN (often the root service)
// starts itself as "apn wayland-cast" under that user. The helper owns one remote-desktop session
// with a linked screen-cast stream of the primary monitor, reports the PipeWire node, and applies
// input events it reads as JSON lines on stdin. Video comes from that node through
// gst-launch-1.0 (pipewiresrc), started per FFmpeg launch with the same user rights, and reaches
// FFmpeg as raw BGRx frames on its stdin: the same pixel format x11grab delivers, so every
// existing encoder candidate works unchanged.

const (
	mutterRDName = "org.gnome.Mutter.RemoteDesktop"
	mutterRDPath = "/org/gnome/Mutter/RemoteDesktop"
	mutterSCName = "org.gnome.Mutter.ScreenCast"
	mutterSCPath = "/org/gnome/Mutter/ScreenCast"

	mutterRDSession = "org.gnome.Mutter.RemoteDesktop.Session"
	mutterSCSession = "org.gnome.Mutter.ScreenCast.Session"
	mutterSCStream  = "org.gnome.Mutter.ScreenCast.Stream"

	// evdev codes (linux/input-event-codes.h)
	evBtnLeft      = 0x110
	evBtnRight     = 0x111
	evBtnMiddle    = 0x112
	evKeySpace     = 57
	evKeyLeftShift = 42
	evKeyMeta      = 125

	waylandHelperStartTimeout = 8 * time.Second
	waylandRetryAfterFailure  = 20 * time.Second
	// waylandIdleStop ends the Mutter session this long after the last video or input. While it
	// runs, GNOME shows its remote-desktop indicator in the top bar.
	waylandIdleStop = 45 * time.Second
	// waylandRelockAfter: a screen APN unlocked for a viewer is locked again this long after the
	// last video and input.
	waylandRelockAfter = 10 * time.Second

	// Size of the virtual monitor Mutter creates on a machine with no monitor.
	virtualMonitorW = 1920
	virtualMonitorH = 1080
)

// waylandReady is the helper's first line on stdout.
type waylandReady struct {
	Node   uint32 `json:"node"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
	// Scale: stream pixels per logical pixel (GNOME display scaling); 0 from an older helper.
	Scale float64 `json:"scale,omitempty"`
	// Virtual: the machine has no monitor and Mutter made a virtual one for this session.
	Virtual bool   `json:"virtual,omitempty"`
	Error   string `json:"error,omitempty"`
}

// waylandInputMsg is one input event from APN to the helper.
type waylandInputMsg struct {
	T    string  `json:"t"` // move, button, axis, key, keysym, clip
	X    float64 `json:"x,omitempty"`
	Y    float64 `json:"y,omitempty"`
	Code uint32  `json:"c,omitempty"`
	Down bool    `json:"d,omitempty"`
	N    int32   `json:"n,omitempty"`
	// Clip ("clip"): what to put on the clipboard, by MIME type.
	Clip map[string][]byte `json:"clip,omitempty"`
}

// ---- helper process (runs as the desktop user) ----

type mutterSession struct {
	conn       *dbus.Conn
	rd         dbus.BusObject
	stream     dbus.ObjectPath
	node       uint32
	w, h       int
	scale      float64 // stream pixels per logical pixel (wayland_scale.go)
	virtual    bool
	closedSigs chan *dbus.Signal

	// The clipboard through Mutter's remote-desktop session, as GNOME's own Remote Desktop
	// does it: the session offers MIME types and Mutter asks for the data when an app pastes.
	// Unlike wl-copy this needs no focus and offers several types at once.
	clipMu    sync.Mutex
	clipOn    bool
	clipOffer map[string][]byte
}

func startMutterSession(conn *dbus.Conn) (*mutterSession, error) {
	var rdPath dbus.ObjectPath
	if err := conn.Object(mutterRDName, mutterRDPath).Call("org.gnome.Mutter.RemoteDesktop.CreateSession", 0).Store(&rdPath); err != nil {
		return nil, fmt.Errorf("Mutter RemoteDesktop.CreateSession: %w", err)
	}
	rd := conn.Object(mutterRDName, rdPath)
	idv, err := rd.GetProperty(mutterRDSession + ".SessionId")
	if err != nil {
		return nil, fmt.Errorf("Mutter remote desktop SessionId: %w", err)
	}
	sessionID, _ := idv.Value().(string)

	var scPath dbus.ObjectPath
	if err := conn.Object(mutterSCName, mutterSCPath).Call("org.gnome.Mutter.ScreenCast.CreateSession", 0,
		map[string]dbus.Variant{"remote-desktop-session-id": dbus.MakeVariant(sessionID)}).Store(&scPath); err != nil {
		return nil, fmt.Errorf("Mutter ScreenCast.CreateSession: %w", err)
	}
	// "" = the primary monitor; cursor-mode 1 = cursor drawn into the picture.
	var streamPath dbus.ObjectPath
	virtual := false
	if err := conn.Object(mutterSCName, scPath).Call(mutterSCSession+".RecordMonitor", 0, "",
		map[string]dbus.Variant{"cursor-mode": dbus.MakeVariant(uint32(1))}).Store(&streamPath); err != nil {
		// No monitor at all (a machine without a screen): ask Mutter for a virtual monitor. It
		// takes the size the reader asks for (virtualMonitorW x virtualMonitorH, see
		// startPipeWireReader) and is the desktop while the session lasts. Only then: on a
		// machine with a monitor another RecordMonitor error must not add a phantom display.
		if linuxMonitorConnected("/") {
			return nil, fmt.Errorf("Mutter ScreenCast.RecordMonitor: %w", err)
		}
		if verr := conn.Object(mutterSCName, scPath).Call(mutterSCSession+".RecordVirtual", 0,
			map[string]dbus.Variant{"cursor-mode": dbus.MakeVariant(uint32(1))}).Store(&streamPath); verr != nil {
			return nil, fmt.Errorf("Mutter ScreenCast.RecordMonitor: %w; RecordVirtual: %v", err, verr)
		}
		virtual = true
	}

	// Mutter sends PipeWireStreamAdded during Start, so listen first. A linked screen-cast session
	// is started through the remote-desktop session (Mutter refuses ScreenCast.Session.Start).
	sigs := make(chan *dbus.Signal, 16)
	conn.Signal(sigs)
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(streamPath), dbus.WithMatchInterface(mutterSCStream),
		dbus.WithMatchMember("PipeWireStreamAdded")); err != nil {
		return nil, err
	}
	_ = conn.AddMatchSignal(dbus.WithMatchObjectPath(rdPath), dbus.WithMatchInterface(mutterRDSession), dbus.WithMatchMember("Closed"))
	_ = conn.AddMatchSignal(dbus.WithMatchObjectPath(rdPath), dbus.WithMatchInterface(mutterRDSession), dbus.WithMatchMember("SelectionTransfer"))
	if err := rd.Call(mutterRDSession+".Start", 0).Err; err != nil {
		return nil, fmt.Errorf("Mutter RemoteDesktop.Session.Start: %w", err)
	}
	s := &mutterSession{conn: conn, rd: rd, stream: streamPath, virtual: virtual, closedSigs: sigs}
	deadline := time.After(6 * time.Second)
	for s.node == 0 {
		select {
		case sig := <-sigs:
			if sig.Name == mutterSCStream+".PipeWireStreamAdded" && sig.Path == streamPath && len(sig.Body) > 0 {
				if n, ok := sig.Body[0].(uint32); ok {
					s.node = n
				}
			}
		case <-deadline:
			_ = rd.Call(mutterRDSession+".Stop", 0).Err
			return nil, errors.New("Mutter did not announce the PipeWire stream within 6 s")
		}
	}
	var output string
	s.w, s.h, output = mutterStreamSize(conn.Object(mutterSCName, streamPath))
	s.scale = 1
	if virtual {
		if s.w <= 0 || s.h <= 0 {
			// A virtual monitor gets its size from the reader's format; this is the size APN asks for.
			s.w, s.h = virtualMonitorW, virtualMonitorH
		}
	} else {
		s.scale = mutterPixelScale(conn, output)
	}
	s.primeInputDevices()
	return s, nil
}

// mutterStreamSize reads the stream's "size" parameter (logical pixels of the recorded monitor)
// and "output-name" (its connector, e.g. "DP-1").
func mutterStreamSize(obj dbus.BusObject) (int, int, string) {
	v, err := obj.GetProperty(mutterSCStream + ".Parameters")
	if err != nil {
		return 0, 0, ""
	}
	params, ok := v.Value().(map[string]dbus.Variant)
	if !ok {
		return 0, 0, ""
	}
	output := ""
	if o, ok := params["output-name"]; ok {
		output, _ = o.Value().(string)
	}
	size, ok := params["size"]
	if !ok {
		return 0, 0, output
	}
	if pair, ok := size.Value().([]interface{}); ok && len(pair) == 2 {
		w, _ := pair[0].(int32)
		h, _ := pair[1].(int32)
		return int(w), int(h), output
	}
	return 0, 0, output
}

// mutterPixelScale asks Mutter's DisplayConfig how many stream pixels one logical pixel of the
// recorded monitor is (see wayland_scale.go). 1 when it cannot tell.
func mutterPixelScale(conn *dbus.Conn, connector string) float64 {
	var (
		serial   uint32
		monitors interface{} // not needed; untyped so a format change there cannot break the call
		logical  []dcLogicalMonitor
		props    map[string]dbus.Variant
	)
	call := conn.Object("org.gnome.Mutter.DisplayConfig", "/org/gnome/Mutter/DisplayConfig").
		Call("org.gnome.Mutter.DisplayConfig.GetCurrentState", 0)
	if err := call.Store(&serial, &monitors, &logical, &props); err != nil {
		fmt.Fprintln(os.Stderr, "DisplayConfig.GetCurrentState:", err)
		return 1
	}
	return streamPixelScale(logical, layoutModeOf(props), connector)
}

// primeInputDevices makes Mutter create its virtual pointer and keyboard now. Mutter creates each
// device on its first event and drops that event: in tests the first pointer move and the first
// key of a session did nothing. A 1-pixel move and back, and a Shift tap, are harmless.
func (s *mutterSession) primeInputDevices() {
	call := func(method string, args ...interface{}) {
		_ = s.rd.Call(mutterRDSession+"."+method, 0, args...).Err
	}
	call("NotifyPointerMotionRelative", 1.0, 0.0)
	call("NotifyPointerMotionRelative", -1.0, 0.0)
	call("NotifyKeyboardKeycode", uint32(evKeyLeftShift), true)
	call("NotifyKeyboardKeycode", uint32(evKeyLeftShift), false)
	time.Sleep(150 * time.Millisecond)
}

func (s *mutterSession) apply(m waylandInputMsg) error {
	call := func(method string, args ...interface{}) error {
		return s.rd.Call(mutterRDSession+"."+method, 0, args...).Err
	}
	switch m.T {
	case "move":
		// APN sends logical pixels; with display scaling Mutter reads stream pixels.
		x, y := streamPointer(m.X, m.Y, s.scale)
		return call("NotifyPointerMotionAbsolute", string(s.stream), x, y)
	case "button":
		return call("NotifyPointerButton", int32(m.Code), m.Down)
	case "axis":
		return call("NotifyPointerAxisDiscrete", m.Code, m.N)
	case "key":
		return call("NotifyKeyboardKeycode", m.Code, m.Down)
	case "keysym":
		return call("NotifyKeyboardKeysym", m.Code, m.Down)
	case "clip":
		return s.setSelection(m.Clip)
	}
	return nil
}

// setSelection makes the session own the clipboard with these MIME types (EnableClipboard first,
// once per session).
func (s *mutterSession) setSelection(offer map[string][]byte) error {
	if len(offer) == 0 {
		return nil
	}
	mimes := make([]string, 0, len(offer))
	for m := range offer {
		mimes = append(mimes, m)
	}
	sort.Strings(mimes)
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	if !s.clipOn {
		if err := s.rd.Call(mutterRDSession+".EnableClipboard", 0, map[string]dbus.Variant{}).Err; err != nil {
			return fmt.Errorf("Mutter EnableClipboard: %w", err)
		}
		s.clipOn = true
	}
	s.clipOffer = offer
	if err := s.rd.Call(mutterRDSession+".SetSelection", 0, map[string]dbus.Variant{"mime-types": dbus.MakeVariant(mimes)}).Err; err != nil {
		return fmt.Errorf("Mutter SetSelection: %w", err)
	}
	return nil
}

// transferSelection answers Mutter's SelectionTransfer: an app pastes, so the offered data for
// mime is written into the pipe Mutter hands out.
func (s *mutterSession) transferSelection(mime string, serial uint32) {
	done := func(ok bool) { _ = s.rd.Call(mutterRDSession+".SelectionWriteDone", 0, serial, ok).Err }
	s.clipMu.Lock()
	data, ok := s.clipOffer[mime]
	s.clipMu.Unlock()
	if !ok {
		done(false)
		return
	}
	var fd dbus.UnixFD
	if err := s.rd.Call(mutterRDSession+".SelectionWrite", 0, serial).Store(&fd); err != nil {
		fmt.Fprintln(os.Stderr, "clipboard:", err)
		done(false)
		return
	}
	f := os.NewFile(uintptr(fd), "selection")
	_, err := f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	done(err == nil)
}

// RunWaylandCastHelper is "apn wayland-cast": it must run as the desktop user, with that
// session's DBUS_SESSION_BUS_ADDRESS. It prints one JSON line (waylandReady) and then applies the
// input events read from stdin until stdin closes or Mutter ends the session.
func RunWaylandCastHelper() error {
	out := json.NewEncoder(os.Stdout)
	fail := func(err error) error {
		_ = out.Encode(waylandReady{Error: err.Error()})
		return err
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fail(fmt.Errorf("connect to the session bus: %w", err))
	}
	defer conn.Close()
	s, err := startMutterSession(conn)
	if err != nil {
		return fail(err)
	}
	if err := out.Encode(waylandReady{Node: s.node, Width: s.w, Height: s.h, Scale: s.scale, Virtual: s.virtual}); err != nil {
		return err
	}
	var stopping atomic.Bool
	go func() {
		for sig := range s.closedSigs {
			switch sig.Name {
			case mutterRDSession + ".Closed":
				if stopping.Load() {
					os.Exit(0)
				}
				fmt.Fprintln(os.Stderr, "Mutter closed the remote desktop session")
				os.Exit(3)
			case mutterRDSession + ".SelectionTransfer":
				if len(sig.Body) >= 2 {
					mime, _ := sig.Body[0].(string)
					serial, _ := sig.Body[1].(uint32)
					go s.transferSelection(mime, serial)
				}
			}
		}
	}()
	sc := bufio.NewScanner(os.Stdin)
	// A clipboard offer (files, an image) is one line and may be large.
	sc.Buffer(make([]byte, 64*1024), 64<<20)
	for sc.Scan() {
		var m waylandInputMsg
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if err := s.apply(m); err != nil {
			fmt.Fprintln(os.Stderr, "input:", err)
		}
	}
	stopping.Store(true)
	_ = s.rd.Call(mutterRDSession+".Stop", 0).Err
	return nil
}

// ---- APN side ----

type waylandCastState struct {
	mu      sync.Mutex
	key     string // session the helper belongs to
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	exited  chan struct{}
	ready   waylandReady
	session linuxSessionEnv

	failKey   string
	failAt    time.Time
	failErr   string
	failRetry time.Duration // how long a failure is remembered before the next attempt

	// unlockedPath is the logind session APN unlocked for a viewer; it is locked again once
	// the viewers have gone (see reapIdle).
	unlockedPath dbus.ObjectPath

	lastUse   time.Time // last input event or video start
	readers   int       // running GStreamer readers (video streams)
	reaperRun bool
}

var wlCast waylandCastState

var wlSessionCache struct {
	mu sync.Mutex
	at time.Time
	s  linuxSessionEnv
	ok bool
}

// waylandSession returns the active desktop session when it is a Wayland session. Cached for a
// few seconds: input events call it for every mouse move.
func waylandSession() (linuxSessionEnv, bool) {
	wlSessionCache.mu.Lock()
	defer wlSessionCache.mu.Unlock()
	if time.Since(wlSessionCache.at) < 3*time.Second {
		return wlSessionCache.s, wlSessionCache.ok
	}
	s, ok := detectWaylandSession()
	wlSessionCache.at, wlSessionCache.s, wlSessionCache.ok = time.Now(), s, ok
	return s, ok
}

// detectWaylandSession decides from the active session. Session discovery often ends on the
// Xwayland server (found from its command line, typed "x11"): the compositor itself (gnome-shell)
// is started without DISPLAY or WAYLAND_DISPLAY in its environment, so it is not picked. An X
// display served by Xwayland means the real desktop is Wayland.
func detectWaylandSession() (linuxSessionEnv, bool) {
	s := getActiveLinuxSession()
	isWayland := s.SessionType == "wayland" || s.WaylandDisplay != ""
	if !isWayland && s.Display != "" && isXwaylandDisplay(s.Display) {
		isWayland = true
		s.SessionType = "wayland"
	}
	if !isWayland {
		return s, false
	}
	if os.Geteuid() == 0 && !s.HasUserCred {
		return s, false // cannot act as the session's user
	}
	if s.RuntimeDir == "" && s.HasUserCred {
		s.RuntimeDir = "/run/user/" + strconv.Itoa(int(s.UID))
	}
	if s.DBusAddr == "" && s.RuntimeDir != "" {
		s.DBusAddr = "unix:path=" + s.RuntimeDir + "/bus"
	}
	return s, s.DBusAddr != ""
}

// isXwaylandDisplay reports whether an Xwayland process serves the X display disp (e.g. ":0").
func isXwaylandDisplay(disp string) bool {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	var sockets map[string]string
	for _, ent := range ents {
		name := ent.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		pidDir := "/proc/" + name
		comm, err := os.ReadFile(pidDir + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != "Xwayland" {
			continue
		}
		cmdline, _ := os.ReadFile(pidDir + "/cmdline")
		d, _ := parseXorgCmdline(cmdline)
		if d == "" {
			if sockets == nil {
				sockets = readX11UnixSockets()
			}
			d = xorgDisplayFromSockets(pidDir, sockets)
		}
		if d == disp {
			return true
		}
	}
	return false
}

// waylandDesktop reports whether the active desktop is a Wayland session.
func waylandDesktop() bool {
	_, ok := waylandSession()
	return ok
}

func waylandSessionKey(s linuxSessionEnv) string {
	return fmt.Sprintf("%d|%s|%s", s.UID, s.RuntimeDir, s.DBusAddr)
}

// waylandUserEnv is the environment for processes that act inside the Wayland session.
func waylandUserEnv(s linuxSessionEnv) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"XDG_RUNTIME_DIR=" + s.RuntimeDir,
		"DBUS_SESSION_BUS_ADDRESS=" + s.DBusAddr,
		"LANG=C.UTF-8",
	}
	if s.Home != "" {
		env = append(env, "HOME="+s.Home)
	}
	if s.WaylandDisplay != "" {
		env = append(env, "WAYLAND_DISPLAY="+s.WaylandDisplay)
	}
	return env
}

// asSessionUser makes cmd run as the session's user when APN runs as root.
func asSessionUser(cmd *exec.Cmd, s linuxSessionEnv) {
	if os.Geteuid() == 0 && s.HasUserCred && s.UID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.UID, Gid: s.GID}}
	}
}

// ensureWaylandCast starts the helper for the current Wayland session (or returns the running
// one). ok is false when the session is not Wayland or Mutter's API is not available; a failure
// is remembered for waylandRetryAfterFailure so callers do not retry on every frame.
func ensureWaylandCast() (waylandReady, linuxSessionEnv, bool) {
	s, isWayland := waylandSession()
	if !isWayland {
		return waylandReady{}, s, false
	}
	key := waylandSessionKey(s)

	wlCast.mu.Lock()
	defer wlCast.mu.Unlock()
	if wlCast.cmd != nil {
		select {
		case <-wlCast.exited:
			wlCast.cmd, wlCast.stdin = nil, nil
		default:
			if wlCast.key == key {
				wlCast.lastUse = time.Now()
				return wlCast.ready, wlCast.session, true
			}
			wlCast.stopLocked()
		}
	}
	if wlCast.failKey == key && time.Since(wlCast.failAt) < wlCast.failRetry {
		return waylandReady{}, s, false
	}
	ready, err := wlCast.startLocked(s, key)
	if err != nil {
		wlCast.failKey, wlCast.failAt, wlCast.failErr = key, time.Now(), err.Error()
		wlCast.failRetry = waylandRetryAfterFailure
		if mutterInhibited(err.Error()) {
			// The screen is locked: Mutter allows the cast again the moment it is unlocked.
			wlCast.failRetry = time.Second
		}
		if !wlCast.reaperRun {
			wlCast.reaperRun = true
			go wlCast.reapIdle()
		}
		return waylandReady{}, s, false
	}
	wlCast.failKey, wlCast.failErr = "", ""
	wlCast.lastUse = time.Now()
	if !wlCast.reaperRun {
		wlCast.reaperRun = true
		go wlCast.reapIdle()
	}
	return ready, s, true
}

// reapIdle stops the helper when no video has run and no input came for waylandIdleStop, so
// GNOME's "remote desktop active" indicator does not stay on after the viewer has left.
func (w *waylandCastState) reapIdle() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for range t.C {
		w.mu.Lock()
		if w.cmd != nil && w.readers == 0 && time.Since(w.lastUse) > waylandIdleStop {
			w.stopLocked()
		}
		var relock dbus.ObjectPath
		if w.unlockedPath != "" && w.readers == 0 && time.Since(w.lastUse) > waylandRelockAfter {
			relock, w.unlockedPath = w.unlockedPath, ""
		}
		w.mu.Unlock()
		if relock != "" {
			// APN unlocked the screen for a viewer who has now left: lock it again, as it was.
			_ = setSessionLocked(relock, true)
		}
	}
}

// mutterInhibited reports Mutter refusing a remote-desktop or screen-cast session because the
// screen is locked.
func mutterInhibited(err string) bool {
	return strings.Contains(err, "Session creation inhibited")
}

// mutterAbsent reports a session bus without Mutter's remote-desktop API (another Wayland
// compositor): only then may input fall back to X11.
func mutterAbsent(err string) bool {
	return strings.Contains(err, "ServiceUnknown") || strings.Contains(err, "was not provided by any")
}

// unlockOnConnect: a viewer allowed to control may unlock a locked GNOME Wayland screen (the
// default). Locked, Mutter gives no picture at all, not even of the lock screen, so the viewer
// could not type the password as on Windows.
var unlockOnConnect atomic.Bool

func init() { unlockOnConnect.Store(true) }

// SetUnlockOnConnect turns unlocking a locked Wayland screen for a viewer on or off.
func SetUnlockOnConnect(on bool) { unlockOnConnect.Store(on) }

type unlockAllowedKey struct{}

// withUnlockAllowed marks a screen session whose viewer may control the machine.
func withUnlockAllowed(ctx context.Context, allowed bool) context.Context {
	return context.WithValue(ctx, unlockAllowedKey{}, allowed)
}

func unlockAllowed(ctx context.Context) bool {
	ok, _ := ctx.Value(unlockAllowedKey{}).(bool)
	return ok && unlockOnConnect.Load()
}

// waitWaylandDesktop holds the start of video on a GNOME Wayland desktop whose screen is locked:
// Mutter refuses the screen cast then, and the X11 fallback gives a black picture while its
// XTEST input makes GNOME ask the person at the machine to allow remote interaction. A viewer
// who may control the machine unlocks it (locked again after they leave); otherwise the viewer
// is told and video starts once someone unlocks it. Other failures return nil at once and keep
// the existing fallbacks.
func waitWaylandDesktop(ctx context.Context, notice func(string)) error {
	if !waylandDesktop() {
		return nil
	}
	told := ""
	tell := func(msg string) {
		if msg != told {
			told = msg
			notice(msg)
		}
	}
	sleep := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	}
	// x11grab of Xwayland is a black picture: wait for GStreamer's PipeWire source while APN
	// installs it, and otherwise say what is missing.
	for {
		if _, ok := waylandToolsReady(); ok {
			break
		}
		if !bootstrap.WaylandCaptureToolsInstalling() {
			return errors.New(waylandToolsMissingMsg)
		}
		tell("📦 กำลังติดตั้งตัวจับภาพ Wayland (GStreamer PipeWire) ให้อัตโนมัติ ภาพจะขึ้นเมื่อติดตั้งเสร็จ...")
		if err := sleep(); err != nil {
			return err
		}
	}
	unlockTried := time.Time{}
	for {
		if _, _, ok := ensureWaylandCast(); ok {
			return nil
		}
		s, _ := waylandSession()
		path, locked, known := desktopSessionLocked(s.UID)
		if !(known && locked) && !mutterInhibited(waylandCaptureError()) {
			// Not a lock: x11grab would still be black, so the screen falls back to tiles, whose
			// Wayland tools (grim, spectacle) may work on other compositors.
			return fmt.Errorf("จับภาพ Wayland ไม่ได้: %s", waylandCaptureError())
		}
		switch {
		case known && locked && unlockAllowed(ctx):
			if time.Since(unlockTried) > 5*time.Second {
				unlockTried = time.Now()
				if err := setSessionLocked(path, false); err == nil {
					wlCast.mu.Lock()
					wlCast.unlockedPath = path
					wlCast.lastUse = time.Now()
					wlCast.mu.Unlock()
				}
			}
			tell("🔓 หน้าจอเครื่องปลายทางล็อกอยู่ กำลังปลดล็อก (จะล็อกกลับเมื่อเลิกเชื่อมต่อ)...")
		case known && locked:
			tell("🔒 หน้าจอเครื่องปลายทางล็อกอยู่ GNOME ไม่ส่งภาพระหว่างล็อก ภาพจะขึ้นเองเมื่อปลดล็อกที่เครื่อง")
		default:
			tell("⏳ GNOME ยังไม่อนุญาตให้จับภาพ กำลังลองใหม่...")
		}
		if err := sleep(); err != nil {
			return err
		}
	}
}

// captureWaylandFrame takes one frame of the screen cast (for the tiles mode, which works on
// still images). It returns nil, nil where GNOME's API is not there, so other tools are tried.
func captureWaylandFrame() (*image.RGBA, error) {
	gst, ok := waylandToolsReady()
	if !ok {
		return nil, errors.New(waylandToolsMissingMsg)
	}
	ready, _, ok := ensureWaylandCast()
	if !ok {
		if mutterAbsent(waylandCaptureError()) {
			return nil, nil
		}
		return nil, fmt.Errorf("screen cast: %s", waylandCaptureError())
	}
	w, h := ready.Width, ready.Height
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return nil, fmt.Errorf("screen cast size %dx%d", w, h)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	buf, err := readWaylandFrame(ctx, gst, w, h)
	if err != nil {
		return nil, err
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i+3 < len(buf); i += 4 { // BGRx -> RGBA
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = buf[i+2], buf[i+1], buf[i], 0xff
	}
	return img, nil
}

// readWaylandFrame reads one w x h BGRx frame of the screen cast through GStreamer. Its error
// says what GStreamer reported, so a viewer sees why GNOME's picture does not arrive.
func readWaylandFrame(ctx context.Context, gst string, w, h int) ([]byte, error) {
	var gstErr bytes.Buffer
	r, cleanup, err := startPipeWireReader(ctx, gst, w, h, &limitedWriter{w: &gstErr, n: 2048})
	if err != nil {
		return nil, err
	}
	buf := make([]byte, w*h*4)
	_, err = io.ReadFull(r, buf)
	r.Close()
	cleanup()
	if err != nil {
		return nil, fmt.Errorf("GNOME ไม่ส่งภาพ %dx%d มา%s", w, h, gstDetail(gstErr.String()))
	}
	return buf, nil
}

// gstDetail is GStreamer's error output shortened for the viewer ("" when it said nothing).
func gstDetail(stderr string) string {
	var lines []string
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "Setting pipeline") || strings.HasPrefix(l, "Pipeline is") {
			continue
		}
		lines = append(lines, l)
		if len(lines) == 3 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	s := strings.Join(lines, " / ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return " (GStreamer: " + s + ")"
}

// probeWaylandSource checks that the screen cast delivers frames at w x h, the size the video
// candidates read. It runs when the first Wayland candidate got no frame: when GNOME sends nothing,
// every encoder would wait its full startup time in turn and the viewer would give up before
// hearing why. With display scaling it also tries the monitor's real pixel size and says whether
// that works, which tells which fix a host needs.
func probeWaylandSource(ctx context.Context, w, h int) error {
	gst, ok := waylandToolsReady()
	if !ok {
		return errors.New(waylandToolsMissingMsg)
	}
	ready, _, ok := ensureWaylandCast()
	if !ok {
		return fmt.Errorf("จับภาพ Wayland ไม่ได้: %s", waylandCaptureError())
	}
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err := readWaylandFrame(pctx, gst, w, h)
	cancel()
	if err == nil {
		return nil
	}
	msg := err.Error()
	if ready.Scale > 1.01 {
		nw, nh := int(math.Round(float64(w)*ready.Scale)), int(math.Round(float64(h)*ready.Scale))
		msg += fmt.Sprintf(" · ขยายจอ %d%%", int(math.Round(ready.Scale*100)))
		nctx, ncancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		_, nerr := readWaylandFrame(nctx, gst, nw&^1, nh&^1)
		ncancel()
		if nerr == nil {
			msg += fmt.Sprintf(" · ที่ขนาดจริง %dx%d ได้ภาพ", nw&^1, nh&^1)
		} else {
			msg += fmt.Sprintf(" · ที่ขนาดจริง %dx%d ก็ไม่ได้ภาพ", nw&^1, nh&^1)
		}
	}
	return errors.New(msg)
}

// waylandToolsMissingMsg tells the viewer which packages a Wayland host lacks.
const waylandToolsMissingMsg = "เครื่องปลายทางใช้ Wayland แต่ยังไม่มีตัวจับภาพ GStreamer PipeWire และติดตั้งให้อัตโนมัติไม่ได้ ให้รันที่เครื่องนั้น: sudo apt install gstreamer1.0-pipewire gstreamer1.0-tools"

// waylandStreamSize is the size of the recorded monitor when the session is Wayland and the
// screen cast runs (starting it if needed). ScreenSize uses it: Xwayland's root window spans all
// monitors, while the cast records the primary one.
func waylandStreamSize() (int, int, bool) {
	if !waylandDesktop() {
		return 0, 0, false
	}
	if _, ok := waylandToolsReady(); !ok {
		return 0, 0, false
	}
	ready, _, ok := ensureWaylandCast()
	if !ok || ready.Width <= 0 || ready.Height <= 0 {
		return 0, 0, false
	}
	return ready.Width, ready.Height, true
}

func (w *waylandCastState) stopLocked() {
	if w.stdin != nil {
		_ = w.stdin.Close() // the helper stops the Mutter session and exits
	}
	if w.cmd != nil && w.cmd.Process != nil {
		exited := w.exited
		proc := w.cmd.Process
		go func() {
			select {
			case <-exited:
			case <-time.After(2 * time.Second):
				_ = proc.Kill()
			}
		}()
	}
	w.cmd, w.stdin = nil, nil
}

// waylandHelperExe is the APN binary that runs "wayland-cast" ("" = this executable). Tests set it,
// since a test binary does not have the subcommand.
var waylandHelperExe = ""

func (w *waylandCastState) startLocked(s linuxSessionEnv, key string) (waylandReady, error) {
	exe := waylandHelperExe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return waylandReady{}, err
		}
	}
	cmd := exec.Command(exe, "wayland-cast")
	cmd.Env = waylandUserEnv(s)
	cmd.Dir = "/"
	asSessionUser(cmd, s)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 4096}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return waylandReady{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return waylandReady{}, err
	}
	if err := cmd.Start(); err != nil {
		return waylandReady{}, err
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	lineCh := make(chan []byte, 1)
	go func() {
		rd := bufio.NewReader(stdout)
		line, _ := rd.ReadBytes('\n')
		lineCh <- line
		_, _ = io.Copy(io.Discard, rd)
	}()
	var ready waylandReady
	select {
	case line := <-lineCh:
		if err := json.Unmarshal(bytes.TrimSpace(line), &ready); err != nil {
			_ = cmd.Process.Kill()
			return waylandReady{}, fmt.Errorf("wayland helper: %s", strings.TrimSpace(stderr.String()+" "+string(line)))
		}
	case <-time.After(waylandHelperStartTimeout):
		_ = cmd.Process.Kill()
		return waylandReady{}, errors.New("wayland helper did not start in time")
	}
	if ready.Error != "" || ready.Node == 0 {
		_ = cmd.Process.Kill()
		if ready.Error == "" {
			ready.Error = "no PipeWire stream"
		}
		return waylandReady{}, errors.New(ready.Error)
	}
	w.key, w.cmd, w.stdin, w.exited, w.ready, w.session = key, cmd, stdin, exited, ready, s
	return ready, nil
}

// waylandCaptureActive reports whether a Mutter screen-cast helper is running right now.
func waylandCaptureActive() bool {
	wlCast.mu.Lock()
	defer wlCast.mu.Unlock()
	if wlCast.cmd == nil {
		return false
	}
	select {
	case <-wlCast.exited:
		return false
	default:
		return true
	}
}

// waylandVirtualMonitor reports that capture runs on a virtual monitor Mutter made because the
// machine has none.
func waylandVirtualMonitor() bool {
	wlCast.mu.Lock()
	defer wlCast.mu.Unlock()
	return wlCast.cmd != nil && wlCast.ready.Virtual
}

// waylandCaptureError is why the last attempt to start Wayland capture failed ("" if none).
func waylandCaptureError() string {
	wlCast.mu.Lock()
	defer wlCast.mu.Unlock()
	return wlCast.failErr
}

// setWaylandSelection puts offer (data by MIME type) on a GNOME Wayland clipboard through the
// running Mutter helper. false when there is none (another desktop, or no viewer right now).
func setWaylandSelection(offer map[string][]byte) bool {
	if !waylandCaptureActive() {
		return false
	}
	return sendWaylandInput(waylandInputMsg{T: "clip", Clip: offer}) == nil
}

func sendWaylandInput(m waylandInputMsg) error {
	b, _ := json.Marshal(m)
	b = append(b, '\n')
	wlCast.mu.Lock()
	stdin := wlCast.stdin
	wlCast.mu.Unlock()
	if stdin == nil {
		return errors.New("wayland helper not running")
	}
	_, err := stdin.Write(b)
	return err
}

// applyWaylandInput sends an input event to Mutter when the session is Wayland. handled is false
// when the X11 path should take the event (X11 session, or Mutter's API unavailable).
func applyWaylandInput(ev InputEvent) (bool, error) {
	ready, _, ok := ensureWaylandCast()
	if !ok {
		// GNOME is there but refused (locked screen, or not started yet): drop the event. XTEST on
		// Xwayland would make GNOME ask the person at the machine to allow remote interaction.
		if waylandDesktop() && !mutterAbsent(waylandCaptureError()) {
			return true, nil
		}
		return false, nil
	}
	w, h := ready.Width, ready.Height
	if w <= 0 || h <= 0 {
		w, h = ScreenSize()
	}
	x := clampF(ev.X, 0, 1) * float64(w-1)
	y := clampF(ev.Y, 0, 1) * float64(h-1)
	move := waylandInputMsg{T: "move", X: x, Y: y}
	btn := func() uint32 {
		switch ev.Button {
		case "right":
			return evBtnRight
		case "middle":
			return evBtnMiddle
		}
		return evBtnLeft
	}
	send := func(msgs ...waylandInputMsg) error {
		for _, m := range msgs {
			if err := sendWaylandInput(m); err != nil {
				return err
			}
		}
		return nil
	}
	switch ev.Type {
	case "mouse_move":
		return true, send(move)
	case "mouse_down":
		return true, send(move, waylandInputMsg{T: "button", Code: btn(), Down: true})
	case "mouse_up":
		return true, send(move, waylandInputMsg{T: "button", Code: btn(), Down: false})
	case "mouse_wheel":
		n := int32(wheelNotches(ev.DeltaY))
		if ev.DeltaY < 0 {
			n = -n
		}
		return true, send(move, waylandInputMsg{T: "axis", Code: 0, N: n})
	case "switch_lang":
		return true, send(
			waylandInputMsg{T: "key", Code: evKeyMeta, Down: true},
			waylandInputMsg{T: "key", Code: evKeySpace, Down: true},
			waylandInputMsg{T: "key", Code: evKeySpace, Down: false},
			waylandInputMsg{T: "key", Code: evKeyMeta, Down: false})
	case "key_down", "key_up":
		kc := codeToX11Keycode(ev.Code, ev.Key)
		if kc <= 8 {
			return false, nil
		}
		return true, send(waylandInputMsg{T: "key", Code: uint32(kc) - 8, Down: ev.Type == "key_down"})
	case "key_text":
		var msgs []waylandInputMsg
		for _, r := range ev.Text {
			sym := uint32(r)
			if r >= 0x100 {
				sym = 0x01000000 | uint32(r) // X keysym for a Unicode code point
			}
			switch r {
			case '\n':
				sym = 0xff0d // Return
			case '\t':
				sym = 0xff09 // Tab
			}
			msgs = append(msgs, waylandInputMsg{T: "keysym", Code: sym, Down: true}, waylandInputMsg{T: "keysym", Code: sym, Down: false})
		}
		return true, send(msgs...)
	}
	return false, nil
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// waylandCaptureSource returns FFmpeg input arguments and a stdin source for capturing the
// Wayland session at srcW x srcH, or ok=false to use x11grab.
func waylandCaptureSource(srcW, srcH, fps int) (*candidateSource, []string, bool) {
	// GStreamer first: without it there is no picture, so the screen cast (and GNOME's
	// "screen is being shared" icon) must not start.
	gst, ok := waylandToolsReady()
	if !ok {
		return nil, nil, false
	}
	if _, _, ok := ensureWaylandCast(); !ok {
		return nil, nil, false
	}
	args := []string{
		"-f", "rawvideo", "-pixel_format", "bgr0", "-video_size", fmt.Sprintf("%dx%d", srcW, srcH),
		"-framerate", strconv.Itoa(fps), "-use_wallclock_as_timestamps", "1", "-thread_queue_size", "8",
		"-i", "pipe:0",
		// Mutter sends a frame only when the screen changes, like WGC: keep its timing.
		"-fps_mode", "passthrough",
	}
	src := &candidateSource{
		name: "Wayland",
		start: func(ctx context.Context) (*os.File, func(), error) {
			return startPipeWireReader(ctx, gst, srcW, srcH, nil)
		},
		probe: func(ctx context.Context) error {
			return probeWaylandSource(ctx, srcW, srcH)
		},
	}
	return src, args, true
}

// waylandToolsReady reports whether GStreamer's PipeWire source is installed on a Wayland
// desktop, and asks for the background install when it is not.
func waylandToolsReady() (string, bool) {
	if !waylandDesktop() {
		return "", false
	}
	gst, ok := gstreamerPipeWire()
	if !ok {
		requestWaylandCaptureTools()
	}
	return gst, ok
}

// waylandToolsMissing reports a Wayland desktop that lacks GStreamer's PipeWire source.
func waylandToolsMissing() bool {
	if !waylandDesktop() {
		return false
	}
	_, ok := gstreamerPipeWire()
	return !ok
}

// gstreamerPipeWire finds gst-launch-1.0 and checks that the pipewiresrc element is installed.
var gstCheck struct {
	once sync.Mutex
	at   time.Time
	path string
	ok   bool
}

func gstreamerPipeWire() (string, bool) {
	gstCheck.once.Lock()
	defer gstCheck.once.Unlock()
	if !gstCheck.at.IsZero() && (gstCheck.ok || time.Since(gstCheck.at) < 30*time.Second) {
		return gstCheck.path, gstCheck.ok
	}
	gstCheck.at = time.Now()
	gstCheck.path, gstCheck.ok = "", false
	launch, err := exec.LookPath("gst-launch-1.0")
	if err != nil {
		return "", false
	}
	inspect, err := exec.LookPath("gst-inspect-1.0")
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if exec.CommandContext(ctx, inspect, "--exists", "pipewiresrc").Run() != nil {
			return "", false
		}
	}
	gstCheck.path, gstCheck.ok = launch, true
	return launch, true
}

// startPipeWireReader starts gst-launch-1.0 reading the helper's PipeWire node and returns the
// read end of a pipe carrying raw BGRx frames of exactly w x h. cleanup stops GStreamer. errOut
// gets GStreamer's error output (nil: discarded).
func startPipeWireReader(ctx context.Context, gst string, w, h int, errOut io.Writer) (*os.File, func(), error) {
	if errOut == nil {
		errOut = io.Discard
	}
	ready, s, ok := ensureWaylandCast()
	if !ok {
		return nil, nil, errors.New("Wayland screen cast is not available")
	}
	r, wpipe, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	// keepalive-time re-sends the last frame on a still screen so periodic keyframes keep coming.
	cmd := exec.CommandContext(ctx, gst, "-q",
		"pipewiresrc", "path="+strconv.FormatUint(uint64(ready.Node), 10), "do-timestamp=true", "keepalive-time=1000", "always-copy=true",
		"!", "videoconvert",
		"!", "videoscale",
		"!", fmt.Sprintf("video/x-raw,format=BGRx,width=%d,height=%d", w, h),
		"!", "fdsink", "fd=1", "sync=false")
	cmd.Env = waylandUserEnv(s)
	cmd.Dir = "/"
	asSessionUser(cmd, s)
	cmd.Stdout = wpipe
	cmd.Stderr = errOut
	if err := cmd.Start(); err != nil {
		r.Close()
		wpipe.Close()
		return nil, nil, fmt.Errorf("start gst-launch-1.0: %w", err)
	}
	wpipe.Close() // GStreamer holds the write end now
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	wlCast.mu.Lock()
	wlCast.readers++
	wlCast.lastUse = time.Now()
	wlCast.mu.Unlock()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			<-done
			wlCast.mu.Lock()
			wlCast.readers--
			wlCast.lastUse = time.Now()
			wlCast.mu.Unlock()
		})
	}
	return r, cleanup, nil
}

// limitedWriter keeps at most n bytes.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	q := p
	if len(q) > l.n {
		q = q[:l.n]
	}
	l.n -= len(q)
	_, _ = l.w.Write(q)
	return len(p), nil
}
