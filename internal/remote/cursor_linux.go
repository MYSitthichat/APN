//go:build linux

package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"strings"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xfixes"
)

// Local cursor on Linux X11 hosts. The cursor used to be drawn into the video (x11grab
// -draw_mouse 1), so every mouse move showed only after a full round trip plus capture and
// encoding (80-100 ms on a 50 ms RTT link). Now the host reports the cursor's shape by name
// through XFixes and the viewer draws it at the local mouse position, as with Windows hosts.
// GNOME on Wayland keeps the cursor in the picture (Mutter's screen cast draws it).

// linuxX11Cur is a third X11 connection, so cursor polling never waits on capture or input.
var linuxX11Cur x11State

var xfixesCheck struct {
	mu  sync.Mutex
	at  time.Time
	key string
	ok  bool
}

// cursorShapeSupported reports whether this host can report its cursor shape: an X11 desktop
// whose server has XFixes 2.0 or newer (cursor names).
func cursorShapeSupported() bool {
	if waylandDesktop() {
		return false
	}
	key := captureDisplayKey()
	xfixesCheck.mu.Lock()
	defer xfixesCheck.mu.Unlock()
	if key == xfixesCheck.key && time.Since(xfixesCheck.at) < 10*time.Second {
		return xfixesCheck.ok
	}
	xfixesCheck.key, xfixesCheck.at = key, time.Now()
	linuxX11Cur.mu.Lock()
	defer linuxX11Cur.mu.Unlock()
	xfixesCheck.ok = linuxX11Cur.ensureLocked() == nil && initXFixesLocked()
	return xfixesCheck.ok
}

var xfixesReady struct {
	conn *xgb.Conn // the connection XFixes was initialised on (guarded by linuxX11Cur.mu)
}

// initXFixesLocked initialises XFixes on linuxX11Cur's connection (linuxX11Cur.mu held).
func initXFixesLocked() bool {
	c := linuxX11Cur.conn
	if c == nil {
		return false
	}
	if xfixesReady.conn == c {
		return true
	}
	if xfixes.Init(c) != nil {
		return false
	}
	v, err := xfixes.QueryVersion(c, 4, 0).Reply()
	if err != nil || v.MajorVersion < 2 {
		return false
	}
	xfixesReady.conn = c
	return true
}

// watchCursorShape polls the host cursor and calls send whenever it changes (XFixes cursor
// serial). Named cursors go by name; a cursor without a known name goes as its image.
func watchCursorShape(ctx context.Context, send func(cursorReport)) {
	var lastSerial uint32
	var last cursorReport
	first := true
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		rep, serial, ok := currentX11Cursor(lastSerial, first)
		if ok && (first || serial != lastSerial) {
			lastSerial = serial
			if first || rep != last {
				last = rep
				send(rep)
			}
			first = false
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// x11CursorErr is the last cursor read error (diagnostics; guarded by linuxX11Cur.mu).
var x11CursorErr error

// maxCursorImage is the largest cursor image sent; browsers ignore CSS cursor images above 128.
const maxCursorImage = 128

// currentX11Cursor reads the cursor. ok=false means unchanged (same serial) or unreadable; on
// an error the connection is dropped and reopened on the next poll (display switch at login or
// logout) and "default" is reported once.
func currentX11Cursor(lastSerial uint32, force bool) (cursorReport, uint32, bool) {
	linuxX11Cur.mu.Lock()
	defer linuxX11Cur.mu.Unlock()
	if linuxX11Cur.ensureLocked() != nil || !initXFixesLocked() {
		return cursorReport{Shape: "default"}, 0, force
	}
	r, err := xfixes.GetCursorImageAndName(linuxX11Cur.conn).Reply()
	x11CursorErr = err
	if err != nil {
		var xerr xgb.Error
		if !errors.As(err, &xerr) {
			// The connection broke (display switch at login or logout): reopen next poll.
			linuxX11Cur.resetLocked()
			xfixesReady.conn = nil
		}
		// An X error (e.g. BadAccess for a cursor whose owner has exited) keeps the connection:
		// report the arrow once (serial 0) instead of reconnecting every poll.
		return cursorReport{Shape: "default"}, 0, force || lastSerial != 0
	}
	if !force && r.CursorSerial == lastSerial {
		return cursorReport{}, r.CursorSerial, false
	}
	if css := x11CursorCSS(r.Name); css != "default" || isDefaultCursorName(r.Name) {
		return cursorReport{Shape: css}, r.CursorSerial, true
	}
	rep := cursorReport{Shape: "default"}
	if png := cursorPNG(int(r.Width), int(r.Height), r.CursorImage); png != "" {
		rep.PNG, rep.HX, rep.HY = png, int(r.Xhot), int(r.Yhot)
	}
	return rep, r.CursorSerial, true
}

// isDefaultCursorName reports the names of the plain arrow, which the viewer's own arrow shows.
func isDefaultCursorName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "left_ptr", "default", "arrow", "top_left_arrow":
		return true
	}
	return false
}

// cursorPNG turns XFixes' premultiplied ARGB pixels into a base64 PNG, or "" when the image is
// empty, too large for a CSS cursor, or inconsistent.
func cursorPNG(w, h int, argb []uint32) string {
	if w <= 0 || h <= 0 || w > maxCursorImage || h > maxCursorImage || len(argb) < w*h {
		return ""
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		p := argb[i]
		a := p >> 24
		r, g, b := (p>>16)&0xff, (p>>8)&0xff, p&0xff
		if a != 0 && a != 0xff { // un-premultiply
			r, g, b = min(255, r*255/a), min(255, g*255/a), min(255, b*255/a)
		}
		img.Pix[4*i], img.Pix[4*i+1], img.Pix[4*i+2], img.Pix[4*i+3] = byte(r), byte(g), byte(b), byte(a)
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// x11CursorCSS maps X cursor theme names (and the CSS names GTK and Qt use for them) to the CSS
// cursors viewers accept. Unknown and unnamed (application image) cursors are "default".
func x11CursorCSS(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "xterm", "text", "ibeam", "vertical-text":
		return "text"
	case "hand", "hand1", "hand2", "pointer", "pointing_hand", "e29285e634086352946a0e7090d73106":
		return "pointer"
	case "watch", "wait":
		return "wait"
	case "left_ptr_watch", "progress", "half-busy", "08e8e1c95fe2fc01f976f1e063a24ccd", "3ecb610c1bf2410f44200f48c40d3599":
		return "progress"
	case "crosshair", "cross", "tcross", "cross_reverse", "diamond_cross", "cell", "plus":
		return "crosshair"
	case "fleur", "move", "all-scroll", "size_all", "grab", "grabbing", "openhand", "closedhand", "dnd-move":
		return "move"
	case "sb_h_double_arrow", "h_double_arrow", "ew-resize", "col-resize", "size_hor", "split_h",
		"left_side", "right_side", "e-resize", "w-resize":
		return "ew-resize"
	case "sb_v_double_arrow", "v_double_arrow", "ns-resize", "row-resize", "size_ver", "split_v",
		"top_side", "bottom_side", "n-resize", "s-resize":
		return "ns-resize"
	case "top_left_corner", "bottom_right_corner", "nw-resize", "se-resize", "nwse-resize", "size_fdiag":
		return "nwse-resize"
	case "top_right_corner", "bottom_left_corner", "ne-resize", "sw-resize", "nesw-resize", "size_bdiag":
		return "nesw-resize"
	case "not-allowed", "crossed_circle", "forbidden", "no-drop", "circle", "dnd-no-drop":
		return "not-allowed"
	case "question_arrow", "help", "whats_this", "left_ptr_help", "5c6cd98b3f3ebcb1f9c7f1c204630408":
		return "help"
	}
	return "default"
}
