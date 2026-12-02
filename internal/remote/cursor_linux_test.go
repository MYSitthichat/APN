//go:build linux

package remote

import (
	"bytes"
	"encoding/base64"
	"image/color"
	"image/png"
	"os"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xfixes"
	"github.com/jezek/xgb/xproto"
)

// Every name maps to a cursor the viewer accepts (CSS_CURSORS in index.html).
func TestX11CursorCSSNames(t *testing.T) {
	viewer := map[string]bool{"default": true, "text": true, "wait": true, "crosshair": true, "nwse-resize": true,
		"nesw-resize": true, "ew-resize": true, "ns-resize": true, "move": true, "not-allowed": true,
		"pointer": true, "progress": true, "help": true}
	for name, want := range map[string]string{
		"left_ptr": "default", "": "default", "xterm": "text", "text": "text", "hand2": "pointer",
		"pointer": "pointer", "watch": "wait", "left_ptr_watch": "progress", "fleur": "move",
		"sb_h_double_arrow": "ew-resize", "row-resize": "ns-resize", "bottom_right_corner": "nwse-resize",
		"top_right_corner": "nesw-resize", "not-allowed": "not-allowed", "question_arrow": "help",
		"crosshair": "crosshair", "some-app-cursor": "default",
	} {
		got := x11CursorCSS(name)
		if got != want || !viewer[got] {
			t.Errorf("%q -> %q, want %q (viewer accepts: %v)", name, got, want, viewer[got])
		}
	}
}

// cursorPNG un-premultiplies ARGB and refuses images a CSS cursor cannot use.
func TestCursorPNG(t *testing.T) {
	px := []uint32{0x80400000, 0xff00ff00, 0x00000000, 0xffffffff} // half-transparent red, green, clear, white
	b64 := cursorPNG(2, 2, px)
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	c := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA)
	if c.A != 0x80 || c.R < 0x7e {
		t.Fatalf("pixel 0: r=%d a=%d, want about 127/128 (un-premultiplied)", c.R, c.A)
	}
	if cursorPNG(200, 2, make([]uint32, 400)) != "" || cursorPNG(2, 2, px[:3]) != "" || cursorPNG(0, 0, nil) != "" {
		t.Fatal("oversized or inconsistent image accepted")
	}
}

// Reads the real cursor through XFixes from an X server. Opt-in: APN_X11_CURSOR_DIAG set to a
// display (e.g. ":99" of an Xvfb).
func TestDiagX11CursorFromServer(t *testing.T) {
	disp := os.Getenv("APN_X11_CURSOR_DIAG")
	if disp == "" {
		t.Skip("set APN_X11_CURSOR_DIAG to an X display")
	}
	conn, err := xgb.NewConnDisplay(disp)
	if err != nil {
		t.Fatal(err)
	}
	linuxX11Cur.mu.Lock()
	linuxX11Cur.conn = conn
	linuxX11Cur.root = xproto.Setup(conn).DefaultScreen(conn).Root
	linuxX11Cur.session = linuxSessionEnv{Display: disp, UID: 1000}
	linuxX11Cur.lastUpgradeAt = time.Now()
	linuxX11Cur.mu.Unlock()
	// An "application" connection that keeps its cursors alive, like a real program.
	app, err := xgb.NewConnDisplay(disp)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := xfixes.Init(app); err != nil {
		t.Fatal(err)
	}
	_, _ = xfixes.QueryVersion(app, 4, 0).Reply()
	root := xproto.Setup(app).DefaultScreen(app).Root
	font, _ := xproto.NewFontId(app)
	if err := xproto.OpenFontChecked(app, font, uint16(len("cursor")), "cursor").Check(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		glyph     uint16
		name      string
		wantShape string
		wantImage bool
	}{
		{152, "xterm", "text", false},      // XC_xterm, named
		{60, "", "default", true},          // XC_hand2, unnamed: sent as its image
		{68, "left_ptr", "default", false}, // XC_left_ptr, named
	}
	for i, c := range cases {
		cur, _ := xproto.NewCursorId(app)
		if err := xproto.CreateGlyphCursorChecked(app, cur, font, font, c.glyph, c.glyph+1, 0, 0, 0, 0xffff, 0xffff, 0xffff).Check(); err != nil {
			t.Fatal(err)
		}
		if c.name != "" {
			xfixes.SetCursorName(app, cur, uint16(len(c.name)), c.name)
		}
		if err := xproto.ChangeWindowAttributesChecked(app, root, xproto.CwCursor, []uint32{uint32(cur)}).Check(); err != nil {
			t.Fatal(err)
		}
		xproto.WarpPointer(app, 0, root, 0, 0, 0, 0, int16(100+i*40), 100)
		app.Sync()
		time.Sleep(200 * time.Millisecond)
		rep, serial, ok := currentX11Cursor(0, true)
		t.Logf("glyph %d name %q -> shape %q, png %d bytes, hotspot %d,%d, serial %d, err %v", c.glyph, c.name, rep.Shape, len(rep.PNG), rep.HX, rep.HY, serial, x11CursorErr)
		if !ok || rep.Shape != c.wantShape || (rep.PNG != "") != c.wantImage {
			t.Errorf("glyph %d: got %+v ok=%v, want shape %q image %v", c.glyph, rep, ok, c.wantShape, c.wantImage)
		}
		if _, _, again := currentX11Cursor(serial, false); again {
			t.Errorf("glyph %d: an unchanged cursor was reported again", c.glyph)
		}
	}
}
