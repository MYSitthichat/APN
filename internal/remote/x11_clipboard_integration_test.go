//go:build linux && x11integration

// Integration test for the pure-Go X11 clipboard against a real X server and xclip.
// Needs Xvfb and xclip; run with:  DISPLAY=:99 go test -tags x11integration -run X11Clipboard ./internal/remote/
// Under WSL, hide WSLg first (private mount and PID namespaces over /tmp, /mnt/wslg, /run/user
// and the system bus): APN finds and prefers its display, whose clipboard is shared with Windows.
package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

func xclipOut(t *testing.T, target string) []byte {
	t.Helper()
	out, err := exec.Command("xclip", "-selection", "clipboard", "-t", target, "-o").Output()
	if err != nil {
		t.Fatalf("xclip -o -t %s: %v", target, err)
	}
	return out
}

func xclipIn(t *testing.T, target string, data []byte) {
	t.Helper()
	cmd := exec.Command("xclip", "-selection", "clipboard", "-t", target, "-i")
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Run(); err != nil { // xclip forks and keeps serving the selection
		t.Fatalf("xclip -i -t %s: %v", target, err)
	}
	time.Sleep(300 * time.Millisecond) // let APN see SelectionClear
}

// TestX11ClipboardWatch checks the host-side change watcher: a copy by another application
// (right-click -> Copy, here xclip) is reported; APN's own write (viewer -> host sync) is not,
// so the two machines never ping-pong the same clipboard.
func TestX11ClipboardWatch(t *testing.T) {
	if os.Getenv("DISPLAY") == "" {
		t.Skip("DISPLAY not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := WatchClipboardChanges(ctx)
	time.Sleep(500 * time.Millisecond) // watcher connects and subscribes

	expect := func(want bool, what string) {
		t.Helper()
		select {
		case <-changes:
			if !want {
				t.Fatalf("%s: unexpected change event", what)
			}
		case <-time.After(1500 * time.Millisecond):
			if want {
				t.Fatalf("%s: no change event", what)
			}
		}
		t.Logf("%s: OK (event=%v)", what, want)
	}

	xclipIn(t, "UTF8_STRING", []byte("copied on the Linux side"))
	expect(true, "copy by another app")

	if err := ApplyClipboardPayload(0, []byte("pushed from the viewer")); err != nil {
		t.Fatal(err)
	}
	expect(false, "APN's own write")
	if got := xclipOut(t, "UTF8_STRING"); string(got) != "pushed from the viewer" {
		t.Fatalf("APN write not visible to apps: %q", got)
	}

	xclipIn(t, "UTF8_STRING", []byte("second copy"))
	expect(true, "another copy after APN's write")
}

func TestX11ClipboardIntegration(t *testing.T) {
	if os.Getenv("DISPLAY") == "" {
		t.Skip("DISPLAY not set")
	}
	bigImg := make([]byte, 2_000_000) // far above one X request (256 KiB): needs INCR
	_, _ = rand.Read(bigImg)
	copy(bigImg, []byte("\x89PNG\r\n\x1a\n"))
	bigTxt := bytes.Repeat([]byte("สวัสดี APN clipboard 0123456789\n"), 9000) // ~400 KB UTF-8
	smallTxt := []byte("hello จาก APN")

	// APN owns the clipboard, another app (xclip) pastes.
	for _, c := range []struct {
		name    string
		isImage bool
		data    []byte
		target  string
	}{
		{"2MB image via INCR", true, bigImg, "image/png"},
		{"400KB text via INCR", false, bigTxt, "UTF8_STRING"},
		{"small text inline", false, smallTxt, "UTF8_STRING"},
	} {
		if err := x11WriteClipboard(c.isImage, c.data); err != nil {
			t.Fatalf("APN->xclip %s: write: %v", c.name, err)
		}
		got := xclipOut(t, c.target)
		if !bytes.Equal(got, c.data) {
			t.Fatalf("APN->xclip %s: got %d bytes, want %d (equal=%v)", c.name, len(got), len(c.data), bytes.Equal(got, c.data))
		}
		t.Logf("APN->xclip %s: OK (%d bytes)", c.name, len(got))
	}

	// Another app (xclip) owns the clipboard, APN reads it.
	for _, c := range []struct {
		name     string
		target   string
		data     []byte
		wantKind byte
	}{
		{"2MB image via INCR", "image/png", bigImg, 1},
		{"400KB text via INCR", "UTF8_STRING", bigTxt, 0},
		{"small text inline", "UTF8_STRING", smallTxt, 0},
	} {
		xclipIn(t, c.target, c.data)
		kind, got, err := x11ReadClipboard()
		if err != nil {
			t.Fatalf("xclip->APN %s: read: %v", c.name, err)
		}
		if kind != c.wantKind || !bytes.Equal(got, c.data) {
			t.Fatalf("xclip->APN %s: kind %d, %d bytes; want kind %d, %d bytes", c.name, kind, len(got), c.wantKind, len(c.data))
		}
		t.Logf("xclip->APN %s: OK (%d bytes)", c.name, len(got))
	}
}

// TestX11XdndDrop plays an XDND drop target (as a GTK or Qt window does) and checks that APN's
// drop reaches it with the file list; with no XDND-aware window at the point nothing is dropped.
func TestX11XdndDrop(t *testing.T) {
	if os.Getenv("DISPLAY") == "" {
		t.Skip("DISPLAY not set")
	}
	conn, err := xgb.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	scr := xproto.Setup(conn).DefaultScreen(conn)
	a, err := loadXdndAtoms(conn)
	if err != nil {
		t.Fatal(err)
	}
	prop, _ := internAtom(conn, "APN_TEST_DROP")
	win, _ := xproto.NewWindowId(conn)
	if err := xproto.CreateWindowChecked(conn, scr.RootDepth, win, scr.Root, 0, 0, scr.WidthInPixels, scr.HeightInPixels, 0,
		xproto.WindowClassInputOutput, scr.RootVisual, 0, nil).Check(); err != nil {
		t.Fatal(err)
	}
	ver := make([]byte, 4)
	ver[0] = 5
	_ = xproto.ChangePropertyChecked(conn, xproto.PropModeReplace, win, a.aware, xproto.AtomAtom, 32, 1, ver).Check()
	_ = xproto.MapWindowChecked(conn, win).Check()
	time.Sleep(200 * time.Millisecond)

	paths := []string{"/tmp/a b.txt", "/tmp/รูป"}
	type result struct {
		ok  bool
		err error
	}
	res := make(chan result, 1)
	go func() { ok, err := xdndDrop(0.5, 0.5, paths); res <- result{ok, err} }()

	reply := func(src xproto.Window, typ xproto.Atom, d [5]uint32) {
		ev := xproto.ClientMessageEvent{Format: 32, Window: src, Type: typ, Data: xproto.ClientMessageDataUnionData32New(d[:])}
		_ = xproto.SendEventChecked(conn, false, src, 0, string(ev.Bytes())).Check()
	}
	var got []string
	entered, positioned := false, false
	deadline := time.After(10 * time.Second)
	for got == nil {
		evc := make(chan xgb.Event, 1)
		go func() { ev, _ := conn.WaitForEvent(); evc <- ev }()
		var ev xgb.Event
		select {
		case ev = <-evc:
		case <-deadline:
			t.Fatalf("drop never finished (entered=%v positioned=%v)", entered, positioned)
		}
		switch e := ev.(type) {
		case xproto.ClientMessageEvent:
			d := e.Data.Data32
			src := xproto.Window(d[0])
			switch e.Type {
			case a.enter:
				entered = true
				if d[1]>>24 != 5 || xproto.Atom(d[2]) != a.uriList {
					t.Errorf("XdndEnter: version %d, first type %d (want 5, text/uri-list)", d[1]>>24, d[2])
				}
			case a.position:
				positioned = true
				if xproto.Atom(d[4]) != a.actionCopy {
					t.Errorf("XdndPosition asks action %d, want copy", d[4])
				}
				reply(src, a.status, [5]uint32{uint32(win), 1, 0, 0, uint32(a.actionCopy)})
			case a.drop:
				_ = xproto.ConvertSelectionChecked(conn, win, a.selection, a.uriList, prop, xproto.Timestamp(d[2])).Check()
			}
		case xproto.SelectionNotifyEvent:
			if e.Property == xproto.AtomNone {
				t.Fatal("the drop source refused the file list")
			}
			rep, err := xproto.GetProperty(conn, true, win, prop, xproto.GetPropertyTypeAny, 0, 1<<16).Reply()
			if err != nil {
				t.Fatal(err)
			}
			got = parseURIList(string(rep.Value))
			// The source window is the selection owner.
			owner, _ := xproto.GetSelectionOwner(conn, a.selection).Reply()
			reply(owner.Owner, a.finished, [5]uint32{uint32(win), 1, uint32(a.actionCopy), 0, 0})
		}
	}
	r := <-res
	if r.err != nil || !r.ok {
		t.Fatalf("xdndDrop: ok=%v err=%v", r.ok, r.err)
	}
	if !slices.Equal(got, paths) {
		t.Fatalf("dropped %q, want %q", got, paths)
	}
	t.Log("drop onto an XDND window: OK")

	_ = xproto.UnmapWindowChecked(conn, win).Check()
	time.Sleep(200 * time.Millisecond)
	if ok, err := xdndDrop(0.5, 0.5, paths); ok || err != nil {
		t.Fatalf("drop onto the bare root: ok=%v err=%v, want nothing dropped", ok, err)
	}
	t.Log("nothing XDND-aware at the point: OK")
}

// TestX11ClipboardFiles: APN offers a copied file list as GNOME Files does (xclip reads it back
// as x-special/gnome-copied-files and text/uri-list) and reads a list another app offers.
func TestX11ClipboardFiles(t *testing.T) {
	if os.Getenv("DISPLAY") == "" {
		t.Skip("DISPLAY not set")
	}
	paths := []string{"/tmp/a b.txt", "/tmp/รูป.png"}
	if err := ApplyClipboardPayload(ClipKindFiles, EncodeClipFiles(paths)); err != nil {
		t.Fatalf("APN offers files: %v", err)
	}
	gnome := string(xclipOut(t, "x-special/gnome-copied-files"))
	if !strings.HasPrefix(gnome, "copy\n") || !slices.Equal(parseURIList(gnome), paths) {
		t.Fatalf("gnome-copied-files: %q", gnome)
	}
	if uris := string(xclipOut(t, "text/uri-list")); !slices.Equal(parseURIList(uris), paths) {
		t.Fatalf("text/uri-list: %q", uris)
	}
	if txt := string(xclipOut(t, "UTF8_STRING")); txt != strings.Join(paths, "\n") {
		t.Fatalf("as text: %q", txt)
	}
	if got, err := ReadClipboardFiles(); err != nil || !slices.Equal(got, paths) {
		t.Fatalf("APN reads its own list: %q %v", got, err)
	}
	t.Log("APN->xclip file list: OK")

	xclipIn(t, "text/uri-list", []byte("file:///etc/hosts\r\nfile:///tmp/x%20y\r\n"))
	if got, err := ReadClipboardFiles(); err != nil || !slices.Equal(got, []string{"/etc/hosts", "/tmp/x y"}) {
		t.Fatalf("xclip->APN file list: %q %v", got, err)
	}
	// Text on the clipboard is not a file list.
	xclipIn(t, "UTF8_STRING", []byte("file:///etc/passwd"))
	if got, _ := ReadClipboardFiles(); len(got) != 0 {
		t.Fatalf("text read as files: %q", got)
	}
	t.Log("xclip->APN file list: OK")
}
