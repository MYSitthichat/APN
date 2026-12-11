//go:build linux

package remote

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// Dropping files on an X11 desktop with the XDND protocol, as a drag from a file manager does.
//
// APN plays the drag source without moving the real pointer: it finds the XDND-aware window
// under the point, sends it XdndEnter/XdndPosition/XdndDrop with the drop point, and hands over
// the file list (text/uri-list) when the window asks for it. The window treats it as any drop:
// a file manager copies the files into the folder it shows, a desktop onto the desktop, a chat
// app attaches them.

const (
	xdndStatusTimeout = 3 * time.Second
	xdndFinishTimeout = 20 * time.Second
	xdndMaxVersion    = 5
)

type xdndAtomSet struct {
	aware, proxy, enter, position, status, leave, drop, finished xproto.Atom
	selection, actionCopy, uriList, targets, timeProp            xproto.Atom
}

func loadXdndAtoms(conn *xgb.Conn) (xdndAtomSet, error) {
	var a xdndAtomSet
	for _, it := range []struct {
		dst  *xproto.Atom
		name string
	}{
		{&a.aware, "XdndAware"}, {&a.proxy, "XdndProxy"}, {&a.enter, "XdndEnter"},
		{&a.position, "XdndPosition"}, {&a.status, "XdndStatus"}, {&a.leave, "XdndLeave"},
		{&a.drop, "XdndDrop"}, {&a.finished, "XdndFinished"}, {&a.selection, "XdndSelection"},
		{&a.actionCopy, "XdndActionCopy"}, {&a.uriList, "text/uri-list"}, {&a.targets, "TARGETS"},
		{&a.timeProp, "APN_XDND_TIME"},
	} {
		v, err := internAtom(conn, it.name)
		if err != nil {
			return a, err
		}
		*it.dst = v
	}
	return a, nil
}

// xdndDrop drops paths at (x, y) (0..1 across the screen, as input is mapped). ok is false when
// no window there takes files, or the one there refused them.
func xdndDrop(x, y float64, paths []string) (bool, error) {
	conn, _, err := dialActiveX11ForClip()
	if err != nil {
		return false, err
	}
	defer conn.Close()
	setup := xproto.Setup(conn)
	if setup == nil || len(setup.Roots) == 0 {
		return false, errors.New("X11 server has no screens")
	}
	scr := setup.DefaultScreen(conn)
	root := scr.Root
	w, h := int(scr.WidthInPixels), int(scr.HeightInPixels)
	sizeMu.RLock()
	if lastW > 0 && lastH > 0 {
		w, h = lastW, lastH // the size the viewer sees, as applyX11Input maps clicks
	}
	sizeMu.RUnlock()
	px := int16(clamp(int(x*float64(w)), 0, w-1))
	py := int16(clamp(int(y*float64(h)), 0, h-1))

	a, err := loadXdndAtoms(conn)
	if err != nil {
		return false, err
	}
	target, version, proxy := findXdndTarget(conn, root, a, px, py)
	if target == 0 {
		return false, nil
	}
	if version > xdndMaxVersion {
		version = xdndMaxVersion
	}

	src, err := xproto.NewWindowId(conn)
	if err != nil {
		return false, err
	}
	if err := xproto.CreateWindowChecked(conn, 0, src, root, -10, -10, 1, 1, 0, xproto.WindowClassInputOnly, 0,
		xproto.CwEventMask, []uint32{xproto.EventMaskPropertyChange}).Check(); err != nil {
		return false, err
	}
	defer xproto.DestroyWindow(conn, src)

	events := make(chan xgb.Event, 64)
	done := make(chan struct{})
	defer close(done) // before conn.Close (deferred earlier), so the pump never blocks on a send
	go func() {
		for {
			ev, err := conn.WaitForEvent()
			if ev == nil && err == nil {
				return // connection closed
			}
			if ev == nil {
				continue
			}
			select {
			case events <- ev:
			case <-done:
				return
			}
		}
	}()

	ts := xdndServerTime(conn, src, a.timeProp, events)
	if err := xproto.SetSelectionOwnerChecked(conn, src, a.selection, ts).Check(); err != nil {
		return false, err
	}
	dest := target
	if proxy != 0 {
		dest = proxy // the window field still names the target (XDND spec)
	}
	send := func(typ xproto.Atom, d [5]uint32) error {
		ev := xproto.ClientMessageEvent{Format: 32, Window: target, Type: typ, Data: xproto.ClientMessageDataUnionData32New(d[:])}
		return xproto.SendEventChecked(conn, false, dest, 0, string(ev.Bytes())).Check()
	}
	uris := []byte(strings.Join(fileURIs(paths), "\r\n") + "\r\n")
	served := false
	serve := func(r xproto.SelectionRequestEvent) {
		prop := r.Property
		if prop == 0 {
			prop = r.Target
		}
		n := xproto.SelectionNotifyEvent{Time: r.Time, Requestor: r.Requestor, Selection: r.Selection, Target: r.Target, Property: xproto.AtomNone}
		if r.Selection == a.selection && r.Owner == src {
			switch r.Target {
			case a.targets:
				buf := make([]byte, 8)
				binary.LittleEndian.PutUint32(buf[0:], uint32(a.targets))
				binary.LittleEndian.PutUint32(buf[4:], uint32(a.uriList))
				if xproto.ChangePropertyChecked(conn, xproto.PropModeReplace, r.Requestor, prop, xproto.AtomAtom, 32, 2, buf).Check() == nil {
					n.Property = prop
				}
			case a.uriList:
				if xproto.ChangePropertyChecked(conn, xproto.PropModeReplace, r.Requestor, prop, a.uriList, 8, uint32(len(uris)), uris).Check() == nil {
					n.Property = prop
					served = true
				}
			}
		}
		_ = xproto.SendEventChecked(conn, false, r.Requestor, 0, string(n.Bytes())).Check()
	}
	fromTarget := func(e xproto.ClientMessageEvent, typ xproto.Atom) bool {
		return e.Type == typ && len(e.Data.Data32) >= 2 && xproto.Window(e.Data.Data32[0]) == target
	}

	pos := uint32(uint16(px))<<16 | uint32(uint16(py))
	if err := send(a.enter, [5]uint32{uint32(src), version << 24, uint32(a.uriList), 0, 0}); err != nil {
		return false, err
	}
	if err := send(a.position, [5]uint32{uint32(src), 0, pos, uint32(ts), uint32(a.actionCopy)}); err != nil {
		return false, err
	}

	accepted := false
	statusDeadline := time.NewTimer(xdndStatusTimeout)
	defer statusDeadline.Stop()
waitStatus:
	for {
		select {
		case ev := <-events:
			switch e := ev.(type) {
			case xproto.ClientMessageEvent:
				if fromTarget(e, a.status) {
					if e.Data.Data32[1]&1 == 1 {
						accepted = true
						break waitStatus
					}
					// A refusal can be followed by an accept once the window has looked at
					// the list (it may ask for it first): wait a little longer.
					statusDeadline.Reset(700 * time.Millisecond)
				}
			case xproto.SelectionRequestEvent:
				serve(e)
			}
		case <-statusDeadline.C:
			break waitStatus
		}
	}
	if !accepted {
		_ = send(a.leave, [5]uint32{uint32(src), 0, 0, 0, 0})
		return false, nil
	}
	if err := send(a.drop, [5]uint32{uint32(src), 0, uint32(ts), 0, 0}); err != nil {
		return false, err
	}

	finishDeadline := time.After(xdndFinishTimeout)
	for {
		select {
		case ev := <-events:
			switch e := ev.(type) {
			case xproto.ClientMessageEvent:
				if fromTarget(e, a.finished) {
					// From version 5 bit 0 says whether the drop was taken.
					if version >= 5 && e.Data.Data32[1]&1 == 0 && !served {
						return false, nil
					}
					return true, nil
				}
			case xproto.SelectionRequestEvent:
				serve(e)
			}
		case <-finishDeadline:
			return served, nil // the window took the list but never said it finished
		}
	}
}

// findXdndTarget walks from the root down the windows under the point to the first one that is
// XDND-aware (a WM frame is not; the application window inside it is).
func findXdndTarget(conn *xgb.Conn, root xproto.Window, a xdndAtomSet, px, py int16) (target xproto.Window, version uint32, proxy xproto.Window) {
	aware := func(w xproto.Window) (uint32, bool) {
		rep, err := xproto.GetProperty(conn, false, w, a.aware, xproto.AtomAtom, 0, 1).Reply()
		if err != nil || rep == nil || rep.Format != 32 || len(rep.Value) < 4 {
			return 0, false
		}
		return binary.LittleEndian.Uint32(rep.Value), true
	}
	w := root
	for depth := 0; depth < 40; depth++ {
		if w != root {
			if v, ok := aware(w); ok {
				target, version = w, v
				break
			}
		}
		rep, err := xproto.TranslateCoordinates(conn, root, w, px, py).Reply()
		if err != nil || rep == nil || rep.Child == 0 {
			if v, ok := aware(w); ok { // a desktop drawn on the root window itself
				target, version = w, v
			}
			break
		}
		w = rep.Child
	}
	if target == 0 {
		return 0, 0, 0
	}
	if rep, err := xproto.GetProperty(conn, false, target, a.proxy, xproto.AtomWindow, 0, 1).Reply(); err == nil && rep != nil && rep.Format == 32 && len(rep.Value) >= 4 {
		proxy = xproto.Window(binary.LittleEndian.Uint32(rep.Value))
	}
	return target, version, proxy
}

// xdndServerTime gets a server timestamp (a zero-length property append reports one), which the
// drop and the selection must carry; CurrentTime when the server does not answer in time.
func xdndServerTime(conn *xgb.Conn, win xproto.Window, prop xproto.Atom, events <-chan xgb.Event) xproto.Timestamp {
	if xproto.ChangePropertyChecked(conn, xproto.PropModeAppend, win, prop, xproto.AtomString, 8, 0, nil).Check() != nil {
		return xproto.TimeCurrentTime
	}
	deadline := time.After(time.Second)
	for {
		select {
		case ev := <-events:
			if pn, ok := ev.(xproto.PropertyNotifyEvent); ok && pn.Window == win && pn.Atom == prop {
				return pn.Time
			}
		case <-deadline:
			return xproto.TimeCurrentTime
		}
	}
}
