package p2p

import (
	"context"
	"sync"
	"time"

	"relayvpn/internal/vdisplay"
)

// Virtual display: a machine with no active monitor gets one, so remote sessions capture a real
// GPU-composed desktop (Windows without a monitor composes slowly or only a 1024x768 fallback).
// Turned on by the user; the virtual monitor is switched on only while no physical monitor is
// active and off again as soon as one is, so a machine with monitors never sees it.

// VirtualDisplayInfo is the virtual display setting and state for the UI.
type VirtualDisplayInfo struct {
	On        bool   `json:"on"` // the user turned the feature on
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Enabled   bool   `json:"enabled"` // the virtual monitor is on right now
	Physical  int    `json:"physical"`
	Error     string `json:"error,omitempty"`
}

const (
	vdCheckEvery = 5 * time.Second
	// vdInstallRetry spaces install attempts, also after one that reported success: a driver
	// that installs but does not show up must not be reinstalled every vdCheckEvery.
	vdInstallRetry = 10 * time.Minute
)

type vdController struct {
	// op serialises every change to the driver (the loop and the UI switch): without it the
	// switch could uninstall while the loop was already installing, leaving the driver
	// installed with the feature off.
	op sync.Mutex

	mu      sync.Mutex // guards the fields below
	status  vdisplay.Status
	lastErr string
	retryAt time.Time // next install/uninstall attempt
	// switchRetryAt spaces enable/disable attempts after one failed; separate from retryAt so a
	// fresh install does not hold back switching off when a monitor is plugged in.
	switchRetryAt time.Time
	wake          chan struct{}
}

func (n *Node) vd() *vdController {
	n.vdOnce.Do(func() { n.vdCtl = &vdController{wake: make(chan struct{}, 1)} })
	return n.vdCtl
}

// virtualDisplayInfoLocked is the snapshot field (n.mu held; reads only the cached state).
func (n *Node) virtualDisplayInfoLocked() VirtualDisplayInfo {
	c := n.vd()
	c.mu.Lock()
	defer c.mu.Unlock()
	return VirtualDisplayInfo{
		On:        n.cfg.VirtualDisplay,
		Supported: vdisplay.Supported(),
		Installed: c.status.Installed,
		Enabled:   c.status.Enabled,
		Physical:  c.status.Physical,
		Error:     c.lastErr,
	}
}

// SetVirtualDisplay turns the feature on or off. Off removes the driver first and is saved only
// once that worked, so the switch never shows off while the driver is still installed.
func (n *Node) SetVirtualDisplay(on bool) error {
	if on && !vdisplay.Supported() {
		return vdisplay.ErrUnsupported
	}
	c := n.vd()
	c.op.Lock()
	cleanupErr := ""
	if !on && vdisplay.Supported() {
		if st := vdisplay.GetStatus(); st.Installed && st.Owned {
			if err := vdisplay.Uninstall(); err != nil {
				if vdisplay.GetStatus().Installed {
					// The device is still there: the switch stays on.
					c.op.Unlock()
					c.mu.Lock()
					c.lastErr = err.Error()
					c.mu.Unlock()
					return err
				}
				// The device is gone, only cleanup (package, folder) failed: the feature is off.
				cleanupErr = err.Error()
				n.logger.Warn("virtual display removed, cleanup incomplete", "err", err)
			} else {
				n.logger.Info("virtual display removed")
			}
		}
	}
	n.mu.Lock()
	n.cfg.VirtualDisplay = on
	n.persistConfigLocked()
	n.mu.Unlock()
	c.mu.Lock()
	c.lastErr = cleanupErr
	c.retryAt = time.Time{}
	c.switchRetryAt = time.Time{}
	c.mu.Unlock()
	c.op.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}

func (n *Node) virtualDisplayLoop(ctx context.Context) {
	if !vdisplay.Supported() {
		return
	}
	c := n.vd()
	t := time.NewTicker(vdCheckEvery)
	defer t.Stop()
	for {
		n.syncVirtualDisplay(c)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.wake:
		}
	}
}

// syncVirtualDisplay switches the virtual monitor on when no physical monitor is active and off
// when one is. The driver is installed the first time it is needed, and removed when the
// feature is off but a driver is still there (an earlier removal failed).
func (n *Node) syncVirtualDisplay(c *vdController) {
	c.op.Lock()
	defer c.op.Unlock()
	n.mu.RLock()
	want := n.cfg.VirtualDisplay
	n.mu.RUnlock()
	st := vdisplay.GetStatus()
	c.mu.Lock()
	waitRetry := time.Now().Before(c.retryAt)
	waitSwitch := time.Now().Before(c.switchRetryAt)
	c.mu.Unlock()
	var err error
	foreign := ""
	switch {
	case st.Installed && !st.Owned:
		// Someone installed this driver themselves: leave it alone (and do not log every tick).
		if want {
			foreign = vdisplay.ErrForeignDriver.Error()
		}
	case !want && st.Installed:
		if waitRetry {
			break
		}
		if err = vdisplay.Uninstall(); err == nil {
			n.logger.Info("virtual display removed: the feature is off")
		}
		c.mu.Lock()
		c.retryAt = time.Now().Add(vdInstallRetry)
		c.mu.Unlock()
	case !want:
	case st.Physical == 0 && !st.Installed:
		if waitRetry {
			break
		}
		if err = vdisplay.Install(); err == nil {
			n.logger.Info("virtual display installed: no physical monitor is active")
		}
		c.mu.Lock()
		c.retryAt = time.Now().Add(vdInstallRetry)
		c.mu.Unlock()
	case waitSwitch:
		// The last enable/disable failed: try again only after vdInstallRetry, not every tick.
	case st.Physical == 0 && !st.Enabled:
		if err = vdisplay.SetEnabled(true); err == nil {
			n.logger.Info("virtual display on: no physical monitor is active")
		}
	case st.Physical > 0 && st.Enabled:
		if err = vdisplay.SetEnabled(false); err == nil {
			n.logger.Info("virtual display off: a physical monitor is active", "monitors", st.Physical)
		}
	}
	if err != nil {
		c.mu.Lock()
		c.switchRetryAt = time.Now().Add(vdInstallRetry)
		c.mu.Unlock()
	}
	if err != nil {
		n.logger.Warn("virtual display", "err", err)
	}
	st = vdisplay.GetStatus()
	c.mu.Lock()
	c.status = st
	switch {
	case err != nil:
		c.lastErr = err.Error()
	case foreign != "":
		c.lastErr = foreign
	case st.Error != "":
		c.lastErr = st.Error
	case !waitRetry && !waitSwitch:
		c.lastErr = ""
	}
	c.mu.Unlock()
}
