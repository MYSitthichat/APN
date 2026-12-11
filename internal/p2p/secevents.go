package p2p

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

// Security events: who came in, who was refused, and anything that looks like interception
// (a host certificate that changed, a forced downgrade, a rendezvous server whose signing key
// changed). The last maxSecurityEvents are kept in a file next to the config so the owner can
// look back after a restart, and the UI raises the important ones as they happen.

const (
	secEventIncoming       = "incoming"        // someone connected to this machine
	secEventRefused        = "refused"         // wrong password, owner declined or timed out
	secEventLockedOut      = "locked_out"      // refused because of too many wrong passwords
	secEventFingerprint    = "fingerprint"     // a known device showed a different certificate
	secEventDowngrade      = "downgrade"       // the 443 path was pushed onto the unencrypted endpoint
	secEventRendezvousKey  = "rendezvous_key"  // the rendezvous server's signing key did not match
	secEventRendezvousSign = "rendezvous_sign" // a rendezvous answer was unsigned or badly signed

	// Activity of a device that came in (off with the activity-log switch).
	secEventScreen     = "screen"      // opened the screen (Detail: control or view)
	secEventTerminal   = "terminal"    // opened the Terminal
	secEventSessionEnd = "session_end" // a screen, Terminal or file session ended (Detail: which; Duration)
	secEventFile       = "file"        // a file operation (Detail: download, upload, mkdir, delete)

	maxSecurityEvents   = 2000
	securityEventsKeep  = 30 * 24 * time.Hour
	securityEventsFile  = "security-events.json"
	securityEventsFlush = 2 * time.Second
)

// SecurityEvent is one entry of the access and security log.
type SecurityEvent struct {
	Time        time.Time `json:"time"`
	Kind        string    `json:"kind"`
	DeviceID    string    `json:"device_id,omitempty"`
	Name        string    `json:"name,omitempty"`
	RemoteAddr  string    `json:"remote_addr,omitempty"`
	Transport   string    `json:"transport,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	Path        string    `json:"path,omitempty"`
	Bytes       int64     `json:"bytes,omitempty"`
	DurationS   int64     `json:"duration_s,omitempty"`
	Error       string    `json:"error,omitempty"`
	Seq         uint64    `json:"seq"`
	// Count > 1: the same refusal from the same source repeated, last at Last.
	Count int       `json:"count,omitempty"`
	Last  time.Time `json:"last,omitempty"`
}

// noise reports refusals: anyone on the Internet can cause them, so they are merged per source
// and kept to maxNoiseEvents, and cannot push connections and activity out of the log.
func (e SecurityEvent) noise() bool {
	return e.Kind == secEventRefused || e.Kind == secEventLockedOut
}

const maxNoiseEvents = 300

// clip caps the fields that come from the other device (its name can be anything it likes).
func (e *SecurityEvent) clip() {
	c := func(s *string, n int) {
		if len(*s) > n {
			cut := n
			for cut > 0 && !utf8.RuneStart((*s)[cut]) {
				cut--
			}
			*s = (*s)[:cut] + "…"
		}
	}
	c(&e.DeviceID, 32)
	c(&e.Name, 128)
	c(&e.RemoteAddr, 128)
	c(&e.Transport, 64)
	c(&e.Fingerprint, 80)
	c(&e.Detail, 512)
	c(&e.Path, 1024)
	c(&e.Error, 512)
}

// activity reports entries that record what a device did here (not security warnings).
func (e SecurityEvent) activity() bool {
	switch e.Kind {
	case secEventScreen, secEventTerminal, secEventSessionEnd, secEventFile:
		return true
	}
	return false
}

// pruneOld drops events older than securityEventsKeep and beyond maxSecurityEvents.
func pruneOld(ev []SecurityEvent, now time.Time) []SecurityEvent {
	cut := 0
	for cut < len(ev) && now.Sub(ev[cut].Time) > securityEventsKeep {
		cut++
	}
	if len(ev)-cut > maxSecurityEvents {
		cut = len(ev) - maxSecurityEvents
	}
	if cut > 0 {
		ev = append([]SecurityEvent(nil), ev[cut:]...)
	}
	// Refusals beyond maxNoiseEvents go first, oldest first.
	noise := 0
	for _, e := range ev {
		if e.noise() {
			noise++
		}
	}
	if noise <= maxNoiseEvents {
		return ev
	}
	drop := noise - maxNoiseEvents
	kept := ev[:0:0]
	for _, e := range ev {
		if drop > 0 && e.noise() {
			drop--
			continue
		}
		kept = append(kept, e)
	}
	return kept
}

// alert reports events the owner should see right away.
func (e SecurityEvent) alert() bool {
	switch e.Kind {
	case secEventIncoming, secEventLockedOut, secEventFingerprint, secEventDowngrade, secEventRendezvousKey, secEventRendezvousSign:
		return true
	}
	return false
}

// Interception reports events that suggest someone in the middle of the connection.
func (e SecurityEvent) Interception() bool {
	switch e.Kind {
	case secEventFingerprint, secEventDowngrade, secEventRendezvousKey, secEventRendezvousSign:
		return true
	}
	return false
}

type securityLog struct {
	mu      sync.Mutex
	events  []SecurityEvent
	seq     uint64
	path    string
	dirty   bool
	flushOn bool
	onAlert func(SecurityEvent)
}

func (l *securityLog) load(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.path = path
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var ev []SecurityEvent
	if json.Unmarshal(b, &ev) == nil {
		ev = pruneOld(ev, time.Now().UTC())
		l.events = ev
		for _, e := range ev {
			if e.Seq > l.seq {
				l.seq = e.Seq
			}
		}
	}
}

func (l *securityLog) add(e SecurityEvent) (SecurityEvent, bool) {
	l.mu.Lock()
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.clip()
	// Repeated refusals from one source (its address without the port, an IPv6 /64) within
	// 10 minutes become one entry with a count.
	if e.noise() {
		src := authKey(e.RemoteAddr)
		for i := len(l.events) - 1; i >= 0; i-- {
			p := &l.events[i]
			if e.Time.Sub(p.Time) > 10*time.Minute {
				break
			}
			if p.Kind == e.Kind && authKey(p.RemoteAddr) == src && p.DeviceID == e.DeviceID {
				if p.Count == 0 {
					p.Count = 1
				}
				p.Count++
				p.Last = e.Time
				p.Detail = e.Detail
				l.dirty = true
				merged := *p
				l.mu.Unlock()
				return merged, false
			}
		}
	}
	// Repeated warnings (a heartbeat every 30s against a bad server) are logged once per 10 minutes.
	if e.Kind != secEventIncoming && !e.noise() && !e.activity() {
		for i := len(l.events) - 1; i >= 0; i-- {
			p := l.events[i]
			if e.Time.Sub(p.Time) > 10*time.Minute {
				break
			}
			if p.Kind == e.Kind && p.Detail == e.Detail && p.DeviceID == e.DeviceID && p.RemoteAddr == e.RemoteAddr {
				l.mu.Unlock()
				return p, false
			}
		}
	}
	l.seq++
	e.Seq = l.seq
	l.events = pruneOld(append(l.events, e), e.Time)
	l.dirty = true
	if l.path != "" && !l.flushOn {
		l.flushOn = true
		time.AfterFunc(securityEventsFlush, l.flush)
	}
	alert := l.onAlert
	l.mu.Unlock()
	if alert != nil && e.alert() {
		go alert(e)
	}
	return e, true
}

func (l *securityLog) flush() {
	l.mu.Lock()
	l.flushOn = false
	if !l.dirty || l.path == "" {
		l.mu.Unlock()
		return
	}
	b, err := json.MarshalIndent(l.events, "", "  ")
	path := l.path
	l.dirty = false
	l.mu.Unlock()
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

// recent returns the newest events first, at most limit.
func (l *securityLog) recent(limit int) []SecurityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]SecurityEvent, 0, min(limit, len(l.events)))
	for i := len(l.events) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, l.events[i])
	}
	return out
}

func (l *securityLog) clear() {
	l.mu.Lock()
	l.events = nil
	l.dirty = true
	l.mu.Unlock()
	l.flush()
}

// recordSecurityEvent adds an event to the access and security log.
func (n *Node) recordSecurityEvent(e SecurityEvent) {
	e, isNew := n.secLog.add(e)
	if isNew { // repeats are counted in the entry, not written to the program log again
		n.logger.Info("security event", "kind", e.Kind, "device_id", e.DeviceID, "remote", e.RemoteAddr, "detail", e.Detail)
	}
}

// recordActivity logs what a device did here, unless the owner turned the activity log off.
func (n *Node) recordActivity(e SecurityEvent) {
	n.mu.RLock()
	off := n.cfg.ActivityLogOff
	n.mu.RUnlock()
	if off {
		return
	}
	n.recordSecurityEvent(e)
}

// SetActivityLog turns the activity log (screen, Terminal and file use) on or off. Turning it
// off also removes the activity already logged; connections and security warnings stay.
func (n *Node) SetActivityLog(on bool) {
	n.mu.Lock()
	n.cfg.ActivityLogOff = !on
	n.persistConfigLocked()
	n.mu.Unlock()
	if !on {
		l := &n.secLog
		l.mu.Lock()
		kept := l.events[:0:0]
		for _, e := range l.events {
			if !e.activity() {
				kept = append(kept, e)
			}
		}
		l.events = kept
		l.dirty = true
		l.mu.Unlock()
		l.flush()
	}
}

// SecurityEvents returns the newest access and security events first.
func (n *Node) SecurityEvents(limit int) []SecurityEvent {
	if limit <= 0 || limit > maxSecurityEvents {
		limit = maxSecurityEvents
	}
	return n.secLog.recent(limit)
}

// ClearSecurityEvents empties the access and security log.
func (n *Node) ClearSecurityEvents() { n.secLog.clear() }

// SetOnSecurityAlert registers a callback (run in its own goroutine) for events the owner
// should see at once: someone connected, a lockout, or signs of interception.
func (n *Node) SetOnSecurityAlert(fn func(SecurityEvent)) {
	n.secLog.mu.Lock()
	n.secLog.onAlert = fn
	n.secLog.mu.Unlock()
}

func securityEventsPath(configPath string) string {
	if configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(configPath), securityEventsFile)
}
