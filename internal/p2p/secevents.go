package p2p

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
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

	maxSecurityEvents   = 200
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
	Seq         uint64    `json:"seq"`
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
		if len(ev) > maxSecurityEvents {
			ev = ev[len(ev)-maxSecurityEvents:]
		}
		l.events = ev
		for _, e := range ev {
			if e.Seq > l.seq {
				l.seq = e.Seq
			}
		}
	}
}

func (l *securityLog) add(e SecurityEvent) SecurityEvent {
	l.mu.Lock()
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	// Repeated warnings (a heartbeat every 30s against a bad server) are logged once per 10 minutes.
	if e.Kind != secEventIncoming && e.Kind != secEventRefused {
		for i := len(l.events) - 1; i >= 0; i-- {
			p := l.events[i]
			if e.Time.Sub(p.Time) > 10*time.Minute {
				break
			}
			if p.Kind == e.Kind && p.Detail == e.Detail && p.DeviceID == e.DeviceID && p.RemoteAddr == e.RemoteAddr {
				l.mu.Unlock()
				return p
			}
		}
	}
	l.seq++
	e.Seq = l.seq
	l.events = append(l.events, e)
	if len(l.events) > maxSecurityEvents {
		l.events = append([]SecurityEvent(nil), l.events[len(l.events)-maxSecurityEvents:]...)
	}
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
	return e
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
	e = n.secLog.add(e)
	n.logger.Info("security event", "kind", e.Kind, "device_id", e.DeviceID, "remote", e.RemoteAddr, "detail", e.Detail)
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
