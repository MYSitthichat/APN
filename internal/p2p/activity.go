package p2p

import (
	"time"

	"relayvpn/internal/remote"
)

// The activity log records one entry when a device starts using the screen or the Terminal and
// one when it stops, with how long it took. The viewer opens new streams all the time (codec
// fallbacks, reconnects after a network change), so streams of one kind that follow each other
// within activityGrace count as one use.

var activityGrace = 90 * time.Second

type activitySpan struct {
	open   int
	since  time.Time
	ended  time.Time
	detail string
	gen    int
}

func (n *Node) activityStart(p *connectedPeer, kind, detail string) {
	now := time.Now().UTC()
	p.actMu.Lock()
	if p.spans == nil {
		p.spans = map[string]*activitySpan{}
	}
	s := p.spans[kind]
	if s == nil {
		s = &activitySpan{}
		p.spans[kind] = s
	}
	fresh := s.open == 0 && (s.since.IsZero() || now.Sub(s.ended) > activityGrace)
	if fresh {
		s.since, s.detail = now, detail
	}
	s.open++
	s.gen++
	p.actMu.Unlock()
	if fresh {
		n.recordActivity(SecurityEvent{Kind: kind, DeviceID: p.deviceID, Name: p.name,
			RemoteAddr: p.remoteAddr, Transport: p.transport, Fingerprint: p.fingerprint, Detail: detail})
	}
}

func (n *Node) activityEnd(p *connectedPeer, kind string) {
	p.actMu.Lock()
	s := p.spans[kind]
	if s == nil || s.open == 0 {
		p.actMu.Unlock()
		return
	}
	s.open--
	if s.open > 0 {
		p.actMu.Unlock()
		return
	}
	s.ended = time.Now().UTC()
	gen := s.gen
	p.actMu.Unlock()
	time.AfterFunc(activityGrace, func() {
		p.actMu.Lock()
		if p.spans[kind] != s || s.open > 0 || s.gen != gen {
			p.actMu.Unlock()
			return // used again meanwhile: still the same use
		}
		since, ended, detail := s.since, s.ended, s.detail
		delete(p.spans, kind)
		p.actMu.Unlock()
		n.recordActivity(SecurityEvent{Time: ended, Kind: secEventSessionEnd, DeviceID: p.deviceID, Name: p.name,
			RemoteAddr: p.remoteAddr, Transport: p.transport, Fingerprint: p.fingerprint,
			Detail: kind + ":" + detail, DurationS: int64(ended.Sub(since).Round(time.Second) / time.Second)})
	})
}

// fileActivity logs one file operation of a connected device.
func (n *Node) fileActivity(p *connectedPeer) func(remote.FileOp) {
	return func(op remote.FileOp) {
		n.recordActivity(SecurityEvent{Kind: secEventFile, DeviceID: p.deviceID, Name: p.name,
			RemoteAddr: p.remoteAddr, Transport: p.transport, Fingerprint: p.fingerprint,
			Detail: op.Action, Path: op.Path, Bytes: op.Bytes, Error: op.Err})
	}
}
