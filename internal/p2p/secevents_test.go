package p2p

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Refusals from one source merge into one entry (whatever its port), and a flood of refusals
// from many sources cannot push connections out of the log.
func TestSecurityLogMergesAndCapsRefusals(t *testing.T) {
	var l securityLog
	now := time.Now().UTC()
	l.add(SecurityEvent{Time: now, Kind: secEventIncoming, DeviceID: "111222333"})
	for i := 0; i < 5; i++ {
		_, isNew := l.add(SecurityEvent{Time: now.Add(time.Duration(i) * time.Second), Kind: secEventRefused,
			RemoteAddr: fmt.Sprintf("203.0.113.5:%d", 40000+i), Detail: "wrong"})
		if isNew != (i == 0) {
			t.Fatalf("refusal %d new=%v", i, isNew)
		}
	}
	if len(l.events) != 2 || l.events[1].Count != 5 {
		t.Fatalf("refusals not merged: %+v", l.events)
	}

	for i := 0; i < 3*maxNoiseEvents; i++ {
		l.add(SecurityEvent{Time: now.Add(time.Minute), Kind: secEventRefused, RemoteAddr: fmt.Sprintf("10.%d.%d.1:1", i/250, i%250)})
	}
	noise := 0
	for _, e := range l.events {
		if e.noise() {
			noise++
		}
	}
	if noise != maxNoiseEvents || l.events[0].Kind != secEventIncoming {
		t.Fatalf("noise=%d first=%s; want %d and the connection kept", noise, l.events[0].Kind, maxNoiseEvents)
	}

	e, _ := l.add(SecurityEvent{Kind: secEventIncoming, Name: strings.Repeat("ก", 500)})
	if len(e.Name) > 140 || !strings.HasSuffix(e.Name, "…") {
		t.Fatalf("name not clipped: %d bytes", len(e.Name))
	}
}
