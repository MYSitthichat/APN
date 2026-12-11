package p2p

import (
	"strings"
	"testing"
)

// Parsers fed by other machines or pasted by the user: malformed input must give an error or
// a refusal, never a panic.

func FuzzDecodeTicket(f *testing.F) {
	f.Add(EncodeTicket(PeerTicket{PeerID: "a", Fingerprint: "ff"}))
	f.Add("RVPN1-")
	f.Add("RVPN1-e30")
	f.Add("garbage")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = DecodeTicket(s)
	})
}

// VPN packets from a connected peer go through parseIPv4 before they reach the TUN device.
func FuzzParseIPv4(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2})
	f.Add([]byte{0x4f, 0, 0, 20})
	f.Add([]byte{0x46, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 1, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseIPv4(b)
	})
}

// A device ID typed or pasted by the user: the result is ASCII digits only.
func FuzzNormalizeDeviceID(f *testing.F) {
	f.Add("123 456 789")
	f.Add("๑๒๓๔๕๖๗๘๙")
	f.Add("abc")
	f.Fuzz(func(t *testing.T, s string) {
		got := NormalizeDeviceID(s)
		if strings.Trim(got, "0123456789") != "" {
			t.Fatalf("NormalizeDeviceID(%q) = %q", s, got)
		}
	})
}
