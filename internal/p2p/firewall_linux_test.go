//go:build linux

package p2p

import "testing"

func TestUFWActive(t *testing.T) {
	cases := map[string]bool{
		"Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n": true,
		"Status: inactive\n": false,
		"":                   false,
		"ERROR: You need to be root to run this script\n": false,
		// A rule comment must not count as the status line.
		"Status: inactive\n443/udp ALLOW Anywhere # Status: active\n": false,
	}
	for in, want := range cases {
		if got := ufwActive(in); got != want {
			t.Errorf("ufwActive(%q) = %v, want %v", in, got, want)
		}
	}
}
