//go:build windows

package remote

import (
	"slices"
	"testing"
)

func TestDropFilesRoundTrip(t *testing.T) {
	paths := []string{`C:\Users\a\Desktop\report.pdf`, `D:\งาน\รูป ภาพ`, `\\server\share\x.txt`}
	if got := parseDropFiles(dropFilesBytes(paths)); !slices.Equal(got, paths) {
		t.Errorf("round trip: got %q, want %q", got, paths)
	}
	// An ANSI list (fWide = 0), as old programs write it.
	ansi := append(make([]byte, 20), []byte("C:\\a.txt\x00C:\\b.txt\x00\x00")...)
	ansi[0] = 20
	if got := parseDropFiles(ansi); !slices.Equal(got, []string{`C:\a.txt`, `C:\b.txt`}) {
		t.Errorf("ANSI list: got %q", got)
	}
	for _, bad := range [][]byte{nil, make([]byte, 19), {200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}} {
		if got := parseDropFiles(bad); len(got) != 0 {
			t.Errorf("malformed block gave %q", got)
		}
	}
}
