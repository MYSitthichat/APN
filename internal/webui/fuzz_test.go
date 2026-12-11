package webui

import (
	"path/filepath"
	"strings"
	"testing"
)

// Names in a remote listing are chosen by the other machine. Whatever safeName accepts must
// stay a direct child of the destination folder.
func FuzzSafeName(f *testing.F) {
	for _, s := range []string{"a.txt", "..", "../x", `..\x`, "a:b", "CON", "nul.txt", "x\x00y", "/etc", `C:\x`, "ไฟล์.txt", " ", "a/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if !safeName(name) {
			return
		}
		dir := filepath.Join(t.TempDir(), "dest")
		joined := filepath.Join(dir, name)
		if filepath.Dir(joined) != dir {
			t.Fatalf("safeName(%q) accepted a name that lands in %q", name, filepath.Dir(joined))
		}
		if strings.ContainsAny(name, `/\`+"\x00") {
			t.Fatalf("safeName(%q) accepted a separator or NUL", name)
		}
	})
}
