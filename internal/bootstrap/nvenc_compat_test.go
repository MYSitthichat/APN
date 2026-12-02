package bootstrap

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNVIDIADriverVersionFromProc(t *testing.T) {
	root := t.TempDir()
	if v := nvidiaDriverVersionAt(root); v != "" {
		t.Fatalf("no driver: got %q", v)
	}
	p := filepath.Join(root, "proc/driver/nvidia/version")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"NVRM version: NVIDIA UNIX x86_64 Kernel Module  570.133.07  Fri Mar 14 13:12:07 UTC 2025\nGCC version: gcc 13\n":     "570.133.07",
		"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  595.44  Release Build  (dvs-builder@U16)  Tue Oct 7 2026\n": "595.44",
	} {
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := nvidiaDriverVersionAt(root); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Drivers too old for the main FFmpeg get the newest build that still works with them.
func TestNVENCCompatChoice(t *testing.T) {
	for driver, want := range map[string]string{
		"":           "",
		"621.40":     "",
		"610.00":     "",
		"609.99":     "8.1",
		"595.44":     "8.1",
		"570.133.07": "8.1",
		"570":        "8.1",
		"565.77":     "7.1",
		"535.288.01": "7.1",
		"470.57.02":  "7.1",
		"470.42.01":  "",
		"390.157":    "",
	} {
		got := ""
		if b := nvencCompatFor(driver); b != nil {
			got = b.Name
		}
		if got != want {
			t.Errorf("driver %q: got %q, want %q", driver, got, want)
		}
	}
}
