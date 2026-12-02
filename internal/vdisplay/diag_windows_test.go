//go:build windows

package vdisplay

import (
	"os"
	"testing"
	"time"
)

// Installs, turns on and off, and removes the virtual display on this machine. Opt-in only:
// APN_VDD_DIAG=1 (needs an elevated shell).
func TestDiagVirtualDisplayLifecycle(t *testing.T) {
	if os.Getenv("APN_VDD_DIAG") != "1" {
		t.Skip("set APN_VDD_DIAG=1 to install the virtual display on this machine")
	}
	t.Logf("before: %+v", GetStatus())
	start := time.Now()
	if err := Install(); err != nil {
		t.Fatalf("install: %v", err)
	}
	t.Logf("installed in %v", time.Since(start).Round(time.Millisecond))
	for i := 0; i < 20; i++ {
		time.Sleep(500 * time.Millisecond)
		if st := GetStatus(); st.Enabled {
			break
		}
	}
	t.Logf("after install: %+v", GetStatus())
	if os.Getenv("APN_VDD_KEEP") == "1" {
		return
	}
	if err := SetEnabled(false); err != nil {
		t.Errorf("disable: %v", err)
	}
	t.Logf("after disable: %+v", GetStatus())
	if err := SetEnabled(true); err != nil {
		t.Errorf("enable: %v", err)
	}
	time.Sleep(2 * time.Second)
	t.Logf("after enable: %+v", GetStatus())
	if err := Uninstall(); err != nil {
		t.Errorf("uninstall: %v", err)
	}
	t.Logf("after uninstall: %+v", GetStatus())
}

// Removes a virtual display left by APN_VDD_KEEP=1. Opt-in: APN_VDD_DIAG_UNINSTALL=1.
func TestDiagVirtualDisplayUninstall(t *testing.T) {
	if os.Getenv("APN_VDD_DIAG_UNINSTALL") != "1" {
		t.Skip("set APN_VDD_DIAG_UNINSTALL=1")
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	t.Logf("after uninstall: %+v", GetStatus())
}
