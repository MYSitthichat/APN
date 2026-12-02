//go:build windows

package vdisplay

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed driver/MttVDD.inf driver/MttVDD.dll driver/mttvdd.cat driver/LICENSE.txt
var driverFS embed.FS

const (
	hardwareID = `Root\MttVDD`
	// The driver reads its folder from here (default C:\VirtualDisplayDriver) and loads
	// vdd_settings.xml from that folder when it starts.
	settingsKey = `SOFTWARE\MikeTheTech\VirtualDisplayDriver`
)

// GUID_DEVCLASS_DISPLAY {4d36e968-e325-11ce-bfc1-08002be10318}
var displayClass = windows.GUID{Data1: 0x4d36e968, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

var (
	newdev                                 = windows.NewLazySystemDLL("newdev.dll")
	procUpdateDriverForPlugAndPlayDevicesW = newdev.NewProc("UpdateDriverForPlugAndPlayDevicesW")
	setupapi                               = windows.NewLazySystemDLL("setupapi.dll")
	procSetupUninstallOEMInfW              = setupapi.NewProc("SetupUninstallOEMInfW")
	user32                                 = windows.NewLazySystemDLL("user32.dll")
	procEnumDisplayDevicesW                = user32.NewProc("EnumDisplayDevicesW")
)

var mu sync.Mutex

// Supported reports whether this OS can get a virtual display from APN (64-bit Windows 10/11).
func Supported() bool { return runtime.GOARCH == "amd64" }

// dataDir holds the driver files APN installs from and the driver's settings. It sits directly
// in ProgramData and is recreated with protectedDirSDDL on every install (makeProtectedDir).
func dataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "APN Virtual Display")
}

// protectedDirSDDL: SYSTEM and Administrators have full control, everyone else may only read,
// and nothing is inherited from ProgramData, where every user may create files and folders.
const protectedDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;WD)"

// makeProtectedDir recreates dir with protectedDirSDDL. Whatever is there is removed first: a
// folder a user created before APN (their own, a junction, or holding links) could redirect
// what SYSTEM writes, or let them swap the driver package or plant files the driver reads
// (user_edid.bin, option.txt, adapter.txt). CreateDirectory either makes the folder with this
// DACL or fails, so nothing can be slipped in between.
func makeProtectedDir(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove old %s: %w", dir, err)
	}
	sd, err := windows.SecurityDescriptorFromString(protectedDirSDDL)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, &sa); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

// settingsXML: one monitor, 1920x1080 first (the mode Windows picks for a new monitor), the
// usual desktop sizes, 60 Hz.
const settingsXML = `<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
    <monitors>
        <count>1</count>
    </monitors>
    <gpu>
        <friendlyname>default</friendlyname>
    </gpu>
    <global>
        <g_refresh_rate>60</g_refresh_rate>
    </global>
    <resolutions>
        <resolution><width>1920</width><height>1080</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>1280</width><height>720</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>1366</width><height>768</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>1600</width><height>900</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>1920</width><height>1200</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>2560</width><height>1440</height><refresh_rate>60</refresh_rate></resolution>
        <resolution><width>3840</width><height>2160</height><refresh_rate>60</refresh_rate></resolution>
    </resolutions>
    <options>
        <CustomEdid>false</CustomEdid>
        <PreventSpoof>false</PreventSpoof>
        <EdidCeaOverride>false</EdidCeaOverride>
        <HardwareCursor>true</HardwareCursor>
        <SDR10bit>false</SDR10bit>
        <HDRPlus>false</HDRPlus>
        <logging>false</logging>
        <debuglogging>false</debuglogging>
    </options>
</vdd_settings>
`

// writeFiles puts the driver package and settings into dataDir and returns the INF path.
func writeFiles() (string, error) {
	dir := dataDir()
	if err := makeProtectedDir(dir); err != nil {
		return "", err
	}
	for _, name := range []string{"MttVDD.inf", "MttVDD.dll", "mttvdd.cat", "LICENSE.txt"} {
		data, err := driverFS.ReadFile("driver/" + name)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "vdd_settings.xml"), []byte(settingsXML), 0o644); err != nil {
		return "", err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, settingsKey, registry.SET_VALUE)
	if err != nil {
		return "", fmt.Errorf("driver settings key: %w", err)
	}
	defer k.Close()
	if err := k.SetStringValue("VDDPATH", dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, "MttVDD.inf"), nil
}

// findDevices lists the virtual display devices, present or not. Close the returned set.
func findDevices() (windows.DevInfo, []*windows.DevInfoData, error) {
	set, err := windows.SetupDiGetClassDevsEx(&displayClass, "", 0, 0, 0, "")
	if err != nil {
		return 0, nil, err
	}
	var out []*windows.DevInfoData
	for i := 0; ; i++ {
		data, err := set.EnumDeviceInfo(i)
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			continue
		}
		v, err := set.DeviceRegistryProperty(data, windows.SPDRP_HARDWAREID)
		if err != nil {
			continue
		}
		if ids, ok := v.([]string); ok {
			for _, id := range ids {
				if strings.EqualFold(id, hardwareID) {
					out = append(out, data)
					break
				}
			}
		}
	}
	return set, out, nil
}

// Install copies the signed driver package, writes its settings, creates the virtual display
// device and installs the driver on it. The new monitor appears within a few seconds; call
// SetEnabled(false) to keep it off while a physical monitor is in use.
func Install() error {
	if !Supported() {
		return ErrUnsupported
	}
	mu.Lock()
	defer mu.Unlock()
	if !windows.GetCurrentProcessToken().IsElevated() {
		return ErrNeedAdmin
	}
	if foreignInstall() {
		return ErrForeignDriver
	}
	inf, err := writeFiles()
	if err != nil {
		return err
	}
	set, devs, err := findDevices()
	if err != nil {
		return err
	}
	defer set.Close()
	// A device left registered but not present (removed hardware entry) gets no driver from
	// updateDriver and would make every later install fail: remove it and create a fresh one.
	present := 0
	for _, d := range devs {
		if devicePresent(d) {
			present++
		} else if err := removeDevice(set, d); err != nil {
			return fmt.Errorf("remove stale virtual display device: %w", err)
		}
	}
	if present == 0 {
		nset, err := windows.SetupDiCreateDeviceInfoListEx(&displayClass, 0, "")
		if err != nil {
			return err
		}
		defer nset.Close()
		data, err := nset.CreateDeviceInfo("Display", &displayClass, "", 0, windows.DICD_GENERATE_ID)
		if err != nil {
			return fmt.Errorf("create device: %w", err)
		}
		if err := nset.SetDeviceRegistryProperty(data, windows.SPDRP_HARDWAREID, multiSZ(hardwareID)); err != nil {
			return fmt.Errorf("set hardware id: %w", err)
		}
		if err := nset.CallClassInstaller(windows.DIF_REGISTERDEVICE, data); err != nil {
			return fmt.Errorf("register device: %w", err)
		}
		if err := updateDriver(inf); err != nil {
			_ = removeDevice(nset, data) // no half-installed device without a driver
			return err
		}
		return nil
	}
	return updateDriver(inf)
}

// updateDriver installs the INF's driver on every device with its hardware ID.
func updateDriver(inf string) error {
	hw, _ := windows.UTF16PtrFromString(hardwareID)
	path, _ := windows.UTF16PtrFromString(inf)
	const installflagForce = 0x1
	var reboot int32
	r, _, e := procUpdateDriverForPlugAndPlayDevicesW.Call(0, uintptr(unsafe.Pointer(hw)), uintptr(unsafe.Pointer(path)), installflagForce, uintptr(unsafe.Pointer(&reboot)))
	if r == 0 {
		return fmt.Errorf("install driver: %w", e)
	}
	return nil
}

func removeDevice(set windows.DevInfo, data *windows.DevInfoData) error {
	p := windows.RemoveDeviceParams{
		ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
		Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
	}
	if err := set.SetClassInstallParams(data, &p.ClassInstallHeader, uint32(unsafe.Sizeof(p))); err != nil {
		return err
	}
	return set.CallClassInstaller(windows.DIF_REMOVE, data)
}

// owned reports whether the driver's settings folder is APN's, i.e. APN installed it.
func owned() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("VDDPATH")
	return err == nil && strings.EqualFold(filepath.Clean(v), filepath.Clean(dataDir()))
}

// foreignInstall reports a Virtual Display Driver device that APN did not install.
func foreignInstall() bool {
	if owned() {
		return false
	}
	set, devs, err := findDevices()
	if err != nil {
		return true // cannot tell: do not take over a driver that may be someone else's
	}
	defer set.Close()
	for _, d := range devs {
		if devicePresent(d) {
			return true
		}
	}
	return false
}

// devicePresent reports whether the device node exists (registered and present).
func devicePresent(d *windows.DevInfoData) bool {
	var status, problem uint32
	return windows.CM_Get_DevNode_Status(&status, &problem, d.DevInst, 0) == nil
}

// installedINF returns the driver store INF (oemNN.inf) the device's driver came from, read
// from the device's own driver key rather than from a file a user could have replaced.
func installedINF(set windows.DevInfo, d *windows.DevInfoData) string {
	h, err := set.OpenDevRegKey(d, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_READ)
	if err != nil {
		return ""
	}
	k := registry.Key(h)
	defer k.Close()
	v, _, err := k.GetStringValue("InfPath")
	if err != nil || !isOEMINFName(v) {
		return ""
	}
	return v
}

// isOEMINFName accepts only driver store names like "oem12.inf".
func isOEMINFName(v string) bool {
	l := strings.ToLower(v)
	if !strings.HasPrefix(l, "oem") || !strings.HasSuffix(l, ".inf") || len(l) <= len("oem.inf") {
		return false
	}
	for _, c := range l[3 : len(l)-4] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// SetEnabled turns the virtual monitor on or off (enables or disables its device).
func SetEnabled(on bool) error {
	if !Supported() {
		return ErrUnsupported
	}
	mu.Lock()
	defer mu.Unlock()
	set, devs, err := findDevices()
	if err != nil {
		return err
	}
	defer set.Close()
	if len(devs) == 0 {
		return errors.New("virtual display is not installed")
	}
	if !owned() {
		return ErrForeignDriver
	}
	state := windows.DICS_DISABLE
	if on {
		state = windows.DICS_ENABLE
	}
	var firstErr error
	for _, d := range devs {
		p := windows.PropChangeParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_PROPERTYCHANGE),
			StateChange:        state,
			Scope:              windows.DICS_FLAG_GLOBAL,
		}
		if err := set.SetClassInstallParams(d, &p.ClassInstallHeader, uint32(unsafe.Sizeof(p))); err != nil {
			firstErr = errors.Join(firstErr, err)
			continue
		}
		if err := set.CallClassInstaller(windows.DIF_PROPERTYCHANGE, d); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	return firstErr
}

// Uninstall removes the virtual display devices, their driver package and APN's files for it.
// The settings key and folder are removed only after every device is gone: a device left
// behind would fall back to the driver's default folder C:\VirtualDisplayDriver, which any user
// can create.
func Uninstall() error {
	if !Supported() {
		return ErrUnsupported
	}
	mu.Lock()
	defer mu.Unlock()
	if !owned() {
		return ErrForeignDriver
	}
	set, devs, err := findDevices()
	if err != nil {
		return err
	}
	infs := map[string]bool{}
	var removeErr error
	for _, d := range devs {
		if inf := installedINF(set, d); inf != "" {
			infs[inf] = true
		}
		if err := removeDevice(set, d); err != nil {
			removeErr = errors.Join(removeErr, err)
		}
	}
	set.Close()
	if removeErr != nil {
		return fmt.Errorf("remove virtual display device: %w", removeErr)
	}
	for inf := range infs {
		name, _ := windows.UTF16PtrFromString(inf)
		const suoiForceDelete = 0x1
		if r, _, e := procSetupUninstallOEMInfW.Call(uintptr(unsafe.Pointer(name)), suoiForceDelete, 0); r == 0 {
			err = errors.Join(err, fmt.Errorf("remove driver package %s: %w", inf, e))
		}
	}
	if kerr := registry.DeleteKey(registry.LOCAL_MACHINE, settingsKey); kerr != nil && !errors.Is(kerr, registry.ErrNotExist) {
		err = errors.Join(err, kerr)
	}
	if rerr := os.RemoveAll(dataDir()); rerr != nil {
		err = errors.Join(err, rerr)
	}
	return err
}

// GetStatus reports the virtual display state.
func GetStatus() Status {
	st := Status{Supported: Supported(), Physical: PhysicalMonitors()}
	if !st.Supported {
		return st
	}
	st.Owned = owned()
	set, devs, err := findDevices()
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer set.Close()
	for _, d := range devs {
		var status, problem uint32
		if windows.CM_Get_DevNode_Status(&status, &problem, d.DevInst, 0) != nil {
			continue // registered but not present
		}
		st.Installed = true
		const cmProbDisabled = 22
		if problem != cmProbDisabled {
			st.Enabled = true
		}
	}
	return st
}

type displayDevice struct {
	cb           uint32
	DeviceName   [32]uint16
	DeviceString [128]uint16
	StateFlags   uint32
	DeviceID     [128]uint16
	DeviceKey    [128]uint16
}

const (
	displayAttachedToDesktop = 0x1
	displayMirroringDriver   = 0x8
)

// PhysicalMonitors counts display adapters outputting to an active desktop monitor, leaving
// out this virtual display, other root-enumerated (virtual) adapters and mirror drivers.
func PhysicalMonitors() int {
	n := 0
	for i := uint32(0); i < 64; i++ {
		var dd displayDevice
		dd.cb = uint32(unsafe.Sizeof(dd))
		if r, _, _ := procEnumDisplayDevicesW.Call(0, uintptr(i), uintptr(unsafe.Pointer(&dd)), 0); r == 0 {
			break
		}
		if dd.StateFlags&displayAttachedToDesktop == 0 || dd.StateFlags&displayMirroringDriver != 0 {
			continue
		}
		if isVirtualAdapter(windows.UTF16ToString(dd.DeviceID[:]), windows.UTF16ToString(dd.DeviceString[:])) {
			continue
		}
		n++
	}
	return n
}

// isVirtualAdapter recognises adapters without a real screen behind them: root-enumerated
// devices (this driver, other indirect displays) and the Remote Desktop adapter.
func isVirtualAdapter(id, name string) bool {
	uid := strings.ToUpper(id)
	return strings.HasPrefix(uid, `ROOT\`) || strings.Contains(uid, "MTTVDD") ||
		strings.Contains(strings.ToLower(name), "remote display")
}

func multiSZ(s string) []byte {
	u := windows.StringToUTF16(s) // includes the terminating NUL
	u = append(u, 0)              // list terminator
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return b
}
