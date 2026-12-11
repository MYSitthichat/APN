//go:build windows

package webui

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"relayvpn/internal/actas"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	afINET                     = 2
	tcpTableOwnerPIDConnection = 4
	sidLocalSystem             = "S-1-5-18"
)

// callerAllowed finds the process owning the client end of a loopback TCP connection
// (GetExtendedTcpTable) and allows this process, processes of this process's account, SYSTEM,
// and the user logged on to the active console session. A console user who is not an
// administrator while APN runs as another account (the SYSTEM service) is returned as limited:
// local files are then opened with that user's own rights.
func callerAllowed(r *http.Request) (bool, *actas.User, string) {
	ip, cport, sport, ok := localConnPorts(r)
	if !ok || ip.To4() == nil {
		return false, nil, "not an IPv4 loopback connection"
	}
	pid, ok := tcpOwnerPID(cport, sport)
	if !ok {
		return false, nil, "cannot identify the calling process"
	}
	if int(pid) == os.Getpid() {
		return true, nil, ""
	}
	sid, admin, err := processUser(pid)
	if err != nil {
		return false, nil, "cannot read the calling account: " + err.Error()
	}
	selfSID, consoleSID := callerSIDs()
	switch {
	case sid == sidLocalSystem || sid == selfSID:
		return true, nil, ""
	case admin:
		// Members of Administrators (even non-elevated, e.g. over RDP) could take over the
		// SYSTEM service anyway, so they are allowed with full rights.
		return true, nil, ""
	case sid == consoleSID && consoleSID != "":
		u, err := actas.ConsoleUser(sid)
		if err != nil {
			return false, nil, "cannot act as the console user: " + err.Error()
		}
		return true, u, ""
	}
	return false, nil, fmt.Sprintf("account %s is not allowed", sid)
}

var (
	allowedMu  sync.Mutex
	selfSIDc   string
	consoleSID string
	allowedAt  time.Time
)

// callerSIDs: our own account and the active console user (resolved only when we run as SYSTEM,
// which is what WTSQueryUserToken requires). Cached briefly; the console user can change.
func callerSIDs() (self, console string) {
	allowedMu.Lock()
	defer allowedMu.Unlock()
	if time.Since(allowedAt) < 5*time.Second && selfSIDc != "" {
		return selfSIDc, consoleSID
	}
	selfSIDc, consoleSID = "", ""
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		selfSIDc = tu.User.Sid.String()
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err == nil {
		if tu, err := tok.GetTokenUser(); err == nil {
			consoleSID = tu.User.Sid.String()
		}
		_ = tok.Close()
	}
	allowedAt = time.Now()
	return selfSIDc, consoleSID
}

// processUser returns the caller's account SID and whether its token lists the Administrators
// group (enabled or deny-only, i.e. elevated or not).
func processUser(pid uint32) (string, bool, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", false, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", false, err
	}
	return tu.User.Sid.String(), actas.TokenIsAdmin(tok), nil
}

// tcpOwnerPID returns the PID owning the IPv4 TCP connection 127.0.0.1:clientPort -> :serverPort.
func tcpOwnerPID(clientPort, serverPort int) (uint32, bool) {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afINET, tcpTableOwnerPIDConnection, 0)
	for attempt := 0; attempt < 3 && size > 0; attempt++ {
		buf := make([]byte, size+4096)
		size = uint32(len(buf))
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afINET, tcpTableOwnerPIDConnection, 0)
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if r != 0 {
			return 0, false
		}
		return findOwnerPID(buf, clientPort, serverPort)
	}
	return 0, false
}

// findOwnerPID parses MIB_TCPTABLE_OWNER_PID: a uint32 count followed by rows of six uint32
// (state, localAddr, localPort, remoteAddr, remotePort, owningPid); ports are in network byte order.
func findOwnerPID(buf []byte, clientPort, serverPort int) (uint32, bool) {
	if len(buf) < 4 {
		return 0, false
	}
	n := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 24
	for i := 0; i < n; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		lport := int(netPort(binary.LittleEndian.Uint32(row[8:12])))
		rport := int(netPort(binary.LittleEndian.Uint32(row[16:20])))
		if lport == clientPort && rport == serverPort {
			return binary.LittleEndian.Uint32(row[20:24]), true
		}
	}
	return 0, false
}

func netPort(v uint32) uint16 {
	return uint16(v&0xff)<<8 | uint16(v>>8&0xff)
}
