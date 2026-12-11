//go:build linux

package p2p

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ensurePeerFirewallRules opens APN's UDP ports (QUIC and LAN discovery) in the host firewall
// when one is active, as the Windows version does with Windows Defender Firewall. Ubuntu's ufw
// drops inbound UDP by default once enabled: QUIC then never connects and every session falls
// back to WebSocket over TCP (head-of-line blocking, more lag). Only as root (the service).
//
// ufw: "ufw allow" is idempotent and the rule persists. firewalld: the port is opened for the
// running firewall only (not --permanent), and opened again at each start.
func ensurePeerFirewallRules(quicPort, _ int) {
	if os.Geteuid() != 0 {
		return
	}
	ports := []string{strconv.Itoa(lanDiscoveryPort) + "/udp"}
	if quicPort > 0 {
		ports = append([]string{strconv.Itoa(quicPort) + "/udp"}, ports...)
	}
	run := func(name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		return string(out), err
	}
	if ufw := findTool("ufw"); ufw != "" {
		if out, err := run(ufw, "status"); err == nil && ufwActive(out) {
			for _, p := range ports {
				_, _ = run(ufw, "allow", p, "comment", "APN")
			}
		}
	}
	if fw := findTool("firewall-cmd"); fw != "" {
		if out, err := run(fw, "--state"); err == nil && strings.TrimSpace(out) == "running" {
			for _, p := range ports {
				_, _ = run(fw, "--add-port="+p)
			}
		}
	}
}

// ufwActive reads "ufw status" ("Status: active" / "Status: inactive").
func ufwActive(status string) bool {
	for _, line := range strings.Split(status, "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.EqualFold(f[0], "Status:") {
			return strings.EqualFold(f[1], "active")
		}
	}
	return false
}

// findTool looks in PATH and the sbin folders a service's PATH may lack.
func findTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		p := dir + "/" + name
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}
