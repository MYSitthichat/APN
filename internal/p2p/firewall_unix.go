//go:build !windows && !linux

package p2p

func ensurePeerFirewallRules(_, _ int) {}
