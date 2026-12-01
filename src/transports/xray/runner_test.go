//go:build windows

package xray

import (
	"encoding/binary"
	"net"
	"testing"
)

func ipv4ToLE(s string) uint32 {
	ip := net.ParseIP(s).To4()
	return binary.LittleEndian.Uint32(ip)
}

func TestSelectBestPhysicalUplink(t *testing.T) {
	ifaces := []ifaceCandidate{
		{Name: "Loopback Pseudo-Interface 1", Index: 1, Up: true, Loopback: true, HasIPv4: true},
		{Name: "SNC-Pool1-TUN", Index: 40, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Wintun Userspace Tunnel", Index: 41, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Wi-Fi", Index: 12, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Ethernet", Index: 7, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Ethernet 2", Index: 8, Up: false, Loopback: false, HasIPv4: true},
	}
	routes := []ipv4RouteEntry{
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("10.240.0.1"), IfIndex: 40, Metric: 1},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("10.0.0.1"), IfIndex: 41, Metric: 1},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("192.168.1.1"), IfIndex: 12, Metric: 35},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("192.168.0.1"), IfIndex: 7, Metric: 15},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("192.168.2.1"), IfIndex: 8, Metric: 5},
	}
	up, err := selectBestPhysicalUplink(routes, ifaces)
	if err != nil {
		t.Fatalf("selectBestPhysicalUplink failed: %v", err)
	}
	if up.Name != "Ethernet" || up.Index != 7 || up.GatewayIP != "192.168.0.1" {
		t.Fatalf("unexpected uplink: %+v", up)
	}
}

func TestCollectSystemWideBypassIPs(t *testing.T) {
	ips := collectSystemWideBypassIPs([]string{"203.0.113.10", "203.0.113.10", "127.0.0.1", "invalid", "198.51.100.20"})
	want := map[string]bool{"203.0.113.10": true, "198.51.100.20": true, "77.88.8.8": true}
	if len(ips) != len(want) {
		t.Fatalf("got %v, want keys of %v", ips, want)
	}
	for _, ip := range ips {
		if !want[ip] {
			t.Fatalf("unexpected bypass IP %q in %v", ip, ips)
		}
	}
}
