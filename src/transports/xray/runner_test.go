//go:build windows

package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"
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
		{Name: "No-IPv4-Adapter", Index: 9, Up: true, Loopback: false, HasIPv4: false},
		{Name: "Wi-Fi", Index: 12, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Ethernet", Index: 7, Up: true, Loopback: false, HasIPv4: true},
		{Name: "Ethernet 2", Index: 8, Up: false, Loopback: false, HasIPv4: true},
	}
	routes := []ipv4RouteEntry{
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("10.240.0.1"), IfIndex: 40, Metric: 1},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("10.0.0.1"), IfIndex: 41, Metric: 1},
		{Dest: 0, Mask: 0, NextHop: ipv4ToLE("192.168.9.1"), IfIndex: 9, Metric: 1},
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

func TestRouteTableChecksBypassAndSplitRoutes(t *testing.T) {
	routes := []ipv4RouteEntry{
		{Dest: ipv4ToLE("203.0.113.10"), Mask: 0xFFFFFFFF, NextHop: ipv4ToLE("192.168.0.1"), IfIndex: 13},
		{Dest: ipv4ToLE("77.88.8.8"), Mask: 0xFFFFFFFF, NextHop: ipv4ToLE("192.168.0.1"), IfIndex: 13},
		{Dest: 0, Mask: ipv4ToLE("128.0.0.0"), IfIndex: 9},
		{Dest: ipv4ToLE("128.0.0.0"), Mask: ipv4ToLE("128.0.0.0"), IfIndex: 9},
	}
	if !hasBypassHostRoutesInTable(routes, 13, []string{"203.0.113.10"}) {
		t.Fatal("expected bypass host routes to be detected")
	}
	if hasBypassHostRoutesInTable(routes[:1], 13, []string{"203.0.113.10"}) {
		t.Fatal("expected missing 77.88.8.8 bypass route to report false")
	}
	if !hasSystemWideSplitRoutesInTable(routes, 9) {
		t.Fatal("expected 0.0.0.0/1 + 128.0.0.0/1 split routes to be detected on ifIndex=9")
	}
	if hasSystemWideSplitRoutesInTable(routes[:3], 9) {
		t.Fatal("expected missing 128.0.0.0/1 split route to report false")
	}
}

func TestTelemetryHelpersABIAndDNS(t *testing.T) {
	var row MibIfRow2
	if got := unsafe.Sizeof(row); got != 1352 {
		t.Fatalf("sizeof(MibIfRow2) = %d, want 1352", got)
	}
	if got := unsafe.Offsetof(row.InOctets); got != 1208 {
		t.Fatalf("offsetof(InOctets) = %d, want 1208", got)
	}
	if got := unsafe.Offsetof(row.OutOctets); got != 1280 {
		t.Fatalf("offsetof(OutOctets) = %d, want 1280", got)
	}
	if tx, rx := QueryInterfaceOctets(0); tx != 0 || rx != 0 {
		t.Fatalf("QueryInterfaceOctets(0) = (%d, %d), want (0, 0)", tx, rx)
	}
	// Port 50000 = 0xC350 -> NBO bytes [0xC3, 0x50] -> LE DWORD 0x50C3
	if got := portFromWinsockDWORD(0x000050C3); got != 50000 {
		t.Fatalf("portFromWinsockDWORD(0x50C3) = %d, want 50000", got)
	}
	pkt, txid, err := BuildDNSQueryA("one.one.one.one")
	if err != nil {
		t.Fatalf("BuildDNSQueryA failed: %v", err)
	}
	if len(pkt) < 20 || binary.BigEndian.Uint16(pkt[0:2]) != txid {
		t.Fatalf("unexpected DNS query packet len=%d txid=%d", len(pkt), txid)
	}
	resp := append([]byte(nil), pkt...)
	resp[2] |= 0x80 // QR=1
	if !isValidDNSResponse(resp, txid) {
		t.Fatal("expected valid DNS response")
	}
	if isValidDNSResponse(resp, txid^1) {
		t.Fatal("expected txid mismatch to fail")
	}
}

func TestRunnerStartDoesNotDeadlockAndFiresLogCallback(t *testing.T) {
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = `C:\Windows\System32\cmd.exe`
	}
	r := NewRunner(comspec)
	var cbMu sync.Mutex
	var gotLines []string
	r.SetLogCallback(func(line string) {
		cbMu.Lock()
		gotLines = append(gotLines, line)
		cbMu.Unlock()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := r.Start(ctx, []byte("{}"), "SNC-NonExistent-TUN-Test", 1200*time.Millisecond)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected Runner.Start with cmd.exe to return error rather than succeeding")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Runner.Start deadlocked with SetLogCallback active")
	}

	var buf bytes.Buffer
	var tailLines []string
	tw := &safeTailWriter{
		buf: &buf,
		max: 256,
		cb: func(line string) {
			tailLines = append(tailLines, line)
		},
	}
	_, _ = tw.Write([]byte("first line\nsec"))
	_, _ = tw.Write([]byte("ond line\n"))
	if len(tailLines) != 2 || tailLines[0] != "first line" || tailLines[1] != "second line" {
		t.Fatalf("unexpected safeTailWriter callback lines: %+v", tailLines)
	}
}

func TestProbeContextCanceledReturnsImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := ProbeUDPDNSContext(ctx, "one.one.one.one", "1.1.1.1", 2*time.Second, 0, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbeUDPDNSContext canceled err = %v, want context.Canceled", err)
	}
	if _, err := ProbeTCPConnectContext(ctx, "1.1.1.1:443", 2*time.Second, 0, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbeTCPConnectContext canceled err = %v, want context.Canceled", err)
	}
}
