//go:build windows

package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/ipc"
)

func TestAssignAppAndExtraPoolAndStatusFormatting(t *testing.T) {
	pol := &core.PoolPolicy{
		Tun:           core.DefaultTunConfig(),
		Pool1Apps:     []string{`C:\Apps\App1\a1.exe`},
		Pool2Apps:     []string{`C:\Apps\Direct\d1.exe`},
		XrayExePath:   `C:\ProgramData\SNC\xray.exe`,
		VpnServerIPs:  []string{"203.0.113.10"},
		VpnServerPort: 443,
	}

	tmpDir := t.TempDir()
	polFile := filepath.Join(tmpDir, "policy.json")
	if err := savePolicyAtomic(polFile, pol); err != nil {
		t.Fatalf("savePolicyAtomic failed: %v", err)
	}
	loaded, err := loadPolicyFile(polFile)
	if err != nil {
		t.Fatalf("loadPolicyFile failed: %v", err)
	}

	// Add second VPN pool cleanly.
	spec2, err := addExtraPoolSpec(loaded, `C:\Apps\Pool2\b1.exe`)
	if err != nil {
		t.Fatalf("addExtraPoolSpec failed: %v", err)
	}
	if spec2.ID != "pool2" || spec2.Tun.Name != "SNC-Pool2-TUN" || spec2.Tun.AddressCIDR != "10.240.1.2/24" {
		t.Fatalf("unexpected spec2: %+v", spec2)
	}

	// Reassign App from Direct to pool2 cleanly without duplicate error.
	if err := assignAppToPool(loaded, "pool2", `C:\Apps\Direct\d1.exe`); err != nil {
		t.Fatalf("assignAppToPool(pool2) failed: %v", err)
	}
	if len(loaded.Pool2Apps) != 0 || len(loaded.ExtraPools[0].Apps) != 2 {
		t.Fatalf("expected app moved from Direct to pool2: direct=%v pool2=%v", loaded.Pool2Apps, loaded.ExtraPools[0].Apps)
	}

	resp := &ipc.ControlResponse{
		OK: true,
		Pools: []ipc.PoolRuntimeStatus{
			{ID: "pool1", TunName: "SNC-Pool1-TUN", LocalIP: "10.240.0.2", Up: true, IfIndex: 16, XrayPID: 1111, TxBytes: 512, RxBytes: 1024},
			{ID: "pool2", TunName: "SNC-Pool2-TUN", LocalIP: "10.240.1.2", Paused: true},
		},
		WFP: &wfp.BarrierStatus{ProviderPresent: true, SubLayerPresent: true, BootTimeFilters: 10, PersistentFilters: 12, TunnelFilters: 4, TotalSNCFilters: 26},
	}
	txt := formatStatusReport(resp, loaded, polFile, "ready")
	if !strings.Contains(txt, "SNC-Pool1-TUN") || !strings.Contains(txt, "PAUSED (Fail-Closed)") || !strings.Contains(txt, "BOOTTIME=10") {
		t.Fatalf("unexpected formatted status: %s", txt)
	}
	if strings.Contains(txt, "203.0.113.10") {
		t.Fatalf("status report must never leak raw VPN server IP: %s", txt)
	}
}

func TestEncodeWin32Filter_DoesNotPanicAndDoubleNulTerminates(t *testing.T) {
	f := encodeWin32Filter("Programs (*.exe)", "*.exe", "All Files (*.*)", "*.*")
	if len(f) < 4 {
		t.Fatalf("encoded filter too short: %d", len(f))
	}
	if f[len(f)-1] != 0 || f[len(f)-2] != 0 {
		t.Fatalf("encoded filter must end with double NUL, got tail=%v", f[len(f)-2:])
	}
}

func TestNotifyIconDataW_WindowsABISize(t *testing.T) {
	want := uintptr(976)
	if runtime.GOARCH == "386" {
		want = 956
	}
	if got := unsafe.Sizeof(notifyIconDataW{}); got != want {
		t.Fatalf("notifyIconDataW size mismatch: got %d, want %d", got, want)
	}
}

func TestFillNotifyIconBalloon(t *testing.T) {
	nid := buildTrayBalloonData(1234, 5678, "SNC Title", "Minimized body")
	if nid.cbSize != uint32(unsafe.Sizeof(nid)) || (nid.uFlags&nifInfo) == 0 {
		t.Fatalf("invalid balloon notifyIconDataW header: cbSize=%d flags=%#x", nid.cbSize, nid.uFlags)
	}
	if nid.szInfoTitle[0] == 0 || nid.szInfo[0] == 0 {
		t.Fatalf("expected non-empty szInfoTitle and szInfo")
	}
}
