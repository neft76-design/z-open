//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
)

type shieldProbeReport struct {
	Mode            string             `json:"mode"`
	PID             int                `json:"pid"`
	VisibleAdapters []string           `json:"visible_adapters"`
	SawForbiddenPid bool               `json:"saw_forbidden_pid"`
	ChildReport     *shieldProbeReport `json:"child_report,omitempty"`
	ChildError      string             `json:"child_error,omitempty"`
}

func firstActiveNonLoopbackIfIndex(t *testing.T) int {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces failed: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		return iface.Index
	}
	t.Skip("no UP non-loopback interface available for local shield simulation")
	return 0
}

func TestSncLiveConfigABI(t *testing.T) {
	if got := unsafe.Sizeof(SncLiveConfig{}); got != 68 {
		t.Fatalf("SncLiveConfig size mismatch: got %d, want 68", got)
	}
}

func TestSharedStatePublisherReadWrite(t *testing.T) {
	pub, err := NewSharedStatePublisher()
	if err != nil {
		t.Fatalf("NewSharedStatePublisher failed: %v", err)
	}
	defer pub.Close()

	pol := &core.PoolPolicy{
		Tun:           core.DefaultTunConfig(),
		Pool1Apps:     []string{`C:\Windows\System32\cmd.exe`},
		XrayExePath:   `C:\Windows\System32\cmd.exe`,
		VpnServerIPs:  []string{"203.0.113.10"},
		VpnServerPort: 443,
	}
	if err := pub.PublishLiveState(pol, 42, 1234); err != nil {
		t.Fatalf("PublishLiveState failed: %v", err)
	}
	fakePID := uint32(999991)
	if err := pub.PublishPidConfig(fakePID, shmModePool1); err != nil {
		t.Fatalf("PublishPidConfig failed: %v", err)
	}
	cfg := readShmConfig(pub.pidRegions[fakePID].view)
	if cfg.Magic != sncShmMagic || cfg.Version != sncShmVersion || cfg.Mode != shmModePool1 || cfg.TunIfIndex != 42 || cfg.XrayPID != 1234 || cfg.HasHideIP != 0 {
		t.Fatalf("unexpected POOL1 per-PID shared config: %+v", cfg)
	}
	if err := pub.PublishPidConfig(fakePID, shmModePool2); err != nil {
		t.Fatalf("PublishPidConfig(POOL2) failed: %v", err)
	}
	cfg2 := readShmConfig(pub.pidRegions[fakePID].view)
	if cfg2.Mode != shmModePool2 || cfg2.HasHideIP != 1 {
		t.Fatalf("expected POOL2 shared config to carry obfuscated hide IP: %+v", cfg2)
	}
	pub.RemovePidConfig(fakePID)
	pub.ClearLiveState()
}

func TestLaunchWithShield_AdapterAndTableFilteringAndChild(t *testing.T) {
	dllPath := `C:\android\globalnet\artifacts\snc-build\snc-env-guard.dll`
	probePath := `C:\android\globalnet\artifacts\snc-build\snc-probe.exe`
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("shield DLL missing: %v", err)
	}
	if _, err := os.Stat(probePath); err != nil {
		t.Skipf("probe binary missing: %v", err)
	}

	targetIfIndex := firstActiveNonLoopbackIfIndex(t)
	pol := &core.PoolPolicy{
		Tun:              core.DefaultTunConfig(),
		Pool1Apps:        []string{probePath},
		XrayExePath:      `C:\Windows\System32\cmd.exe`,
		VpnServerIPs:     []string{"203.0.113.10"},
		VpnServerPort:    443,
		BlockIPv6ForPool: true,
	}

	tmpDir := t.TempDir()
	p1Out := filepath.Join(tmpDir, "pool1.json")
	p2Out := filepath.Join(tmpDir, "pool2.json")
	selfPid := uint32(os.Getpid())

	rc1, err := LaunchWithShield(
		probePath,
		[]string{
			"--skip-http",
			"--spawn-child",
			fmt.Sprintf("--forbidden-pid=%d", selfPid),
			"--out-file=" + p1Out,
		},
		dllPath,
		"POOL1",
		pol,
		targetIfIndex,
		selfPid,
		true,
	)
	if err != nil || rc1 != 0 {
		t.Fatalf("LaunchWithShield(POOL1) failed: rc=%d err=%v", rc1, err)
	}

	raw1, err := os.ReadFile(p1Out)
	if err != nil {
		t.Fatalf("read pool1 report: %v", err)
	}
	var rep1 shieldProbeReport
	if err := json.Unmarshal(raw1, &rep1); err != nil {
		t.Fatalf("parse pool1 report: %v (%s)", err, string(raw1))
	}
	if rep1.SawForbiddenPid {
		t.Fatalf("POOL1 saw forbidden PID %d", selfPid)
	}
	wantTag := fmt.Sprintf("if=%d)", targetIfIndex)
	sawTarget := false
	for _, a := range rep1.VisibleAdapters {
		if strings.Contains(a, wantTag) {
			sawTarget = true
		}
	}
	if !sawTarget || len(rep1.VisibleAdapters) > 2 {
		t.Fatalf("POOL1 adapter filtering failed (want <=2 adapters including %s): %+v", wantTag, rep1.VisibleAdapters)
	}
	if rep1.ChildError != "" || rep1.ChildReport == nil {
		t.Fatalf("POOL1 child inheritance failed: child_error=%q child_report=%+v", rep1.ChildError, rep1.ChildReport)
	}
	if rep1.ChildReport.SawForbiddenPid || len(rep1.ChildReport.VisibleAdapters) > 2 {
		t.Fatalf("POOL1 child shielding failed: %+v", rep1.ChildReport)
	}

	rc2, err := LaunchWithShield(
		probePath,
		[]string{
			"--skip-http",
			fmt.Sprintf("--forbidden-pid=%d", selfPid),
			"--out-file=" + p2Out,
		},
		dllPath,
		"POOL2",
		pol,
		targetIfIndex,
		selfPid,
		true,
	)
	if err != nil || rc2 != 0 {
		t.Fatalf("LaunchWithShield(POOL2) failed: rc=%d err=%v", rc2, err)
	}

	raw2, err := os.ReadFile(p2Out)
	if err != nil {
		t.Fatalf("read pool2 report: %v", err)
	}
	var rep2 shieldProbeReport
	if err := json.Unmarshal(raw2, &rep2); err != nil {
		t.Fatalf("parse pool2 report: %v", err)
	}
	if rep2.SawForbiddenPid {
		t.Fatalf("POOL2 saw forbidden PID %d", selfPid)
	}
	for _, a := range rep2.VisibleAdapters {
		if strings.Contains(a, wantTag) {
			t.Fatalf("POOL2 failed to hide simulated TUN %s: %+v", wantTag, rep2.VisibleAdapters)
		}
	}
}

func TestLaunchWithShield_X86DirectAndCrossArchChild(t *testing.T) {
	dllPath := `C:\android\globalnet\artifacts\snc-build\snc-env-guard.dll`
	probeX64 := `C:\android\globalnet\artifacts\snc-build\snc-probe.exe`
	probeX86 := `C:\android\globalnet\artifacts\snc-build\snc-probe-x86.exe`
	for _, req := range []string{dllPath, probeX64, probeX86, `C:\android\globalnet\artifacts\snc-build\snc-env-guard-x86.dll`, `C:\android\globalnet\artifacts\snc-build\snc-inject-x86.exe`} {
		if _, err := os.Stat(req); err != nil {
			t.Skipf("missing build artifact %s: %v", req, err)
		}
	}

	targetIfIndex := firstActiveNonLoopbackIfIndex(t)
	wantTag := fmt.Sprintf("if=%d)", targetIfIndex)
	pol := &core.PoolPolicy{
		Tun:              core.DefaultTunConfig(),
		Pool1Apps:        []string{probeX64, probeX86},
		XrayExePath:      `C:\Windows\System32\cmd.exe`,
		VpnServerIPs:     []string{"203.0.113.10"},
		VpnServerPort:    443,
		BlockIPv6ForPool: true,
	}

	tmpDir := t.TempDir()
	selfPid := uint32(os.Getpid())

	// 1. Direct x86 POOL1 launch.
	x86P1Out := filepath.Join(tmpDir, "x86-pool1.json")
	rc, err := LaunchWithShield(
		probeX86,
		[]string{"--skip-http", fmt.Sprintf("--forbidden-pid=%d", selfPid), "--out-file=" + x86P1Out},
		dllPath,
		"POOL1",
		pol,
		targetIfIndex,
		selfPid,
		true,
	)
	if err != nil || rc != 0 {
		t.Fatalf("LaunchWithShield(x86 POOL1) failed: rc=%d err=%v", rc, err)
	}
	raw, err := os.ReadFile(x86P1Out)
	if err != nil {
		t.Fatalf("read x86 pool1: %v", err)
	}
	var x86P1 shieldProbeReport
	if err := json.Unmarshal(raw, &x86P1); err != nil {
		t.Fatalf("parse x86 pool1: %v", err)
	}
	if x86P1.SawForbiddenPid || len(x86P1.VisibleAdapters) > 2 {
		t.Fatalf("x86 POOL1 filtering failed: %+v", x86P1)
	}

	// 2. Direct x86 POOL2 launch (hides targetIfIndex).
	x86P2Out := filepath.Join(tmpDir, "x86-pool2.json")
	rc, err = LaunchWithShield(
		probeX86,
		[]string{"--skip-http", fmt.Sprintf("--forbidden-pid=%d", selfPid), "--out-file=" + x86P2Out},
		dllPath,
		"POOL2",
		pol,
		targetIfIndex,
		selfPid,
		true,
	)
	if err != nil || rc != 0 {
		t.Fatalf("LaunchWithShield(x86 POOL2) failed: rc=%d err=%v", rc, err)
	}
	raw2, err := os.ReadFile(x86P2Out)
	if err != nil {
		t.Fatalf("read x86 pool2: %v", err)
	}
	var x86P2 shieldProbeReport
	if err := json.Unmarshal(raw2, &x86P2); err != nil {
		t.Fatalf("parse x86 pool2: %v", err)
	}
	for _, a := range x86P2.VisibleAdapters {
		if strings.Contains(a, wantTag) {
			t.Fatalf("x86 POOL2 failed to hide %s: %+v", wantTag, x86P2.VisibleAdapters)
		}
	}

	// 3. Cross-architecture x64 parent spawning x86 child inside POOL1.
	crossOut := filepath.Join(tmpDir, "cross-x64-x86.json")
	rc, err = LaunchWithShield(
		probeX64,
		[]string{"--skip-http", "--spawn-child", "--spawn-child-exe=" + probeX86, fmt.Sprintf("--forbidden-pid=%d", selfPid), "--out-file=" + crossOut},
		dllPath,
		"POOL1",
		pol,
		targetIfIndex,
		selfPid,
		true,
	)
	if err != nil || rc != 0 {
		t.Fatalf("LaunchWithShield(x64->x86) failed: rc=%d err=%v", rc, err)
	}
	raw3, err := os.ReadFile(crossOut)
	if err != nil {
		t.Fatalf("read cross report: %v", err)
	}
	var cross shieldProbeReport
	if err := json.Unmarshal(raw3, &cross); err != nil {
		t.Fatalf("parse cross report: %v", err)
	}
	if cross.ChildError != "" || cross.ChildReport == nil {
		t.Fatalf("x64->x86 cross-arch injection failed: child_error=%q child=%+v", cross.ChildError, cross.ChildReport)
	}
	if cross.ChildReport.SawForbiddenPid || len(cross.ChildReport.VisibleAdapters) > 2 {
		t.Fatalf("x64->x86 child shielding failed: %+v", cross.ChildReport)
	}
}

func TestSharedStatePublisher_MultiPool(t *testing.T) {
	pub, err := NewSharedStatePublisher()
	if err != nil {
		t.Fatalf("NewSharedStatePublisher failed: %v", err)
	}
	defer pub.Close()

	pol := &core.PoolPolicy{
		Tun:           core.DefaultTunConfig(),
		Pool1Apps:     []string{`C:\Windows\System32\cmd.exe`},
		XrayExePath:   `C:\Windows\System32\cmd.exe`,
		VpnServerIPs:  []string{"203.0.113.10"},
		VpnServerPort: 443,
		ExtraPools: []core.VpnPoolSpec{
			{
				ID: "pool2",
				Tun: core.TunConfig{
					Name:        "SNC-Pool2-TUN",
					AddressCIDR: "10.240.1.2/24",
					GatewayIP:   "10.240.1.1",
					DNSServers:  []string{"1.1.1.1"},
					MTU:         1500,
					Metric:      510,
				},
				Apps: []string{`C:\Windows\System32\notepad.exe`},
			},
		},
	}

	if err := pub.PublishPoolState(0, "10.240.0.2", 16, 1111, pol); err != nil {
		t.Fatalf("PublishPoolState(0) failed: %v", err)
	}
	if err := pub.PublishPoolState(1, "10.240.1.2", 18, 2222, pol); err != nil {
		t.Fatalf("PublishPoolState(1) failed: %v", err)
	}

	agg := readShmConfig(pub.live.view)
	if agg.TunIfIndex != 16 || agg.XrayPID != 1111 || agg.ExtraTunIf[0] != 18 || agg.ExtraXrayPID[0] != 2222 || agg.ExtraTunIP1 == 0 {
		t.Fatalf("unexpected aggregate live state: %+v", agg)
	}

	pidB := uint32(999992)
	if err := pub.PublishPidPoolConfig(pidB, shmModePool1, 1); err != nil {
		t.Fatalf("PublishPidPoolConfig(slot=1) failed: %v", err)
	}
	cfgB := readShmConfig(pub.pidRegions[pidB].view)
	if cfgB.Mode != shmModePool1 || cfgB.TunIfIndex != 18 || cfgB.XrayPID != 2222 || cfgB.ExtraTunIP1 != 2 {
		t.Fatalf("unexpected pool2 per-PID shared config: %+v", cfgB)
	}

	pub.ClearPoolState(1, pol)
	aggAfter := readShmConfig(pub.live.view)
	if aggAfter.ExtraTunIf[0] != 0 || aggAfter.ExtraXrayPID[0] != 0 || aggAfter.ExtraTunIP1 != 0 || aggAfter.TunIfIndex != 16 {
		t.Fatalf("ClearPoolState(1) did not clean slot 1 from aggregate: %+v", aggAfter)
	}
}

func TestLaunchWithShield_DNSTimeoutDoesNotHang(t *testing.T) {
	dllPath := `C:\android\globalnet\artifacts\snc-build\snc-env-guard.dll`
	probePath := `C:\android\globalnet\artifacts\snc-build\snc-probe.exe`
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("shield DLL missing: %v", err)
	}
	if _, err := os.Stat(probePath); err != nil {
		t.Skipf("probe binary missing: %v", err)
	}

	tun := core.DefaultTunConfig()
	tun.AddressCIDR = "127.0.0.1/32"
	tun.GatewayIP = "127.0.0.1"
	pol := &core.PoolPolicy{
		Tun:              tun,
		Pool1Apps:        []string{probePath},
		XrayExePath:      `C:\Windows\System32\cmd.exe`,
		VpnServerIPs:     []string{"203.0.113.10"},
		VpnServerPort:    443,
		BlockIPv6ForPool: true,
	}

	outFile := filepath.Join(t.TempDir(), "dns-timeout.json")
	type res struct {
		rc  int
		err error
	}
	done := make(chan res, 1)
	start := time.Now()
	go func() {
		rc, err := LaunchWithShield(
			probePath,
			[]string{
				"--host=nonexistent.invalid",
				"--skip-http",
				"--test-getaddrinfoex",
				"--out-file=" + outFile,
			},
			dllPath,
			"POOL1",
			pol,
			1, // Software Loopback: DNS packets to 1.1.1.1/8.8.8.8 cannot be answered -> tests bounded timeout
			uint32(os.Getpid()),
			true,
		)
		done <- res{rc: rc, err: err}
	}()

	select {
	case r := <-done:
		if r.err != nil || r.rc != 0 {
			t.Fatalf("LaunchWithShield DNS timeout probe failed: rc=%d err=%v", r.rc, r.err)
		}
		if elapsed := time.Since(start); elapsed > 8*time.Second {
			t.Fatalf("DNS timeout probe took too long: %v (want <= 8s)", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DNS probe hung >10s (recv timeout regression)")
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read dns-timeout report: %v", err)
	}
	var rep struct {
		GetAddrInfoExOk  bool   `json:"getaddrinfoex_ok"`
		GetAddrInfoExErr string `json:"getaddrinfoex_error"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("parse dns-timeout report: %v", err)
	}
	if rep.GetAddrInfoExOk {
		t.Fatalf("expected unreachable loopback TUN DNS query to fail cleanly, got ok=true")
	}
}
