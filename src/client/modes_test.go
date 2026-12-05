//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vital/snc/core"
	"golang.org/x/sys/windows"
)

func installMockZapretFiles(t *testing.T, zapretDir string) {
	t.Helper()
	binDir := filepath.Join(zapretDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "winws.exe"), []byte("MZ-stub"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "WinDivert64.sys"), []byte("MZ-stub"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestUIModePreservesAllExpertSettings(t *testing.T) {
	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.wlDetectedInit = true
	app.wlDetected = map[string]string{}
	app.zapretAppsInit = true
	app.zapretDetectedApps = map[string]string{}

	if got := app.vault.Snapshot().EffectiveUIMode(); got != "auto" {
		t.Fatalf("expected default UIMode 'auto', got %q", got)
	}

	// Switch to Expert and configure custom Zapret args, probe URLs, domain rule, and system-wide flag.
	if st, err := app.SetUIMode("expert"); err != nil || st.UIMode != "expert" {
		t.Fatalf("SetUIMode(expert) failed: st=%+v err=%v", st, err)
	}
	installMockZapretFiles(t, app.zapretDir())
	if _, err := app.SetZapretEnabled(true); err != nil {
		t.Fatalf("SetZapretEnabled: %v", err)
	}
	if _, err := app.SetZapretStrategy("", "--wf-tcp=443 --dpi-desync=fake"); err != nil {
		t.Fatalf("SetZapretStrategy custom: %v", err)
	}
	if _, err := app.SetZapretOptions(false, true, []string{"custom.example.org"}); err != nil {
		t.Fatalf("SetZapretOptions: %v", err)
	}
	if _, err := app.UpsertSiteRule("custom-site.com", "direct"); err != nil {
		t.Fatalf("UpsertSiteRule: %v", err)
	}
	if _, err := app.SetSystemWideDefault(false); err != nil {
		t.Fatalf("SetSystemWideDefault: %v", err)
	}

	// Switch to Auto and back to Expert — zero settings may be lost or overwritten.
	if st, err := app.SetUIMode("auto"); err != nil || st.UIMode != "auto" {
		t.Fatalf("SetUIMode(auto) failed: err=%v", err)
	}
	snapAuto := app.vault.Snapshot()
	if snapAuto.Zapret == nil || snapAuto.Zapret.CustomArgs != "--wf-tcp=443 --dpi-desync=fake" {
		t.Fatalf("custom zapret args lost in auto mode: %+v", snapAuto.Zapret)
	}
	if snapAuto.Zapret.CheckFreeze16KB != false || len(snapAuto.Zapret.ProbeTestURLs) != 1 || snapAuto.Zapret.ProbeTestURLs[0] != "custom.example.org" {
		t.Fatalf("zapret probe options lost in auto mode: %+v", snapAuto.Zapret)
	}
	if snapAuto.IsSystemWide() != false {
		t.Fatalf("system_wide_default lost in auto mode")
	}
	if snapAuto.DomainRouting == nil || len(snapAuto.DomainRouting.SiteRules) != 1 || snapAuto.DomainRouting.SiteRules[0].Pattern != "custom-site.com" {
		t.Fatalf("domain site rule lost in auto mode")
	}

	if st, err := app.SetUIMode("expert"); err != nil || st.UIMode != "expert" {
		t.Fatalf("SetUIMode(expert) restore failed: err=%v", err)
	}
}

func TestAutoConnectKeyAndStandaloneDPIDirectPolicy(t *testing.T) {
	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.wlDetectedInit = true
	app.wlDetected = map[string]string{}
	app.zapretAppsInit = true
	app.zapretDetectedApps = map[string]string{}

	installMockZapretFiles(t, app.zapretDir())
	if _, err := app.SetZapretEnabled(true); err != nil {
		t.Fatalf("SetZapretEnabled: %v", err)
	}

	// 1. With 0 VPN pools and Zapret enabled, buildPolicyAndSecrets produces a valid DPIDirectOnly policy.
	pol, dpapi, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets in standalone DPI-Direct mode failed: %v", err)
	}
	if !pol.IsDPIDirectOnly() || dpapi != "" {
		t.Fatalf("expected DPIDirectOnly=true and empty dpapi, got only=%v dpapi=%q", pol.IsDPIDirectOnly(), dpapi)
	}
	if pol.Zapret == nil || !pol.Zapret.Enabled {
		t.Fatalf("expected pol.Zapret.Enabled=true")
	}

	// 2. AutoConnectKey imports key and automatically binds pool1 without needing manual pool creation.
	vlessURI := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=reality&type=tcp&sni=www.microsoft.com&pbk=testPublicKey12345&sid=ab12&flow=xtls-rprx-vision#AutoNode"
	st, err := app.AutoConnectKey(vlessURI)
	if err != nil {
		t.Fatalf("AutoConnectKey failed: %v", err)
	}
	if len(st.Pools) != 1 || st.Pools[0].ID != "pool1" || st.Pools[0].ServerID == "" {
		t.Fatalf("expected auto-created pool1 bound to server, got %+v", st.Pools)
	}
	if !st.VPNEnabled {
		t.Fatalf("expected VPNEnabled=true after AutoConnectKey")
	}

	// 3. Preserving expert custom args & disabling VPN again enters DPIDirectOnly cleanly without deleting pool1.
	if _, err := app.SetZapretStrategy("", "--wf-tcp=443 --dpi-desync=multisplit"); err != nil {
		t.Fatalf("SetZapretStrategy: %v", err)
	}
	if _, err := app.SetVPNEnabled(false); err != nil {
		t.Fatalf("SetVPNEnabled(false): %v", err)
	}
	pol2, dpapi2, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets after SetVPNEnabled(false): %v", err)
	}
	if !pol2.IsDPIDirectOnly() || dpapi2 != "" {
		t.Fatalf("expected DPIDirectOnly after SetVPNEnabled(false), got only=%v dpapi=%q", pol2.IsDPIDirectOnly(), dpapi2)
	}
	if pol2.Zapret == nil || pol2.Zapret.CustomArgs != "--wf-tcp=443 --dpi-desync=multisplit" {
		t.Fatalf("expected zapret custom args preserved in standalone policy: %+v", pol2.Zapret)
	}
	if len(app.vault.Snapshot().Pools) != 1 {
		t.Fatalf("expected pool1 preserved in vault while VPN disabled")
	}
	_ = core.TargetDPIDirect
}

func TestStrictPoolAndKillSwitchPersistenceAndPolicy(t *testing.T) {
	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.wlDetectedInit = true
	app.wlDetected = map[string]string{}
	app.zapretAppsInit = true
	app.zapretDetectedApps = map[string]string{}

	vlessURI := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=reality&type=tcp&sni=www.microsoft.com&pbk=testPublicKey12345&sid=ab12&flow=xtls-rprx-vision#StrictNode"
	if _, err := app.AutoConnectKey(vlessURI); err != nil {
		t.Fatalf("AutoConnectKey: %v", err)
	}
	if _, err := app.SetUIMode("expert"); err != nil {
		t.Fatal(err)
	}
	if st, err := app.SetPoolStrictVPN("pool1", true); err != nil || !st.Pools[0].StrictVPN {
		t.Fatalf("SetPoolStrictVPN failed: err=%v st=%+v", err, st.Pools)
	}
	if st, err := app.SetSystemWideStrictKillSwitch(true); err != nil || !st.SystemWideStrictKillSwitch {
		t.Fatalf("SetSystemWideStrictKillSwitch failed: err=%v", err)
	}

	// Switch Expert -> Auto -> Expert and verify both security flags remain persisted.
	if _, err := app.SetUIMode("auto"); err != nil {
		t.Fatal(err)
	}
	stBack, err := app.SetUIMode("expert")
	if err != nil {
		t.Fatal(err)
	}
	if !stBack.Pools[0].StrictVPN || !stBack.SystemWideStrictKillSwitch {
		t.Fatalf("security flags lost across mode toggle: strict=%v ks=%v", stBack.Pools[0].StrictVPN, stBack.SystemWideStrictKillSwitch)
	}

	pol, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets failed: %v", err)
	}
	if !pol.Pool1StrictVPN || !pol.AllVpnPoolsStrict() {
		t.Fatalf("expected Pool1StrictVPN and AllVpnPoolsStrict in built policy")
	}
	if !pol.SystemWideStrictKillSwitch || !pol.BlockIPv6ForPool {
		t.Fatalf("expected SystemWideStrictKillSwitch and BlockIPv6ForPool in built policy")
	}
}

func TestListInstalledAppsDiscoversAndDeduplicates(t *testing.T) {
	list := ListInstalledApps()
	if len(list) == 0 {
		t.Fatalf("expected ListInstalledApps() to discover at least one installed Windows application")
	}
	seen := make(map[string]bool, len(list))
	for _, a := range list {
		norm := strings.ToLower(filepath.Clean(a.ExePath))
		if seen[norm] {
			t.Fatalf("duplicate exe_path %q in ListInstalledApps()", a.ExePath)
		}
		seen[norm] = true
		if a.Source != "installed" {
			t.Fatalf("expected source 'installed', got %q", a.Source)
		}
	}
}

func openLockedWindowsHandle(t *testing.T, path string) windows.Handle {
	t.Helper()
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	// Hold open with FILE_SHARE_READ | FILE_SHARE_DELETE (no FILE_SHARE_WRITE),
	// matching how Windows locks mapped DLLs (snc-env-guard*.dll) loaded by another process.
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%s): %v", path, err)
	}
	return h
}

func TestCopyFileIfChangedHandlesLockedIdenticalAndUpdatedFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.dll")
	dst := filepath.Join(dir, "dst.dll")

	payloadV1 := []byte("MZ-env-guard-v1-payload-bytes")
	if err := os.WriteFile(dst, payloadV1, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, payloadV1, 0644); err != nil {
		t.Fatal(err)
	}
	// Simulate reinstall updating src timestamp while dst is locked by an existing process.
	newer := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(src, newer, newer); err != nil {
		t.Fatal(err)
	}

	hLock1 := openLockedWindowsHandle(t, dst)
	if err := copyFileIfChanged(src, dst); err != nil {
		_ = windows.CloseHandle(hLock1)
		t.Fatalf("expected identical locked file to succeed without write lock error, got: %v", err)
	}
	_ = windows.CloseHandle(hLock1)

	// Now verify updated bytes hot-swap via rename-aside even while old dst handle remains open.
	payloadV2 := []byte("MZ-env-guard-v2-updated-payload-bytes")
	if err := os.WriteFile(src, payloadV2, 0644); err != nil {
		t.Fatal(err)
	}
	hLock2 := openLockedWindowsHandle(t, dst)
	if err := copyFileIfChanged(src, dst); err != nil {
		_ = windows.CloseHandle(hLock2)
		t.Fatalf("expected updated locked file hot-swap to succeed, got: %v", err)
	}
	_ = windows.CloseHandle(hLock2)

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payloadV2) {
		t.Fatalf("expected %q at dst after hot-swap, got %q", payloadV2, got)
	}
	cleanupStaleOldFiles(dir)
}
