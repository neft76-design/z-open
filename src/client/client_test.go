//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/ipc"
)

func TestVaultImportBuildPolicyAndAppAssignment(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewNexusApp(tmp)
	if err != nil {
		t.Fatalf("NewNexusApp failed: %v", err)
	}
	if got := len(app.GetDashboardState().Pools); got != 0 {
		t.Fatalf("fresh install vault must have 0 pools, got %d", got)
	}
	if _, err := app.ApplyAndStart(); err == nil {
		t.Fatalf("expected error activating when 0 pools exist")
	}

	res, err := app.ImportFromText(
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com#NodeOne\n" +
			"awg://PRIVKEY123@203.0.113.12:51820?public_key=PUBKEY456&Jc=5&Jmin=10&Jmax=50&S1=15&H1=100-200#AmneziaNode\n",
	)
	if err != nil || res.Added != 2 {
		t.Fatalf("expected 2 imported servers, got %+v err=%v", res, err)
	}
	snap := app.vault.Snapshot()
	for _, srv := range snap.Servers {
		if strings.Contains(srv.RedactedSummary, "PRIVKEY") || strings.Contains(srv.RedactedSummary, "203.0.113") {
			t.Fatalf("RedactedSummary leaked secret: %s", srv.RedactedSummary)
		}
	}

	st, err := app.CreatePool("Основной пул", "cyan", snap.Servers[0].ID, []string{`C:\Apps\Browser\browser.exe`})
	if err != nil || len(st.Pools) != 1 || st.Pools[0].ID != "pool1" {
		t.Fatalf("expected pool1 first, got %+v err=%v", st.Pools, err)
	}

	st, err = app.CreatePool("Игровой пул", "violet", snap.Servers[1].ID, []string{`C:\Apps\Game\game.exe`})
	if err != nil {
		t.Fatalf("CreatePool failed: %v", err)
	}
	if len(st.Pools) != 2 || st.Pools[1].AddressCIDR != "10.240.1.2/24" || st.Pools[1].ServerEngine != "singbox" {
		t.Fatalf("unexpected pool2 state: %+v", st.Pools)
	}

	// Reassign from pool2 to direct — must remove from pool2 atomically.
	st, err = app.AssignAppToPool(`C:\Apps\Game\game.exe`, "direct")
	if err != nil {
		t.Fatalf("AssignAppToPool failed: %v", err)
	}
	if len(st.Pools[1].Apps) != 0 || len(st.DirectApps) != 1 || filepath.Base(st.DirectApps[0]) != "game.exe" {
		t.Fatalf("app move to direct failed: pool2=%v direct=%v", st.Pools[1].Apps, st.DirectApps)
	}

	manualURI, err := BuildManualURI(ManualServerInput{
		Name: "MyHy2", Protocol: "hysteria2", Address: "203.0.113.15", Port: 443,
		Credential: "pw123", SNI: "example.com", ObfsType: "salamander", ObfsPassword: "obf", UpMbps: 50, DownMbps: 150,
	})
	if err != nil {
		t.Fatalf("BuildManualURI failed: %v", err)
	}
	parsed, err := core.ParseVPNURI(manualURI)
	if err != nil || parsed.Protocol != "hysteria2" || parsed.ObfsType != "salamander" {
		t.Fatalf("parsed manual URI mismatch: %+v err=%v", parsed, err)
	}
}

func TestIsManagedTransportExe(t *testing.T) {
	dataDir := `C:\ProgramData\SNC-Client`
	binDir := `C:\Tools\Z-Open`
	cases := []struct {
		path string
		want bool
	}{
		{`C:\ProgramData\SNC-Client\xray.exe`, true},
		{`c:\programdata\snc-client\snc-singbox.exe`, true},
		{`C:\Tools\Z-Open\XRAY.EXE`, true},
		{`C:\ProgramData\SNC-Client\snc-service.exe`, false},
		{`C:\Other\VPN\xray.exe`, false},
		{`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isManagedTransportExe(tc.path, dataDir, binDir); got != tc.want {
			t.Errorf("isManagedTransportExe(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDomainRoutingClientBindings(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewNexusApp(tmp)
	if err != nil {
		t.Fatalf("NewNexusApp failed: %v", err)
	}
	// Keep this test deterministic regardless of host-installed Russian apps.
	app.wlMu.Lock()
	app.wlDetected = map[string]string{}
	app.wlDetectedInit = true
	app.wlMu.Unlock()
	st := app.GetDashboardState()
	if st.DomainRouting == nil || !st.DomainRouting.Enabled || st.DomainRouting.DefaultTarget != "pool1" {
		t.Fatalf("expected enabled default domain routing -> pool1, got %+v", st.DomainRouting)
	}
	if m := app.TestDomainMatch("gosuslugi.ru"); m.Target != "direct" {
		t.Fatalf("expected gosuslugi.ru -> direct, got %+v", m)
	}
	if m := app.TestDomainMatch("сайт.рф"); m.Target != "direct" {
		t.Fatalf("expected сайт.рф -> direct, got %+v", m)
	}
	if m := app.TestDomainMatch("localhost"); m.Target != "direct" {
		t.Fatalf("expected localhost -> direct, got %+v", m)
	}
	if m := app.TestDomainMatch("openai.com"); m.Target != "pool1" {
		t.Fatalf("expected openai.com -> pool1, got %+v", m)
	}

	// Duplicate collision guard: adding .com -> pool1 (already default) does not add duplicate rule.
	if mut, err := app.UpsertZoneRule(".com", "pool1"); err != nil || mut.Action != "already_default" {
		t.Fatalf("expected already_default for .com -> pool1, got %+v err=%v", mut, err)
	}

	// Create pool2 and route .ru to pool2 + special.ru exception to pool1.
	if _, err := app.ImportFromText("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443#S1"); err != nil {
		t.Fatalf("import failed: %v", err)
	}
	srvID := app.GetDashboardState().Servers[0].ID
	if _, err := app.CreatePool("Пул 1", "cyan", srvID, []string{`C:\Apps\browser.exe`}); err != nil {
		t.Fatalf("CreatePool pool1 failed: %v", err)
	}
	if _, err := app.CreatePool("Пул 2", "violet", srvID, nil); err != nil {
		t.Fatalf("CreatePool pool2 failed: %v", err)
	}
	if mut, err := app.UpsertZoneRule(".ru", "pool2"); err != nil || mut.Action != "moved" {
		t.Fatalf("expected .ru moved -> pool2, got %+v err=%v", mut, err)
	}
	if mut, err := app.UpsertSiteRule("special.ru", "pool1"); err != nil || mut.Action != "added" {
		t.Fatalf("expected special.ru -> pool1, got %+v err=%v", mut, err)
	}
	if m := app.TestDomainMatch("special.ru"); m.Target != "pool1" || m.MatchedBy != "site" {
		t.Fatalf("special.ru = %+v, want pool1 site", m)
	}
	if m := app.TestDomainMatch("example-other.ru"); m.Target != "pool2" || m.MatchedBy != "zone" {
		t.Fatalf("example-other.ru = %+v, want pool2 zone", m)
	}
	if m := app.TestDomainMatch("vk.com"); m.Target != "direct" || m.MatchedBy != "group" {
		t.Fatalf("vk.com = %+v, want direct group", m)
	}

	// Point site override beats built-in ru-whitelist; custom groups work end-to-end.
	if mut, err := app.UpsertSiteRule("vk.com", "pool1"); err != nil || mut.Action != "added" {
		t.Fatalf("expected vk.com override added, got %+v err=%v", mut, err)
	}
	if m := app.TestDomainMatch("vk.com"); m.Target != "pool1" || m.MatchedBy != "site" {
		t.Fatalf("vk.com after point override = %+v, want pool1 site", m)
	}
	if st, err = app.UpsertDomainGroup("", "Dev AI", "Tools", "pool2", true, "openai.com\nclaude.ai"); err != nil {
		t.Fatalf("UpsertDomainGroup failed: %v", err)
	}
	if len(st.DomainRouting.Groups) != 2 {
		t.Fatalf("expected 2 groups (1 built-in + 1 custom), got %d", len(st.DomainRouting.Groups))
	}
	customID := st.DomainRouting.Groups[len(st.DomainRouting.Groups)-1].ID
	if st, err = app.SetDomainGroupEnabled(core.BuiltInWhitelistGroupID, false); err != nil {
		t.Fatalf("SetDomainGroupEnabled failed: %v", err)
	}
	if m := app.TestDomainMatch("yastatic.net"); m.Target != "pool1" {
		t.Fatalf("after disabling whitelist, yastatic.net = %+v, want pool1", m)
	}
	if st, err = app.ResetBuiltInWhitelist(); err != nil || !st.DomainRouting.Groups[0].Enabled {
		t.Fatalf("ResetBuiltInWhitelist failed: err=%v groups=%+v", err, st.DomainRouting.Groups)
	}
	if _, err = app.DeleteDomainGroup(customID); err != nil {
		t.Fatalf("DeleteDomainGroup failed: %v", err)
	}

	// Deleting pool2 cleans up rules targeting pool2.
	if _, err := app.DeletePool("pool2"); err != nil {
		t.Fatalf("DeletePool failed: %v", err)
	}
	if m := app.TestDomainMatch("example-other.ru"); m.Target != "pool1" {
		t.Fatalf("after DeletePool(pool2), example-other.ru = %+v, want pool1", m)
	}
}

func TestWizardPreviewAndCreatePoolConfigured(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewNexusApp(tmp)
	if err != nil {
		t.Fatalf("NewNexusApp failed: %v", err)
	}

	pAwg := app.PreviewKeyInput("awg://PRIVKEY123@203.0.113.12:51820?public_key=PUBKEY456&Jc=4#MyAWG")
	if !pAwg.Valid || pAwg.Protocol != "amneziawg" || pAwg.Engine != "singbox" {
		t.Fatalf("PreviewKeyInput awg mismatch: %+v", pAwg)
	}
	pSub := app.PreviewKeyInput("https://example.com/sub/token123")
	if !pSub.Valid || !pSub.IsSubscriptionURL {
		t.Fatalf("PreviewKeyInput subscription mismatch: %+v", pSub)
	}

	imp, err := app.ImportKeyForWizard("hy2://pw123@203.0.113.15:443?sni=example.com#FastHy2")
	if err != nil || imp.ServerID == "" || imp.Preview.Protocol != "hysteria2" || imp.Preview.Engine != "singbox" {
		t.Fatalf("ImportKeyForWizard failed: %+v err=%v", imp, err)
	}

	// Create first pool WITHOUT activating yet and with whitelist explicitly opted out, then delete pool1.
	st, err := app.CreatePoolConfigured(CreatePoolRequest{
		Name:            "Мой первый пул",
		Color:           "cyan",
		ServerID:        imp.ServerID,
		Apps:            []string{`C:\Apps\edge.exe`},
		EnableWhitelist: false,
		ActivateNow:     false,
	})
	if err != nil || len(st.Pools) != 1 || st.Pools[0].ID != "pool1" {
		t.Fatalf("CreatePoolConfigured failed: pools=%+v err=%v", st.Pools, err)
	}
	if st.DomainRouting.Groups[0].Enabled {
		t.Fatalf("expected ru-whitelist disabled when EnableWhitelist=false")
	}

	st, err = app.DeletePool("pool1")
	if err != nil || len(st.Pools) != 0 {
		t.Fatalf("expected pool1 deleted back to 0 pools, got %+v err=%v", st.Pools, err)
	}
}

func TestSystemWideDefaultAndPerPoolWhitelistControl(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewNexusApp(tmp)
	if err != nil {
		t.Fatalf("NewNexusApp failed: %v", err)
	}
	// Keep this test deterministic regardless of host-installed Russian apps.
	app.wlMu.Lock()
	app.wlDetected = map[string]string{}
	app.wlDetectedInit = true
	app.wlMu.Unlock()
	st := app.GetDashboardState()
	if !st.SystemWideDefault {
		t.Fatalf("fresh install must default to SystemWideDefault=true")
	}
	if st.WhitelistTarget != "direct" {
		t.Fatalf("fresh install must default to WhitelistTarget=direct, got %q", st.WhitelistTarget)
	}

	imp, err := app.ImportKeyForWizard("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com#NodeOne")
	if err != nil {
		t.Fatalf("ImportKeyForWizard failed: %v", err)
	}

	// Create pool1 with 0 apps in system-wide mode + 1 DIRECT exclusion app; White List defaults to DIRECT.
	st, err = app.CreatePoolConfigured(CreatePoolRequest{
		Name:            "Основной VPN",
		Color:           "cyan",
		ServerID:        imp.ServerID,
		Apps:            nil,
		DirectApps:      []string{`C:\Apps\LocalBank\bank.exe`},
		WhitelistTarget: "direct",
		ActivateNow:     false,
	})
	if err != nil || len(st.Pools) != 1 || len(st.DirectApps) != 1 || st.WhitelistTarget != "direct" {
		t.Fatalf("CreatePoolConfigured system-wide failed: pools=%+v direct=%+v wl=%q err=%v", st.Pools, st.DirectApps, st.WhitelistTarget, err)
	}
	if m := app.TestDomainMatch("gosuslugi.ru"); m.Target != "direct" {
		t.Fatalf("expected gosuslugi.ru -> direct by default, got %+v", m)
	}

	// Policy builds cleanly with 0 apps on pool1 when SystemWideDefault=true.
	pol, _, err := app.buildPolicyAndSecrets()
	if err != nil || !pol.SystemWideDefault || len(pol.Pool1Apps) != 0 || len(pol.Pool2Apps) != 1 {
		t.Fatalf("buildPolicyAndSecrets failed: pol=%+v err=%v", pol, err)
	}

	// Switch White List into pool1 via Pool Settings binding -> gosuslugi.ru, vk.com, сайт.рф go into pool1, localhost stays direct.
	st, err = app.SetWhitelistTarget("pool1")
	if err != nil || st.WhitelistTarget != "pool1" {
		t.Fatalf("SetWhitelistTarget(pool1) failed: wl=%q err=%v", st.WhitelistTarget, err)
	}
	for _, host := range []string{"gosuslugi.ru", "vk.com", "сайт.рф"} {
		if m := app.TestDomainMatch(host); m.Target != "pool1" {
			t.Fatalf("after SetWhitelistTarget(pool1), %s -> %+v, want pool1", host, m)
		}
	}
	if m := app.TestDomainMatch("localhost"); m.Target != "direct" {
		t.Fatalf("localhost must remain direct, got %+v", m)
	}

	// Switch White List back to direct.
	st, err = app.SetWhitelistTarget("direct")
	if err != nil || st.WhitelistTarget != "direct" {
		t.Fatalf("SetWhitelistTarget(direct) failed: wl=%q err=%v", st.WhitelistTarget, err)
	}
	if m := app.TestDomainMatch("gosuslugi.ru"); m.Target != "direct" {
		t.Fatalf("after SetWhitelistTarget(direct), gosuslugi.ru -> %+v, want direct", m)
	}

	// Toggle off SystemWideDefault -> per-app mode now requires >=1 app in pool1.
	st, err = app.SetSystemWideDefault(false)
	if err != nil || st.SystemWideDefault {
		t.Fatalf("SetSystemWideDefault(false) failed: %v", err)
	}
	if _, _, err := app.buildPolicyAndSecrets(); err == nil {
		t.Fatalf("expected buildPolicyAndSecrets error in per-app mode with 0 apps on pool1")
	}
}

func TestWhitelistAppsPresetAndPointOverrides(t *testing.T) {
	defs := BuiltInWhitelistAppDefs()
	if len(defs) < 15 {
		t.Fatalf("expected curated Russian apps preset (>=15 entries), got %d", len(defs))
	}

	cands := []DiscoveredApp{
		{Name: "MAX", ExePath: `C:\Users\user\AppData\Local\Programs\MAX\MAX.exe`},
		{Name: "Yandex Browser", ExePath: `C:\Users\user\AppData\Local\Yandex\YandexBrowser\Application\browser.exe`},
		{Name: "Other Browser", ExePath: `C:\Apps\Other\browser.exe`},
		{Name: "VK Messenger", ExePath: `C:\Users\user\AppData\Local\Programs\VK Messenger\VK Messenger.exe`},
	}
	det := detectWhitelistAppsFromCandidates(defs, cands, false)
	if det["ru-app-max"] != `C:\Users\user\AppData\Local\Programs\MAX\MAX.exe` {
		t.Fatalf("MAX not detected: %+v", det)
	}
	if det["ru-app-yandex-browser"] != `C:\Users\user\AppData\Local\Yandex\YandexBrowser\Application\browser.exe` {
		t.Fatalf("Yandex Browser not detected cleanly: %+v", det)
	}
	if det["ru-app-vk-messenger"] != `C:\Users\user\AppData\Local\Programs\VK Messenger\VK Messenger.exe` {
		t.Fatalf("VK Messenger not detected: %+v", det)
	}

	// Verify path_contains guard rejects unrelated browser.exe.
	detOnlyOther := detectWhitelistAppsFromCandidates(defs, []DiscoveredApp{
		{Name: "Other Browser", ExePath: `C:\Apps\Other\browser.exe`},
	}, false)
	if _, ok := detOnlyOther["ru-app-yandex-browser"]; ok {
		t.Fatalf("unrelated browser.exe must NOT match ru-app-yandex-browser")
	}

	tmp := t.TempDir()
	app, err := NewNexusApp(tmp)
	if err != nil {
		t.Fatalf("NewNexusApp failed: %v", err)
	}
	// Inject deterministic detection map so unit test does not depend on host software.
	app.wlMu.Lock()
	app.wlDetected = det
	app.wlDetectedInit = true
	app.wlMu.Unlock()

	imp, err := app.ImportKeyForWizard("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com#NodeOne")
	if err != nil {
		t.Fatalf("ImportKeyForWizard failed: %v", err)
	}
	if _, err := app.CreatePool("Основной VPN", "cyan", imp.ServerID, nil); err != nil {
		t.Fatalf("CreatePool failed: %v", err)
	}

	// Default: WhitelistAppsEnabled=true and WhitelistTarget=direct -> detected apps flow into Pool2Apps (DIRECT),
	// AND DynamicAppPreset is embedded into PoolPolicy so snc-service catches newly installed / portable apps on the fly.
	pol, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets failed: %v", err)
	}
	if len(pol.Pool2Apps) != 3 {
		t.Fatalf("expected 3 preset apps in DIRECT Pool2Apps, got %v", pol.Pool2Apps)
	}
	if pol.DynamicAppPreset == nil || !pol.DynamicAppPreset.Enabled || pol.DynamicAppPreset.Target != "direct" || len(pol.DynamicAppPreset.Rules) < 15 {
		t.Fatalf("expected populated DynamicAppPreset in policy, got %+v", pol.DynamicAppPreset)
	}

	// Point exclusion: exclude Yandex Browser from preset -> only 2 active apps remain in DIRECT.
	st, err := app.SetWhitelistAppExcluded("ru-app-yandex-browser", true)
	if err != nil {
		t.Fatalf("SetWhitelistAppExcluded failed: %v", err)
	}
	_, activePaths := buildWhitelistAppViews(app.vault.Snapshot(), det, st.WhitelistTarget)
	if len(activePaths) != 2 {
		t.Fatalf("after excluding yandex browser, expected 2 active preset apps, got %v", activePaths)
	}

	// Add a custom app into the preset -> 3 active apps in DIRECT.
	st, err = app.AddCustomWhitelistApp(`C:\Apps\MyRussianBank\client.exe`)
	if err != nil {
		t.Fatalf("AddCustomWhitelistApp failed: %v", err)
	}
	_, activePaths = buildWhitelistAppViews(app.vault.Snapshot(), det, st.WhitelistTarget)
	if len(activePaths) != 3 {
		t.Fatalf("after AddCustomWhitelistApp, expected 3 active preset apps, got %v", activePaths)
	}

	// Switch White List target to pool1 -> preset apps follow White List into pool1 automatically!
	st, err = app.SetWhitelistTarget("pool1")
	if err != nil {
		t.Fatalf("SetWhitelistTarget(pool1) failed: %v", err)
	}
	views, activePaths := buildWhitelistAppViews(app.vault.Snapshot(), det, st.WhitelistTarget)
	if len(activePaths) != 3 {
		t.Fatalf("after SetWhitelistTarget(pool1), want 3 active preset apps, got %v", activePaths)
	}
	for _, v := range views {
		if v.ID == "ru-app-max" && v.EffectivePool != "pool1" {
			t.Fatalf("expected MAX effective_pool=pool1, got %+v", v)
		}
		if v.ID == "ru-app-yandex-browser" && v.EffectivePool != "auto" {
			t.Fatalf("expected excluded Yandex Browser effective_pool=auto, got %+v", v)
		}
	}

	// Reset overrides restores Yandex Browser back into preset (4 active apps -> pool1).
	st, err = app.ResetWhitelistAppOverrides()
	if err != nil {
		t.Fatalf("ResetWhitelistAppOverrides failed: %v", err)
	}
	_, activePaths = buildWhitelistAppViews(app.vault.Snapshot(), det, st.WhitelistTarget)
	if len(activePaths) != 4 {
		t.Fatalf("after ResetWhitelistAppOverrides, want 4 active apps in pool1, got %v", activePaths)
	}

	// Verify embedded Z Open icon resource ID 1 loads from rsrc_windows_amd64.syso.
	hInst, _, _ := procGetModuleHandleTray.Call(0)
	if hIcon, _, _ := procLoadImageW.Call(hInst, 1, trayImageIcon, 32, 32, trayLrShared); hIcon == 0 {
		t.Errorf("embedded RT_GROUP_ICON resource ID 1 failed to load in snc-client")
	}

	// Assigning Yandex Browser (and helper service_update.exe) manually to pool1 auto-excludes ru-app-yandex-browser
	// and leaves zero overlap with Pool2Apps; returning ru-app-yandex-browser via SetWhitelistAppExcluded(..., false)
	// clears BOTH browser.exe and service_update.exe from pool1.Apps and restores Yandex Browser into DIRECT Pool2Apps.
	_, err = app.SetWhitelistTarget("direct")
	if err != nil {
		t.Fatalf("SetWhitelistTarget(direct) failed: %v", err)
	}
	ybPath := `C:\Users\Tester\AppData\Local\Yandex\YandexBrowser\Application\browser.exe`
	ybHelperPath := `C:\Program Files (x86)\Yandex\YandexBrowser\26.11.1.1152\service_update.exe`
	st, err = app.AssignAppToPool(ybPath, "pool1")
	if err != nil {
		t.Fatalf("AssignAppToPool(yb, pool1) failed: %v", err)
	}
	st, err = app.AssignAppToPool(ybHelperPath, "pool1")
	if err != nil {
		t.Fatalf("AssignAppToPool(service_update.exe, pool1) failed: %v", err)
	}
	// Use a fresh temp dir so non-elevated test runs don't collide with the existing 0600/Admin-ACL pool1.dpapi created above.
	app.dataDir = t.TempDir()
	pol2, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets after manual Yandex assign failed: %v", err)
	}
	hasExclYB := false
	for _, ex := range pol2.DynamicAppPreset.ExcludedIDs {
		if ex == "ru-app-yandex-browser" {
			hasExclYB = true
		}
	}
	if !hasExclYB {
		t.Fatalf("expected ru-app-yandex-browser in ExcludedIDs after manual pool1 assign, got %+v", pol2.DynamicAppPreset.ExcludedIDs)
	}
	for _, d := range pol2.Pool2Apps {
		if strings.EqualFold(d, ybPath) {
			t.Fatalf("Yandex Browser leaked into Pool2Apps despite manual pool1 assign: %+v", pol2.Pool2Apps)
		}
	}
	foundInP1 := false
	for _, a := range pol2.Pool1Apps {
		if strings.EqualFold(a, ybPath) {
			foundInP1 = true
		}
	}
	if !foundInP1 {
		t.Fatalf("expected Yandex Browser in Pool1Apps, got %+v", pol2.Pool1Apps)
	}

	// Return Yandex Browser to White List preset -> clears BOTH browser.exe and service_update.exe from pool1.Apps.
	st, err = app.SetWhitelistAppExcluded("ru-app-yandex-browser", false)
	if err != nil {
		t.Fatalf("SetWhitelistAppExcluded(ru-app-yandex-browser, false) failed: %v", err)
	}
	app.dataDir = t.TempDir()
	pol3, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets after returning Yandex Browser failed: %v", err)
	}
	for _, a := range pol3.Pool1Apps {
		if strings.EqualFold(a, ybPath) || strings.EqualFold(a, ybHelperPath) {
			t.Fatalf("expected browser.exe and service_update.exe cleared from Pool1Apps after returning to White List, got %+v", pol3.Pool1Apps)
		}
	}
	// Make detected map match ybPath for checking Pool2Apps restoration.
	app.wlMu.Lock()
	app.wlDetected["ru-app-yandex-browser"] = ybPath
	app.wlMu.Unlock()
	app.dataDir = t.TempDir()
	pol3b, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets(pol3b) failed: %v", err)
	}
	restoredDirect := false
	for _, d := range pol3b.Pool2Apps {
		if strings.EqualFold(d, ybPath) {
			restoredDirect = true
		}
	}
	if !restoredDirect {
		t.Fatalf("expected Yandex Browser restored to Pool2Apps DIRECT after SetWhitelistAppExcluded(false), got %+v", pol3b.Pool2Apps)
	}

	// Exclude Yandex Browser from White List -> removed from Pool2Apps and Pool1Apps remains clean.
	st, err = app.SetWhitelistAppExcluded("ru-app-yandex-browser", true)
	if err != nil {
		t.Fatalf("SetWhitelistAppExcluded(ru-app-yandex-browser, true) failed: %v", err)
	}
	app.dataDir = t.TempDir()
	pol4, _, err := app.buildPolicyAndSecrets()
	if err != nil {
		t.Fatalf("buildPolicyAndSecrets after excluding Yandex Browser failed: %v", err)
	}
	for _, d := range pol4.Pool2Apps {
		if strings.EqualFold(d, ybPath) {
			t.Fatalf("excluded Yandex Browser must not remain in Pool2Apps: %+v", pol4.Pool2Apps)
		}
	}
	for _, a := range pol4.Pool1Apps {
		if strings.EqualFold(a, ybPath) || strings.EqualFold(a, ybHelperPath) {
			t.Fatalf("expected Pool1Apps clean after preset exclusion, got %+v", pol4.Pool1Apps)
		}
	}
	_ = st
}

func TestEvaluateKillSwitchState(t *testing.T) {
	// 1. No static WFP barriers -> off
	ksOff := evaluateKillSwitchState(true, true, false, &wfp.BarrierStatus{}, nil)
	if ksOff.Mode != "off" || ksOff.Scope != "none" || ksOff.Active || ksOff.Triggered {
		t.Fatalf("expected kill_switch off, got %+v", ksOff)
	}

	// 2. Armed in pool_fail_closed mode when service is running and all pools are UP
	poolsUp := []PoolView{
		{PoolSpecState: PoolSpecState{ID: "pool1"}, Up: true},
		{PoolSpecState: PoolSpecState{ID: "pool2"}, Up: true},
	}
	vbActive := &wfp.BarrierStatus{BootTimeFilters: 18, PersistentFilters: 22, TunnelFilters: 16}
	ksArmedPool := evaluateKillSwitchState(true, false, true, vbActive, poolsUp)
	if ksArmedPool.Mode != "armed" || ksArmedPool.Scope != "pool_fail_closed" || !ksArmedPool.Active || ksArmedPool.Triggered {
		t.Fatalf("expected pool_fail_closed armed, got %+v", ksArmedPool)
	}

	// 3. Armed in strict_global mode when all pools UP
	ksArmedStrict := evaluateKillSwitchState(true, true, true, vbActive, poolsUp)
	if ksArmedStrict.Mode != "armed" || ksArmedStrict.Scope != "strict_global" || !ksArmedStrict.Active || ksArmedStrict.Triggered {
		t.Fatalf("expected strict_global armed, got %+v", ksArmedStrict)
	}

	// 4. Triggered when service stopped while static WFP barriers remain active
	ksStopped := evaluateKillSwitchState(true, true, false, vbActive, poolsUp)
	if ksStopped.Mode != "triggered" || !ksStopped.Triggered || ksStopped.Scope != "strict_global" || len(ksStopped.BlockedPools) != 2 {
		t.Fatalf("expected triggered when service stopped, got %+v", ksStopped)
	}

	// 5. Triggered strict_global when pool1 is down
	poolsP1Down := []PoolView{
		{PoolSpecState: PoolSpecState{ID: "pool1"}, Up: false},
	}
	ksP1Down := evaluateKillSwitchState(true, true, true, &wfp.BarrierStatus{BootTimeFilters: 18, PersistentFilters: 22, TunnelFilters: 0}, poolsP1Down)
	if ksP1Down.Mode != "triggered" || !ksP1Down.Triggered || len(ksP1Down.BlockedPools) != 1 || ksP1Down.BlockedPools[0] != "pool1" {
		t.Fatalf("expected triggered when pool1 down in strict_global, got %+v", ksP1Down)
	}

	// 6. Triggered pool_fail_closed when pool2 is paused/down while pool1 is up
	poolsP2Down := []PoolView{
		{PoolSpecState: PoolSpecState{ID: "pool1"}, Up: true},
		{PoolSpecState: PoolSpecState{ID: "pool2"}, Up: false, Paused: true},
	}
	ksP2Down := evaluateKillSwitchState(true, false, true, vbActive, poolsP2Down)
	if ksP2Down.Mode != "triggered" || !ksP2Down.Triggered || len(ksP2Down.BlockedPools) != 1 || ksP2Down.BlockedPools[0] != "pool2" {
		t.Fatalf("expected triggered for down pool2, got %+v", ksP2Down)
	}

	// 7. Degraded when pool1 TUN is UP but live liveness probe fails (silent tunnel stall)
	poolsDegraded := []PoolView{
		{PoolSpecState: PoolSpecState{ID: "pool1"}, Up: true, Degraded: true, HealthError: "i/o timeout"},
	}
	ksDegraded := evaluateKillSwitchStateWithHealth(true, true, true, vbActive, poolsDegraded, &ipc.NetworkHealthStatus{UplinkOnline: true})
	if ksDegraded.Mode != "degraded" || !ksDegraded.Triggered || !strings.Contains(ksDegraded.Reason, "i/o timeout") {
		t.Fatalf("expected degraded kill_switch when live tunnel probe fails, got %+v", ksDegraded)
	}

	// 8. Triggered when physical uplink goes offline
	ksOffline := evaluateKillSwitchStateWithHealth(true, true, true, vbActive, poolsUp, &ipc.NetworkHealthStatus{UplinkOnline: false})
	if ksOffline.Mode != "triggered" || !ksOffline.Triggered {
		t.Fatalf("expected triggered when physical uplink is offline, got %+v", ksOffline)
	}
}

func TestIsManagedServiceExe(t *testing.T) {
	dataDir := `C:\ProgramData\SNC-Client`
	binDir := `C:\Program Files\Z Open`

	cases := []struct {
		path string
		want bool
	}{
		{path: `C:\ProgramData\SNC-Client\snc-service.exe`, want: true},
		{path: `c:\program files\z open\SNC-SERVICE.EXE`, want: true},
		{path: `C:\ProgramData\SNC-Client\xray.exe`, want: false},
		{path: `C:\Temp\snc-service.exe`, want: false},
		{path: ``, want: false},
	}
	for _, tc := range cases {
		if got := isManagedServiceExe(tc.path, dataDir, binDir); got != tc.want {
			t.Errorf("isManagedServiceExe(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestWhitelistMaxHelperDiscovery(t *testing.T) {
	root := t.TempDir()
	maxDir := filepath.Join(root, "MAX")
	helperDir := filepath.Join(maxDir, "max-service")
	if err := os.MkdirAll(helperDir, 0755); err != nil {
		t.Fatal(err)
	}
	maxExe := filepath.Join(maxDir, "MAX.exe")
	helperExe := filepath.Join(helperDir, "max-service.exe")
	if err := os.WriteFile(maxExe, []byte("MZ-stub"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperExe, []byte("MZ-stub"), 0644); err != nil {
		t.Fatal(err)
	}

	var snap VaultData
	_, activePaths := buildWhitelistAppViews(snap, map[string]string{"ru-app-max": maxExe}, "direct")

	hasMain := false
	hasHelper := false
	for _, p := range activePaths {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(maxExe)) {
			hasMain = true
		}
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(helperExe)) {
			hasHelper = true
		}
	}
	if !hasMain || !hasHelper {
		t.Fatalf("expected both MAX.exe and max-service.exe in activePaths, got %v", activePaths)
	}
}
