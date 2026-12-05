//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/vital/snc/core"
)

func buildMockFlowsealZip(t *testing.T, ver string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := "zapret-discord-youtube-" + ver + "/"
	files := map[string]string{
		prefix + "bin/winws.exe":                          "MZ-stub-winws",
		prefix + "bin/WinDivert64.sys":                    "MZ-stub-divert64",
		prefix + "bin/WinDivert.dll":                      "MZ-stub-divertdll",
		prefix + "bin/cygwin1.dll":                        "MZ-stub-cygwin",
		prefix + "bin/tls_clienthello_www_google_com.bin": "tls-fake",
		prefix + "bin/quic_initial_www_google_com.bin":    "quic-fake",
		prefix + "lists/list-exclude.txt":                 "ya.ru\nvk.com\n",
		prefix + "general (ALT11).bat": `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443 ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-repeats=11 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --ip-id=zero --dpi-desync=fake,multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-fooling=ts --dpi-desync-repeats=8 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin" --dpi-desync-fake-tls="%BIN%tls_clienthello_www_google_com.bin"
`,
		prefix + "general.bat": `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443 ^
--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --ip-id=zero --dpi-desync=multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin"
`,
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZapretDownloadUpdateAndConfigFlow(t *testing.T) {
	currentTag := "1.10.4"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			rel := ghLatestRelease{
				TagName:     currentTag,
				Name:        "v" + currentTag,
				HTMLURL:     srv.URL + "/release/" + currentTag,
				PublishedAt: "2026-10-20T12:00:00Z",
				Body:        "Release notes for " + currentTag,
				Assets: []ghReleaseAsset{{
					Name:               "zapret-discord-youtube-" + currentTag + ".zip",
					Size:               4096,
					BrowserDownloadURL: srv.URL + "/download/" + currentTag + ".zip",
				}},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/1.10.4.zip":
			_, _ = w.Write(buildMockFlowsealZip(t, "1.10.4"))
		case "/download/1.10.5.zip":
			_, _ = w.Write(buildMockFlowsealZip(t, "1.10.5"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	app, err := NewNexusApp(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	app.wlDetectedInit = true
	app.wlDetected = map[string]string{}
	app.zapretReleaseAPI = srv.URL + "/latest"

	// 1. Cannot enable before downloading component.
	if _, err := app.SetZapretEnabled(true); err == nil {
		t.Fatalf("expected error enabling zapret before component download")
	}

	// 2. Download v1.10.4 from mock GitHub release.
	st, err := app.InstallOrUpdateZapret()
	if err != nil {
		t.Fatalf("InstallOrUpdateZapret(1.10.4) failed: %v", err)
	}
	if !st.Zapret.Installed || st.Zapret.InstalledVersion != "1.10.4" {
		t.Fatalf("expected installed 1.10.4, got %+v", st.Zapret)
	}
	if len(st.Zapret.Strategies) != 2 || st.Zapret.Strategies[0].ID != "general (ALT11)" {
		t.Fatalf("unexpected parsed strategies: %+v", st.Zapret.Strategies)
	}
	if st.Zapret.Update.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false right after installing latest")
	}

	// 3. Simulate new upstream release v1.10.5 -> CheckZapretUpdate detects update.
	currentTag = "1.10.5"
	upd, err := app.CheckZapretUpdate()
	if err != nil {
		t.Fatalf("CheckZapretUpdate failed: %v", err)
	}
	if !upd.UpdateAvailable || upd.LatestVersion != "1.10.5" || upd.CurrentVersion != "1.10.4" {
		t.Fatalf("expected update 1.10.4 -> 1.10.5, got %+v", upd)
	}

	// 4. Apply update -> becomes 1.10.5.
	st, err = app.InstallOrUpdateZapret()
	if err != nil {
		t.Fatalf("InstallOrUpdateZapret(1.10.5) failed: %v", err)
	}
	if st.Zapret.InstalledVersion != "1.10.5" || st.Zapret.Update.UpdateAvailable {
		t.Fatalf("expected updated 1.10.5 with UpdateAvailable=false, got %+v", st.Zapret)
	}

	// 5. Built-in YouTube & Discord presets are included automatically, plus custom site/app additions.
	if len(st.Zapret.Presets) != 2 || !st.Zapret.Presets[0].Enabled || !st.Zapret.Presets[1].Enabled {
		t.Fatalf("expected 2 enabled built-in presets (YouTube, Discord), got %+v", st.Zapret.Presets)
	}
	if _, err := app.UpsertSiteRule("custom-dpi.example", core.TargetDPIDirect); err != nil {
		t.Fatalf("UpsertSiteRule(dpi-direct) failed: %v", err)
	}
	appPath := filepath.Join(dataDir, "sample-browser.exe")
	if _, err := app.AssignAppToPool(appPath, core.TargetDPIDirect); err != nil {
		t.Fatalf("AssignAppToPool(dpi-direct) failed: %v", err)
	}
	st, err = app.SetZapretStrategy("general", "")
	if err != nil {
		t.Fatalf("SetZapretStrategy failed: %v", err)
	}
	if st.Zapret.StrategyID != "general" || len(st.Zapret.Domains) < 40 || len(st.Zapret.Apps) != 1 {
		t.Fatalf("unexpected dpi-direct state: strategy=%q domains=%d apps=%d", st.Zapret.StrategyID, len(st.Zapret.Domains), len(st.Zapret.Apps))
	}
	// Toggling Discord preset OFF reduces domains cleanly and can be reset back.
	stOff, err := app.SetZapretPresetEnabled(core.BuiltInDPIDiscordGroupID, false)
	if err != nil {
		t.Fatalf("SetZapretPresetEnabled(false) failed: %v", err)
	}
	if len(stOff.Zapret.Domains) >= len(st.Zapret.Domains) {
		t.Fatalf("expected fewer dpi-direct domains after disabling Discord preset")
	}
	stReset, err := app.ResetZapretPreset(core.BuiltInDPIDiscordGroupID)
	if err != nil {
		t.Fatalf("ResetZapretPreset failed: %v", err)
	}
	if len(stReset.Zapret.Domains) != len(st.Zapret.Domains) {
		t.Fatalf("expected restored domain count %d after reset, got %d", len(st.Zapret.Domains), len(stReset.Zapret.Domains))
	}
	if !isNewerSemver("1.10.5", "1.10.4") || isNewerSemver("1.10.4", "1.10.4") || isNewerSemver("1.9.9", "1.10.4") {
		t.Fatalf("isNewerSemver failed boundary checks")
	}
}

func buildMockFlowsealV2Zip(t *testing.T, ver string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := "zapret-discord-youtube-" + ver + "/"
	files := map[string]string{
		prefix + "bin/winws2.exe":                         "MZ-stub-winws2",
		prefix + "bin/WinDivert64.sys":                    "MZ-stub-divert64",
		prefix + "bin/WinDivert.dll":                      "MZ-stub-divertdll",
		prefix + "bin/cygwin1.dll":                        "MZ-stub-cygwin",
		prefix + "lua/blobs.lua":                          "-- blobs stub",
		prefix + "lua/zapret-lib.lua":                     "-- lib stub",
		prefix + "lua/zapret-antidpi.lua":                 "-- antidpi stub",
		prefix + "lists/list-exclude.txt":                 "ya.ru\nvk.com\n",
		prefix + "general (ALT11).bat": `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443 --wf-udp-out=443 ^

--blob=zero4:0x00000000 ^
--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^
--new ^

--filter-udp=443 --hostlist="%LISTS%list-general.txt" --payload=quic_initial --lua-desync=fake:blob=quic_google2:repeats=4 --new ^
--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero
`,
		prefix + "general.bat": `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
start "zapret" /min "%BIN%winws2.exe" --wf-tcp-out=80,443 --wf-udp-out=443 ^
--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^
--new ^
--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero
`,
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZapretV2DownloadAndUpgradeFlow(t *testing.T) {
	currentTag := "1.10.4"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			dl := "/download/" + currentTag + ".zip"
			rel := ghLatestRelease{
				TagName:     currentTag,
				Name:        currentTag,
				HTMLURL:     srv.URL + "/release/" + currentTag,
				PublishedAt: "2026-12-03T11:34:31Z",
				Assets: []ghReleaseAsset{{
					Name:               "zapret-discord-youtube-" + currentTag + ".zip",
					Size:               4096,
					BrowserDownloadURL: srv.URL + dl,
				}},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/1.10.4.zip":
			_, _ = w.Write(buildMockFlowsealZip(t, "1.10.4"))
		case "/download/2.0.0.zip":
			_, _ = w.Write(buildMockFlowsealV2Zip(t, "2.0.0"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Fresh install directly of Flowseal 2.0.0 (winws2.exe + lua).
	freshDir := t.TempDir()
	appFresh, err := NewNexusApp(freshDir)
	if err != nil {
		t.Fatal(err)
	}
	appFresh.wlDetectedInit = true
	appFresh.wlDetected = map[string]string{}
	appFresh.zapretReleaseAPI = srv.URL + "/latest"
	currentTag = "2.0.0"

	stFresh, err := appFresh.InstallOrUpdateZapret()
	if err != nil {
		t.Fatalf("fresh InstallOrUpdateZapret(2.0.0) failed: %v", err)
	}
	if !stFresh.Zapret.Installed || stFresh.Zapret.InstalledVersion != "2.0.0" || len(stFresh.Zapret.Strategies) != 2 || !stFresh.Zapret.Strategies[0].EngineV2 {
		t.Fatalf("unexpected fresh 2.0.0 zapret state: %+v", stFresh.Zapret)
	}

	// 2. Upgrade 1.10.4 -> 2.0.0.
	upgDir := t.TempDir()
	appUpg, err := NewNexusApp(upgDir)
	if err != nil {
		t.Fatal(err)
	}
	appUpg.wlDetectedInit = true
	appUpg.wlDetected = map[string]string{}
	appUpg.zapretReleaseAPI = srv.URL + "/latest"

	currentTag = "1.10.4"
	if _, err := appUpg.InstallOrUpdateZapret(); err != nil {
		t.Fatalf("InstallOrUpdateZapret(1.10.4) failed: %v", err)
	}
	currentTag = "2.0.0"
	upd, err := appUpg.CheckZapretUpdate()
	if err != nil || !upd.UpdateAvailable || upd.LatestVersion != "2.0.0" {
		t.Fatalf("expected 1.10.4 -> 2.0.0 UpdateAvailable=true, got upd=%+v err=%v", upd, err)
	}
	stUpg, err := appUpg.InstallOrUpdateZapret()
	if err != nil {
		t.Fatalf("InstallOrUpdateZapret upgrade to 2.0.0 failed: %v", err)
	}
	if stUpg.Zapret.InstalledVersion != "2.0.0" || !stUpg.Zapret.Strategies[0].EngineV2 {
		t.Fatalf("unexpected upgraded 2.0.0 state: %+v", stUpg.Zapret)
	}
}
