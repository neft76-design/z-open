package core

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFlowsealBatAndBuildIsolatedArgs(t *testing.T) {
	sampleBat := `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443 ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-repeats=11 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --ip-id=zero --dpi-desync=fake,multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-fooling=ts --dpi-desync-repeats=8 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin" --dpi-desync-fake-tls="%BIN%tls_clienthello_www_google_com.bin"
`
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "general (ALT11).bat"), []byte(sampleBat), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "service.bat"), []byte("echo ignore"), 0644); err != nil {
		t.Fatal(err)
	}

	presets, err := ParseFlowsealStrategiesDir(tmp)
	if err != nil {
		t.Fatalf("ParseFlowsealStrategiesDir failed: %v", err)
	}
	if len(presets) != 1 {
		t.Fatalf("expected 1 preset (skipping service.bat), got %d", len(presets))
	}
	p := presets[0]
	if p.ID != "general (ALT11)" || !p.QuickTier || !p.NeedsTimestamps {
		t.Fatalf("unexpected preset metadata: %+v", p)
	}
	args, needsTS, err := BuildIsolatedWinwsArgs(&p, "", 14, `C:\ProgramData\SNC-Client\dpi-hostlist.txt`, `C:\ProgramData\SNC-Client\dpi-exclude.txt`, `C:\ProgramData\SNC-Client\dpi-ipset-exclude.txt`)
	if err != nil {
		t.Fatalf("BuildIsolatedWinwsArgs failed: %v", err)
	}
	if !needsTS {
		t.Fatalf("expected needsTS=true for fooling=ts")
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--wf-iface=14",
		"--wf-l3=ipv4",
		"--hostlist=C:\\ProgramData\\SNC-Client\\dpi-hostlist.txt",
		"--hostlist-exclude=C:\\ProgramData\\SNC-Client\\dpi-exclude.txt",
		"--ipset-exclude=C:\\ProgramData\\SNC-Client\\dpi-ipset-exclude.txt",
		"--dpi-desync=fake,multisplit",
		"--dpi-desync-fooling=ts",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in winws args, got: %s", want, joined)
		}
	}
	if strings.Contains(joined, "ipset-all.txt") {
		t.Fatalf("broad Flowseal ipset-all.txt must NOT leak into isolated SNC args: %s", joined)
	}
}

func TestParseRealFlowsealReleaseIfPresent(t *testing.T) {
	dir := `C:\android\globalnet\artifacts\zapret-flowseal\unpacked\zapret-discord-youtube-1.10.4`
	if _, err := os.Stat(dir); err != nil {
		t.Skip("real Flowseal unpacked directory not present")
	}
	presets, err := ParseFlowsealStrategiesDir(dir)
	if err != nil {
		t.Fatalf("ParseFlowsealStrategiesDir(real): %v", err)
	}
	if len(presets) < 15 {
		t.Fatalf("expected >=15 Flowseal strategies, got %d", len(presets))
	}
	if presets[0].ID != "general (ALT11)" {
		t.Fatalf("expected ALT11 as priority #1 quick preset, got %q", presets[0].ID)
	}
	quick := 0
	for _, p := range presets {
		if p.QuickTier {
			quick++
		}
		if len(p.TCPDesyncArgs) == 0 {
			t.Fatalf("preset %q has empty TCPDesyncArgs", p.ID)
		}
	}
	if quick < 6 {
		t.Fatalf("expected >=6 quick-tier strategies, got %d", quick)
	}
}

func TestDPIDirectRoutingAndSplitDNS(t *testing.T) {
	dr := DefaultDomainRouting()
	valid := []string{"pool1"}
	if err := dr.Validate(valid); err != nil {
		t.Fatalf("Validate with built-in dpi-direct presets failed: %v", err)
	}
	// Built-in YouTube and Discord presets should route to dpi-direct out of the box.
	for _, host := range []string{"www.youtube.com", "rr1---sn.googlevideo.com", "i.ytimg.com", "discord.com", "cdn.discordapp.com", "voice.discord.media"} {
		m := dr.Resolve(host)
		if m.Target != TargetDPIDirect {
			t.Fatalf("expected %s -> %s, got %+v", host, TargetDPIDirect, m)
		}
	}
	dpiDoms := dr.CollectDomainsForTarget(TargetDPIDirect)
	if len(dpiDoms) < 40 || !HasDiscordDomains(dpiDoms) {
		t.Fatalf("expected >=40 built-in YouTube+Discord dpi-direct domains, got %d", len(dpiDoms))
	}
	dirDNS, proxyDNS := dr.CollectSplitDNSDomains()
	for _, d := range dirDNS {
		if d == "youtube.com" || d == "discord.com" {
			t.Fatalf("dpi-direct domain %q must NOT use ISP/RU direct DNS; expected VPN proxy DNS", d)
		}
	}
	foundYT, foundDC := false, false
	for _, d := range proxyDNS {
		if d == "youtube.com" {
			foundYT = true
		}
		if d == "discord.com" {
			foundDC = true
		}
	}
	if !foundYT || !foundDC {
		t.Fatalf("expected youtube.com and discord.com in proxyDNS overrides")
	}

	out := &VPNOutboundConfig{
		Protocol:   "vless",
		Address:    "203.0.113.10",
		Port:       443,
		Credential: "11111111-1111-1111-1111-111111111111",
		Transport:  "tcp",
		Security:   "tls",
		ServerName: "example.com",
	}
	// When ZapretActive=false, dpi-direct groups must safely fall back to "proxy" (VPN)!
	rawOff, err := BuildXrayConfigWithOptions(DefaultTunConfig(), "203.0.113.10", out, dr, "pool1", nil, RoutingEngineOptions{
		UplinkInterface:   "Ethernet 2",
		SystemWideDefault: true,
		ZapretActive:      false,
	})
	if err != nil {
		t.Fatalf("BuildXrayConfigWithOptions(ZapretActive=false) failed: %v", err)
	}
	var cfgOff struct {
		Routing struct {
			Rules []struct {
				Domain      []string `json:"domain"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(rawOff, &cfgOff); err != nil {
		t.Fatalf("invalid xray json: %v", err)
	}
	for _, r := range cfgOff.Routing.Rules {
		for _, d := range r.Domain {
			if d == "domain:youtube.com" && r.OutboundTag != "proxy" {
				t.Fatalf("expected youtube.com -> proxy when ZapretActive=false, got %q", r.OutboundTag)
			}
		}
	}

	// When ZapretActive=true, dpi-direct groups must route to "direct" (for winws.exe on uplink)!
	rawOn, err := BuildXrayConfigWithOptions(DefaultTunConfig(), "203.0.113.10", out, dr, "pool1", nil, RoutingEngineOptions{
		UplinkInterface:   "Ethernet 2",
		SystemWideDefault: true,
		ZapretActive:      true,
	})
	if err != nil {
		t.Fatalf("BuildXrayConfigWithOptions(ZapretActive=true) failed: %v", err)
	}
	var cfgOn struct {
		Routing struct {
			Rules []struct {
				Domain      []string `json:"domain"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(rawOn, &cfgOn); err != nil {
		t.Fatalf("invalid xray json: %v", err)
	}
	ytDirect := false
	for _, r := range cfgOn.Routing.Rules {
		for _, d := range r.Domain {
			if d == "domain:youtube.com" && r.OutboundTag == "direct" {
				ytDirect = true
			}
		}
	}
	if !ytDirect {
		t.Fatalf("expected youtube.com -> direct when ZapretActive=true")
	}

	// Verify Discord Voice UDP + discord.media TCP ports are included when EnableDiscordVoice=true.
	preset := ZapretStrategyPreset{
		ID:            "general (ALT11)",
		TCPDesyncArgs: []string{"--dpi-desync=fake,multisplit", "--dpi-desync-fooling=ts"},
		UDPDesyncArgs: []string{"--dpi-desync=fake", "--dpi-desync-repeats=11"},
	}
	dArgs, _, err := BuildIsolatedWinwsArgsWithOptions(&preset, "", 14, "host.txt", "ex.txt", "ipex.txt", WinwsBuildOptions{
		EnableDiscordVoice: true,
	})
	if err != nil {
		t.Fatalf("BuildIsolatedWinwsArgsWithOptions failed: %v", err)
	}
	dJoined := strings.Join(dArgs, " ")
	for _, want := range []string{"19294-19344,50000-50100", "--filter-l7=discord,stun", "--hostlist-domains=discord.media", "2053,2083,2087,2096,8443"} {
		if !strings.Contains(dJoined, want) {
			t.Fatalf("expected Discord voice arg %q in %s", want, dJoined)
		}
	}
}

func TestParseFlowsealV2BatAndBuildIsolatedArgs(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	luaDir := filepath.Join(tmp, "lua")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(luaDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "winws2.exe"), []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, lf := range []string{"blobs.lua", "zapret-lib.lua", "zapret-antidpi.lua"} {
		if err := os.WriteFile(filepath.Join(luaDir, lf), []byte("-- stub"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	exe, isV2, ok := ResolveWinwsBinary(tmp)
	if !ok || !isV2 || filepath.Base(exe) != "winws2.exe" {
		t.Fatalf("ResolveWinwsBinary(v2) = (%q, %v, %v), want winws2.exe v2=true ok=true", exe, isV2, ok)
	}

	batALT11 := `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% ^

--blob=zero4:0x00000000 ^

--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^

--template=i ^
--ipset-exclude="%LISTS%ipset-exclude.txt" ^
--new ^

%YoutubeWSProfile% ^
--name="Domain Quic" ^
--filter-udp=443 ^
--hostlist="%LISTS%list-general.txt" ^
--payload=quic_initial ^
--lua-desync=fake:blob=quic_google2:repeats=4 ^
--new ^

--name="Youtube" ^
--filter-tcp=443 ^
--hostlist="%LISTS%list-google.txt" ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=zero4:tcp_seq=-10000:ip_id=zero:repeats=7 ^
--lua-desync=multisplit:pos=sld,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero ^
--new ^

--name="Domain TLS" ^
--filter-tcp=80,443 ^
--hostlist="%LISTS%list-general.txt" ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=tls_sferum:tcp_ts=-600000:repeats=8
`
	batEXP := `@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
start "zapret" /min "%BIN%winws2.exe" --wf-tcp-out=80,443 --wf-udp-out=443 ^

--blob=zero4:0x00000000 ^
--lua-init=@"%LUA%blobs.lua" ^
--lua-init="zero256=string.rep(string.char(0),256)" ^
--new ^

--name="Domain Quic" ^
--filter-l7=quic ^
--hostlist="%LISTS%list-general.txt" ^
--payload=quic_initial ^
--lua-desync=fake:blob=quic_google2:repeats=4:ip_id=zero ^
--new ^

--name="Youtube" ^
--filter-tcp=443 ^
--hostlist="%LISTS%list-google.txt" ^
--payload=tls_client_hello ^
--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero
`
	if err := os.WriteFile(filepath.Join(tmp, "general (ALT11).bat"), []byte(batALT11), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "general (EXP).bat"), []byte(batEXP), 0644); err != nil {
		t.Fatal(err)
	}

	presets, err := ParseFlowsealStrategiesDir(tmp)
	if err != nil {
		t.Fatalf("ParseFlowsealStrategiesDir(v2) failed: %v", err)
	}
	if len(presets) != 2 {
		t.Fatalf("expected 2 v2 presets, got %d", len(presets))
	}
	p0 := presets[0]
	if !p0.EngineV2 || p0.ID != "general (ALT11)" || len(p0.GlobalArgs) < 4 {
		t.Fatalf("unexpected v2 ALT11 preset: %+v", p0)
	}
	if !strings.Contains(strings.ToLower(p0.Summary), "lua:") {
		t.Fatalf("expected readable v2 lua summary, got %q", p0.Summary)
	}
	if !presets[1].NeedsTimestamps {
		t.Fatalf("expected NeedsTimestamps=true for tcp_ts=-600000 in EXP preset")
	}

	args, _, err := BuildIsolatedWinwsArgsWithOptions(&p0, "", 14, `C:\ProgramData\SNC-Client\dpi-hostlist.txt`, `C:\ProgramData\SNC-Client\dpi-exclude.txt`, `C:\ProgramData\SNC-Client\dpi-ipset-exclude.txt`, WinwsBuildOptions{
		BinDir:             binDir,
		LuaDir:             luaDir,
		EnableDiscordVoice: true,
	})
	if err != nil {
		t.Fatalf("BuildIsolatedWinwsArgsWithOptions(v2) failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--wf-iface=14",
		"--wf-l3=ipv4",
		"--wf-tcp-out=80,443,2053,2083,2087,2096,8443",
		"--wf-udp-out=443,19294-19344,50000-50100",
		"--blob=zero4:0x00000000",
		"--lua-init=@" + filepath.Join(luaDir, "blobs.lua"),
		"--payload=discord_ip_discovery,stun",
		"--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6",
		"--hostlist=C:\\ProgramData\\SNC-Client\\dpi-hostlist.txt",
		"--ipset-exclude=C:\\ProgramData\\SNC-Client\\dpi-ipset-exclude.txt",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected v2 arg %q in %s", want, joined)
		}
	}
}

func TestParseRealFlowseal200ZipIfPresent(t *testing.T) {
	zipPath := strings.TrimSpace(os.Getenv("SNC_FLOWSEAL_V2_ZIP"))
	if zipPath == "" {
		t.Skip("SNC_FLOWSEAL_V2_ZIP not set")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()

	dst := t.TempDir()
	batCount := 0
	for _, f := range zr.File {
		rel := strings.TrimPrefix(strings.ReplaceAll(f.Name, `\`, "/"), "zapret-discord-youtube-2.0.0/")
		if rel == "" || f.FileInfo().IsDir() {
			continue
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.Create(target)
		if err != nil {
			rc.Close()
			t.Fatal(err)
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(strings.ToLower(rel), ".bat") && !strings.HasPrefix(strings.ToLower(rel), "service") {
			batCount++
		}
	}

	exe, isV2, ok := ResolveWinwsBinary(dst)
	if !ok || !isV2 || filepath.Base(exe) != "winws2.exe" {
		t.Fatalf("ResolveWinwsBinary(real 2.0.0) = (%q, %v, %v)", exe, isV2, ok)
	}
	presets, err := ParseFlowsealStrategiesDir(dst)
	if err != nil {
		t.Fatalf("ParseFlowsealStrategiesDir(real 2.0.0) failed: %v", err)
	}
	if len(presets) != batCount || batCount < 15 {
		t.Fatalf("parsed %d of %d Flowseal 2.0.0 .bat strategies (expected all >=15)", len(presets), batCount)
	}
	for _, p := range presets {
		if !p.EngineV2 || len(p.TCPDesyncArgs) == 0 || len(p.UDPDesyncArgs) == 0 || len(p.GlobalArgs) == 0 {
			t.Fatalf("incomplete parsed Flowseal 2.0.0 preset %q: %+v", p.ID, p)
		}
		args, _, err := BuildIsolatedWinwsArgsWithOptions(&p, "", 14, "host.txt", "ex.txt", "ipex.txt", WinwsBuildOptions{
			BinDir:             filepath.Join(dst, "bin"),
			LuaDir:             filepath.Join(dst, "lua"),
			EnableDiscordVoice: true,
		})
		if err != nil || len(args) == 0 {
			t.Fatalf("BuildIsolatedWinwsArgsWithOptions failed for %q: %v", p.ID, err)
		}
	}
}
