package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDomainRoutingDefaultsAndPunycode(t *testing.T) {
	dr := DefaultDomainRouting()
	cases := []struct {
		host   string
		target string
		by     string
	}{
		{"gosuslugi.ru", "direct", "group"},
		{"example-site.ru", "direct", "zone"},
		{"xn--p1ai", "direct", "zone"},
		{"президент.рф", "direct", "zone"},
		{"localhost", "direct", "zone"},
		{"api.localhost", "direct", "zone"},
		{"google.com", "pool1", "default"},
		{"sub.example.org", "pool1", "default"},
	}
	for _, tc := range cases {
		m := dr.Resolve(tc.host)
		if m.Target != tc.target || m.MatchedBy != tc.by {
			t.Errorf("Resolve(%q) = %+v, want target=%s matched_by=%s", tc.host, m, tc.target, tc.by)
		}
	}

	if m := dr.Resolve("президент.рф"); m.Normalized != "xn--d1abbgf6aiiy.xn--p1ai" {
		t.Fatalf("unexpected punycode normalization: %+v", m)
	}

	// Built-in Russian whitelist group catches non-.ru CDN & companion domains -> direct.
	for _, dom := range []string{"vk.com", "yastatic.net", "wbstatic.net", "ozonusercontent.com", "moex.com", "okko.tv", "pobeda.aero", "честныйзнак.рф"} {
		m := dr.Resolve(dom)
		if m.Target != "direct" {
			t.Errorf("built-in ru-whitelist Resolve(%q) = %+v, want direct", dom, m)
		}
	}
}

func TestDomainGroupsAndPointOverrides(t *testing.T) {
	dr := DefaultDomainRouting()
	validPools := []string{"pool1", "pool2"}

	// Point override vk.com -> pool1 beats built-in ru-whitelist -> direct and flows into Split-DNS nonDirectOverrides.
	if res, err := dr.UpsertSiteRule("vk.com", "pool1", validPools); err != nil || res.Action != "added" {
		t.Fatalf("expected vk.com -> pool1 added, got %+v err=%v", res, err)
	}
	if m := dr.Resolve("m.vk.com"); m.Target != "pool1" || m.MatchedBy != "site" {
		t.Fatalf("m.vk.com = %+v, want pool1 site override", m)
	}
	_, nonDirect := dr.CollectSplitDNSDomains()
	foundVK := false
	for _, d := range nonDirect {
		if d == "vk.com" {
			foundVK = true
		}
	}
	if !foundVK {
		t.Fatalf("expected vk.com in Split-DNS nonDirectOverrides, got %v", nonDirect)
	}

	// Custom group creation, moving, disabling, deleting, and built-in delete refusal.
	grp, err := dr.UpsertGroup("", "ИИ и Dev", "OpenAI + Claude", "pool2", true, "openai.com\nanthropic.com, # comment\nclaude.ai", validPools)
	if err != nil || len(grp.Domains) != 3 {
		t.Fatalf("UpsertGroup failed: %+v err=%v", grp, err)
	}
	if m := dr.Resolve("api.openai.com"); m.Target != "pool2" || m.MatchedBy != "group" {
		t.Fatalf("api.openai.com = %+v, want pool2 group", m)
	}
	if err := dr.SetGroupEnabled(grp.ID, false); err != nil {
		t.Fatalf("SetGroupEnabled failed: %v", err)
	}
	if m := dr.Resolve("api.openai.com"); m.Target != "pool1" {
		t.Fatalf("after disable, api.openai.com = %+v, want pool1 default", m)
	}
	if err := dr.DeleteGroup(BuiltInWhitelistGroupID); err == nil {
		t.Fatalf("expected error deleting built-in whitelist group")
	}
	if err := dr.DeleteGroup(grp.ID); err != nil {
		t.Fatalf("DeleteGroup custom failed: %v", err)
	}
}

func TestDomainRoutingCollisionPreventionAndOverrides(t *testing.T) {
	dr := DefaultDomainRouting()
	validPools := []string{"pool1", "pool2"}

	// .com already goes to pool1 by default -> no redundant rule must be added.
	res, err := dr.UpsertZoneRule(".com", "pool1", validPools)
	if err != nil || res.Action != "already_default" {
		t.Fatalf("expected already_default for .com -> pool1, got %+v err=%v", res, err)
	}
	for _, r := range dr.ZoneRules {
		if r.Pattern == "com" {
			t.Fatalf("unexpected duplicate zone rule created for com: %+v", r)
		}
	}

	// Move .ru from direct -> pool2: must update in place without duplicate.
	res, err = dr.UpsertZoneRule("RU", "pool2", validPools)
	if err != nil || res.Action != "moved" || res.PreviousTarget != "direct" {
		t.Fatalf("expected moved .ru direct->pool2, got %+v err=%v", res, err)
	}
	ruCount := 0
	for _, r := range dr.ZoneRules {
		if r.Pattern == "ru" {
			ruCount++
			if r.Target != "pool2" {
				t.Fatalf("ru target = %s, want pool2", r.Target)
			}
		}
	}
	if ruCount != 1 {
		t.Fatalf("ru count = %d, want 1", ruCount)
	}

	// Move .ru back to pool1 (default): removes override cleanly.
	res, err = dr.UpsertZoneRule(".ru", "pool1", validPools)
	if err != nil || res.Action != "returned_to_default" {
		t.Fatalf("expected returned_to_default for .ru->pool1, got %+v err=%v", res, err)
	}
	if m := dr.Resolve("site.ru"); m.Target != "pool1" {
		t.Fatalf("site.ru should route to pool1 now, got %+v", m)
	}

	// Put .ru back into direct and add site exceptions youtube.com -> pool2, api.youtube.com -> direct, special.ru -> pool1.
	_, _ = dr.UpsertZoneRule(".ru", "direct", validPools)
	if _, err := dr.UpsertSiteRule("https://youtube.com/watch?v=1", "pool2", validPools); err != nil {
		t.Fatalf("UpsertSiteRule youtube.com failed: %v", err)
	}
	if _, err := dr.UpsertSiteRule("api.youtube.com", "direct", validPools); err != nil {
		t.Fatalf("UpsertSiteRule api.youtube.com failed: %v", err)
	}
	if _, err := dr.UpsertSiteRule("special.ru", "pool1", validPools); err != nil {
		t.Fatalf("UpsertSiteRule special.ru failed: %v", err)
	}

	// Longest site exception wins over parent site exception; site exception beats zone rule.
	if m := dr.Resolve("api.youtube.com"); m.Target != "direct" || m.MatchedBy != "site" {
		t.Fatalf("api.youtube.com = %+v, want direct", m)
	}
	if m := dr.Resolve("www.youtube.com"); m.Target != "pool2" || m.MatchedBy != "site" {
		t.Fatalf("www.youtube.com = %+v, want pool2", m)
	}
	if m := dr.Resolve("sub.special.ru"); m.Target != "pool1" || m.MatchedBy != "site" {
		t.Fatalf("sub.special.ru = %+v, want pool1", m)
	}
	if m := dr.Resolve("example-site.ru"); m.Target != "direct" || m.MatchedBy != "zone" {
		t.Fatalf("example-site.ru = %+v, want direct zone", m)
	}
	if m := dr.Resolve("gov.ru"); m.Target != "direct" || m.MatchedBy != "group" {
		t.Fatalf("gov.ru = %+v, want direct group", m)
	}

	// Trying to add google.com -> pool1 (already matches default pool1) should avoid duplicate.
	res, err = dr.UpsertSiteRule("google.com", "pool1", validPools)
	if err != nil || res.Action != "already_matches_zone" {
		t.Fatalf("expected already_matches_zone for google.com -> pool1, got %+v err=%v", res, err)
	}

	// Purging deleted pool2 removes rules pointing to pool2 cleanly.
	dr.PurgePool("pool2")
	if m := dr.Resolve("www.youtube.com"); m.Target != "pool1" {
		t.Fatalf("after PurgePool(pool2), www.youtube.com = %+v, want pool1", m)
	}
	if m := dr.Resolve("netflix.com"); m.Target != "pool1" {
		t.Fatalf("after PurgePool(pool2), netflix.com = %+v, want pool1", m)
	}
}

func TestDomainRoutingMigratesLegacyDPIDirect(t *testing.T) {
	dr := &DomainRoutingConfig{
		Enabled:       true,
		DefaultTarget: "dpi-direct",
		ZoneRules: []DomainRule{
			{Pattern: "ru", Display: ".ru", Target: "direct"},
			{Pattern: "com", Display: ".com", Target: "dpi-direct"},
		},
		SiteRules: []DomainRule{
			{Pattern: "example.org", Display: "example.org", Target: "dpi-direct"},
		},
		Groups: []DomainGroup{
			DefaultRussianWhitelistGroup(),
			{
				ID:      "dpi-youtube",
				Name:    "YouTube",
				BuiltIn: true,
				Enabled: true,
				Target:  "dpi-direct",
				Domains: []string{"youtube.com", "googlevideo.com"},
			},
			{
				ID:      "dpi-discord",
				Name:    "Discord",
				BuiltIn: true,
				Enabled: true,
				Target:  "dpi-direct",
				Domains: []string{"discord.com", "discord.media"},
			},
			{
				ID:      "custom-grp",
				Name:    "Custom",
				BuiltIn: false,
				Enabled: true,
				Target:  "dpi-direct",
				Domains: []string{"custom.example.net"},
			},
		},
	}
	dr.EnsureBuiltInGroups()
	dr.NormalizeDefaults()
	if err := dr.Validate([]string{"pool1"}); err != nil {
		t.Fatalf("migrated DomainRoutingConfig failed Validate: %v", err)
	}
	if dr.DefaultTarget != "pool1" {
		t.Fatalf("expected DefaultTarget migrated to pool1, got %q", dr.DefaultTarget)
	}
	for _, g := range dr.Groups {
		if g.ID == "dpi-youtube" || g.ID == "dpi-discord" {
			t.Fatalf("legacy built-in DPI group %q was not removed", g.ID)
		}
		if g.ID == "custom-grp" && g.Target != "pool1" {
			t.Fatalf("custom group target not migrated to pool1: %+v", g)
		}
	}
	for _, host := range []string{"youtube.com", "discord.com", "example.org", "custom.example.net"} {
		if m := dr.Resolve(host); m.Target != "pool1" {
			t.Fatalf("Resolve(%q) after migration = %+v, want pool1", host, m)
		}
	}
	if m := dr.Resolve("gosuslugi.ru"); m.Target != "direct" {
		t.Fatalf("Resolve(gosuslugi.ru) = %+v, want direct", m)
	}
}

func TestBuildConfigsWithDomainRouting(t *testing.T) {
	dr := DefaultDomainRouting()
	_, _ = dr.UpsertZoneRule(".de", "pool2", []string{"pool1", "pool2"})
	_, _ = dr.UpsertSiteRule("special.ru", "pool1", []string{"pool1", "pool2"})
	_, _ = dr.UpsertSiteRule("cdn.example.com", "direct", []string{"pool1", "pool2"})

	relayPorts := map[string]uint16{
		"pool1": PoolRelayPort(0),
		"pool2": PoolRelayPort(1),
	}

	vlessCfg := &VPNOutboundConfig{
		Protocol: "vless", Address: "203.0.113.10", Port: 443,
		Credential: "11111111-2222-3333-4444-555555555555",
		Transport:  "xhttp", Security: "tls", ServerName: "example.com",
	}
	xRaw, err := BuildXrayConfigWithRouting(TunConfig{
		Name: "SNC-Pool1-TUN", AddressCIDR: "10.240.0.2/24", GatewayIP: "10.240.0.1",
		DNSServers: []string{"1.1.1.1"}, MTU: 1500, Metric: 500,
	}, "203.0.113.10", vlessCfg, dr, "pool1", relayPorts)
	if err != nil {
		t.Fatalf("BuildXrayConfigWithRouting failed: %v", err)
	}
	xStr := string(xRaw)
	if !strings.Contains(xStr, `"relay-in"`) || !strings.Contains(xStr, `"direct"`) ||
		!strings.Contains(xStr, `"dns-out"`) || !strings.Contains(xStr, `"77.88.8.8"`) ||
		!strings.Contains(xStr, `"pool2"`) || !strings.Contains(xStr, `"domain:xn--p1ai"`) ||
		!strings.Contains(xStr, `"domain:vk.com"`) || !strings.Contains(xStr, `"domain:special.ru"`) {
		t.Fatalf("xray routing config missing expected entries:\n%s", xStr)
	}
	var xParsed map[string]any
	if err := json.Unmarshal(xRaw, &xParsed); err != nil {
		t.Fatalf("invalid xray JSON: %v", err)
	}

	hy2Cfg := &VPNOutboundConfig{
		Protocol: "hysteria2", Address: "203.0.113.11", Port: 443,
		Credential: "secret", ServerName: "example.com",
	}
	sRaw, err := BuildSingBoxConfigWithRouting(TunConfig{
		Name: "SNC-Pool2-TUN", AddressCIDR: "10.240.1.2/24", GatewayIP: "10.240.1.1",
		DNSServers: []string{"1.1.1.1"}, MTU: 1500, Metric: 510,
	}, "203.0.113.11", hy2Cfg, dr, "pool2", relayPorts)
	if err != nil {
		t.Fatalf("BuildSingBoxConfigWithRouting failed: %v", err)
	}
	sStr := string(sRaw)
	if !strings.Contains(sStr, `"relay-in"`) || !strings.Contains(sStr, `"direct"`) ||
		!strings.Contains(sStr, `"hijack-dns"`) || !strings.Contains(sStr, `"77.88.8.8"`) ||
		!strings.Contains(sStr, `"pool1"`) || !strings.Contains(sStr, `"xn--p1ai"`) ||
		!strings.Contains(sStr, `"vk.com"`) {
		t.Fatalf("sing-box routing config missing expected entries:\n%s", sStr)
	}
	var sParsed map[string]any
	if err := json.Unmarshal(sRaw, &sParsed); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
}

func TestWhitelistTargetAndSystemWideConfigs(t *testing.T) {
	dr := DefaultDomainRouting()
	validPools := []string{"pool1", "pool2"}

	if got := dr.WhitelistTarget(); got != "direct" {
		t.Fatalf("default WhitelistTarget = %q, want direct", got)
	}
	if err := dr.SetWhitelistTarget("pool2", validPools); err != nil {
		t.Fatalf("SetWhitelistTarget(pool2) failed: %v", err)
	}
	if got := dr.WhitelistTarget(); got != "pool2" {
		t.Fatalf("WhitelistTarget after move = %q, want pool2", got)
	}
	for _, h := range []string{"gosuslugi.ru", "vk.com", "yastatic.net", "сайт.рф"} {
		if m := dr.Resolve(h); m.Target != "pool2" {
			t.Fatalf("Resolve(%q) = %+v, want pool2", h, m)
		}
	}
	// localhost MUST remain direct even when White List is moved to a VPN pool.
	if m := dr.Resolve("localhost"); m.Target != "direct" {
		t.Fatalf("Resolve(localhost) = %+v, want direct", m)
	}

	// Deleting pool2 automatically restores built-in White List back to direct!
	dr.PurgePool("pool2")
	if got := dr.WhitelistTarget(); got != "direct" {
		t.Fatalf("WhitelistTarget after PurgePool(pool2) = %q, want direct", got)
	}
	if m := dr.Resolve("gosuslugi.ru"); m.Target != "direct" {
		t.Fatalf("after PurgePool(pool2), gosuslugi.ru = %+v, want direct", m)
	}

	// SystemWideDefault policy allows 0 explicit apps on pool1.
	pol := &PoolPolicy{
		Tun:               DefaultTunConfig(),
		SystemWideDefault: true,
		Pool1Apps:         nil,
		Pool2Apps:         []string{`C:\Apps\directapp.exe`},
		DomainRouting:     dr,
		XrayExePath:       `C:\Program Files\SNC Nexus\xray.exe`,
		VpnServerIPs:      []string{"203.0.113.10"},
		VpnServerPort:     443,
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("SystemWideDefault policy with 0 Pool1Apps must validate, got: %v", err)
	}

	// BuildXrayConfigWithOptions binds both proxy and direct outbounds to physical uplink interface.
	vlessCfg := &VPNOutboundConfig{
		Protocol: "vless", Address: "203.0.113.10", Port: 443,
		Credential: "11111111-2222-3333-4444-555555555555",
		Transport: "xhttp", Security: "tls", ServerName: "example.com",
	}
	xRaw, err := BuildXrayConfigWithOptions(DefaultTunConfig(), "203.0.113.10", vlessCfg, dr, "pool1", map[string]uint16{"pool1": 10811}, RoutingEngineOptions{
		UplinkInterface:   "Ethernet",
		SystemWideDefault: true,
		DirectApps:        pol.Pool2Apps,
	})
	if err != nil {
		t.Fatalf("BuildXrayConfigWithOptions failed: %v", err)
	}
	if strings.Contains(string(xRaw), `"relay-in"`) {
		t.Fatalf("single-pool xray config must not open loopback relay-in port:\n%s", string(xRaw))
	}
	if strings.Count(string(xRaw), `"interface": "Ethernet"`) < 2 {
		t.Fatalf("expected sockopt.interface=Ethernet on both proxy and direct outbounds:\n%s", string(xRaw))
	}

	// BuildSingBoxConfigWithOptions sets route.default_interface and process_path direct rule.
	hy2Cfg := &VPNOutboundConfig{
		Protocol: "hysteria2", Address: "203.0.113.11", Port: 443,
		Credential: "secret", ServerName: "example.com",
	}
	sRaw, err := BuildSingBoxConfigWithOptions(DefaultTunConfig(), "203.0.113.11", hy2Cfg, dr, "pool1", map[string]uint16{"pool1": 10811}, RoutingEngineOptions{
		UplinkInterface:   "Ethernet",
		SystemWideDefault: true,
		DirectApps:        pol.Pool2Apps,
	})
	if err != nil {
		t.Fatalf("BuildSingBoxConfigWithOptions failed: %v", err)
	}
	sStr := string(sRaw)
	if strings.Contains(sStr, `"relay-in"`) {
		t.Fatalf("single-pool sing-box config must not open loopback relay-in port:\n%s", sStr)
	}
	if !strings.Contains(sStr, `"default_interface": "Ethernet"`) || !strings.Contains(sStr, `"process_path"`) {
		t.Fatalf("expected default_interface and process_path direct rule in sing-box config:\n%s", sStr)
	}
}
