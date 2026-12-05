package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVLESSURI_ValidXHTTPTLS(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&type=xhttp&sni=cdn.example.com&host=cdn.example.com&path=%2Fsecret-path&mode=packet-up&fp=chrome&alpn=h2,http/1.1#Lab"
	cfg, err := ParseVLESSURI(uri)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.UUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected UUID: %s", cfg.UUID)
	}
	if cfg.Address != "example.com" || cfg.Port != 443 {
		t.Fatalf("unexpected endpoint: %s:%d", cfg.Address, cfg.Port)
	}
	if cfg.ServerName != "cdn.example.com" || cfg.Host != "cdn.example.com" {
		t.Fatalf("unexpected SNI/Host: %s / %s", cfg.ServerName, cfg.Host)
	}
	if cfg.Path != "/secret-path" || cfg.Mode != "packet-up" {
		t.Fatalf("unexpected path/mode: %s / %s", cfg.Path, cfg.Mode)
	}
	if cfg.Fingerprint != "chrome" || len(cfg.ALPN) != 2 {
		t.Fatalf("unexpected fp/alpn: %s / %v", cfg.Fingerprint, cfg.ALPN)
	}
	redacted := cfg.RedactedString()
	if strings.Contains(redacted, "11111111") || strings.Contains(redacted, "secret-path") || strings.Contains(redacted, "example.com") || strings.Contains(redacted, "cdn.example.com") {
		t.Fatalf("RedactedString leaked secret or endpoint: %s", redacted)
	}
}

func TestParseVLESSURI_RejectsNonXHTTPOrNonTLS(t *testing.T) {
	cases := []string{
		"",
		"vmess://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls",
		"vless://bad-uuid@example.com:443?type=xhttp&security=tls",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=tls",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=none",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&mode=bad",
	}
	for _, tc := range cases {
		if _, err := ParseVLESSURI(tc); err == nil {
			t.Fatalf("expected error for %q, got nil", tc)
		}
	}
}

func TestPoolPolicyAndBuildXrayConfig(t *testing.T) {
	pol := &PoolPolicy{
		Tun:              DefaultTunConfig(),
		Pool1Apps:        []string{`C:\Program Files\Nett\nett.exe`},
		Pool1Services:    []string{"NettBackgroundSvc"},
		XrayExePath:      `C:\ProgramData\SNC\xray.exe`,
		VpnServerIPs:     []string{"203.0.113.10"},
		VpnServerPort:    443,
		BlockIPv6ForPool: true,
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("unexpected policy validation error: %v", err)
	}

	uri := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&type=xhttp&sni=vpn.example.test&path=%2Fxhttp&mode=auto&fp=chrome"
	vless, err := ParseVLESSURI(uri)
	if err != nil {
		t.Fatalf("unexpected vless parse error: %v", err)
	}

	raw, err := BuildXrayConfig(pol, vless)
	if err != nil {
		t.Fatalf("BuildXrayConfig failed: %v", err)
	}
	if strings.Contains(string(raw), `"freedom"`) {
		t.Fatalf("config must not contain any freedom/direct outbound: %s", string(raw))
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("generated invalid JSON: %v", err)
	}
}

func TestMultiPoolPolicyAndMultiProtocolURIs(t *testing.T) {
	pol := &PoolPolicy{
		Tun:           DefaultTunConfig(),
		Pool1Apps:     []string{`C:\Apps\PoolA\app-a.exe`},
		Pool2Apps:     []string{`C:\Apps\Direct\app-direct.exe`},
		XrayExePath:   `C:\ProgramData\SNC\xray.exe`,
		VpnServerIPs:  []string{"203.0.113.10"},
		VpnServerPort: 443,
		ExtraPools: []VpnPoolSpec{
			{
				ID: "pool2",
				Tun: TunConfig{
					Name:        "SNC-Pool2-TUN",
					AddressCIDR: "10.240.1.2/24",
					GatewayIP:   "10.240.1.1",
					DNSServers:  []string{"1.1.1.1"},
					MTU:         1500,
					Metric:      510,
				},
				Apps: []string{`C:\Apps\PoolB\app-b.exe`},
			},
		},
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("valid 2-pool policy failed: %v", err)
	}
	if len(pol.AllVpnPools()) != 2 {
		t.Fatalf("expected 2 VPN pools, got %d", len(pol.AllVpnPools()))
	}

	// Overlapping CIDR must fail.
	badOverlap := *pol
	badOverlap.ExtraPools = []VpnPoolSpec{{
		ID: "pool2",
		Tun: TunConfig{
			Name:        "SNC-Pool2-TUN",
			AddressCIDR: "10.240.0.50/24",
			GatewayIP:   "10.240.0.1",
			DNSServers:  []string{"1.1.1.1"},
			MTU:         1500,
			Metric:      510,
		},
		Apps: []string{`C:\Apps\PoolB\app-b.exe`},
	}}
	if err := badOverlap.Validate(); err == nil {
		t.Fatalf("expected error on overlapping pool CIDR")
	}

	// Duplicate app across pools must fail.
	badDupApp := *pol
	badDupApp.ExtraPools = []VpnPoolSpec{{
		ID: "pool2",
		Tun: TunConfig{
			Name:        "SNC-Pool2-TUN",
			AddressCIDR: "10.240.1.2/24",
			GatewayIP:   "10.240.1.1",
			DNSServers:  []string{"1.1.1.1"},
			MTU:         1500,
			Metric:      510,
		},
		Apps: []string{`C:\Apps\PoolA\app-a.exe`},
	}}
	if err := badDupApp.Validate(); err == nil {
		t.Fatalf("expected error on app assigned to two pools")
	}

	uris := []string{
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&type=xhttp&sni=vpn.example.test&path=%2Fp&mode=auto",
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=pubKeySecret123&sid=ab12&flow=xtls-rprx-vision",
		"trojan://superSecretPass@203.0.113.10:443?security=tls&sni=vpn.example.test",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0U1NQYXNz@203.0.113.10:8388#SSLab",
	}
	for _, u := range uris {
		out, err := ParseVPNURI(u)
		if err != nil {
			t.Fatalf("ParseVPNURI(%q) failed: %v", u, err)
		}
		red := out.RedactedString()
		if strings.Contains(red, "11111111") || strings.Contains(red, "superSecretPass") || strings.Contains(red, "secretSSPass") || strings.Contains(red, "pubKeySecret") || strings.Contains(red, "203.0.113.10") {
			t.Fatalf("RedactedString leaked secret: %s", red)
		}
		rawCfg, err := BuildXrayConfigForPool(pol.ExtraPools[0].Tun, "203.0.113.10", out)
		if err != nil {
			t.Fatalf("BuildXrayConfigForPool failed: %v", err)
		}
		if strings.Contains(string(rawCfg), `"freedom"`) {
			t.Fatalf("BuildXrayConfigForPool leaked freedom outbound")
		}
	}
}

func TestDPIDirectOnlyPolicyValidation(t *testing.T) {
	dr := DefaultDomainRouting()
	dr.NormalizeDefaults()

	pol := &PoolPolicy{
		DPIDirectOnly: true,
		DomainRouting: dr, // Expert rules referencing pool1 must remain intact and pass validation.
		Zapret: &ZapretPolicyConfig{
			Enabled:    true,
			InstallDir: `C:\ProgramData\SNC-Client\zapret`,
			Apps:       []string{`C:\Apps\Discord\Discord.exe`},
		},
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("valid DPIDirectOnly policy failed: %v", err)
	}
	if !pol.IsDPIDirectOnly() {
		t.Fatalf("expected IsDPIDirectOnly() == true")
	}
	if pools := pol.AllVpnPools(); pools != nil {
		t.Fatalf("expected AllVpnPools() == nil in DPIDirectOnly mode, got %d", len(pools))
	}

	disabled := &PoolPolicy{
		DPIDirectOnly: true,
		Zapret: &ZapretPolicyConfig{
			Enabled:    false,
			InstallDir: `C:\ProgramData\SNC-Client\zapret`,
		},
	}
	if err := disabled.Validate(); err == nil {
		t.Fatalf("expected error when zapret.enabled is false")
	}

	noDir := &PoolPolicy{
		DPIDirectOnly: true,
		Zapret: &ZapretPolicyConfig{
			Enabled: true,
		},
	}
	if err := noDir.Validate(); err == nil {
		t.Fatalf("expected error when zapret.install_dir is empty")
	}
}

func TestStrictVPNPoolHasNoDirectOrDPIDirectLeak(t *testing.T) {
	dr := DefaultDomainRouting()
	dr.NormalizeDefaults()

	tun := DefaultTunConfig()
	vless, err := ParseVPNURI("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&security=tls&type=xhttp&sni=vpn.example.test&path=%2Fxhttp&mode=auto&fp=chrome")
	if err != nil {
		t.Fatalf("ParseVPNURI failed: %v", err)
	}
	hy2, err := ParseVPNURI("hysteria2://supersecret@203.0.113.20:8443?sni=hy2.example.test#HY2")
	if err != nil {
		t.Fatalf("ParseVPNURI(hy2) failed: %v", err)
	}

	opts := RoutingEngineOptions{
		UplinkInterface:   "Ethernet",
		SystemWideDefault: true,
		DirectApps:        []string{`C:\Apps\Yandex\browser.exe`},
		ZapretActive:      true,
		StrictVPN:         true,
	}

	xRaw, err := BuildXrayConfigWithOptions(tun, "203.0.113.10", vless, dr, "pool1", map[string]uint16{"pool1": 24101}, opts)
	if err != nil {
		t.Fatalf("BuildXrayConfigWithOptions failed: %v", err)
	}
	xs := string(xRaw)
	for _, forbidden := range []string{`"freedom"`, `"77.88.8.8"`, `"dns-direct"`, `"yandex.ru"`} {
		if strings.Contains(xs, forbidden) {
			t.Fatalf("strict Xray config leaked %s:\n%s", forbidden, xs)
		}
	}
	if !strings.Contains(xs, `"1.1.1.1"`) {
		t.Fatalf("strict Xray config missing 1.1.1.1 DNS via proxy")
	}

	sRaw, err := BuildSingBoxConfigWithOptions(tun, "203.0.113.20", hy2, dr, "pool1", map[string]uint16{"pool1": 24101}, opts)
	if err != nil {
		t.Fatalf("BuildSingBoxConfigWithOptions failed: %v", err)
	}
	ss := string(sRaw)
	for _, forbidden := range []string{`"type": "direct"`, `"77.88.8.8"`, `"dns-direct"`, `"yandex.ru"`} {
		if strings.Contains(ss, forbidden) {
			t.Fatalf("strict sing-box config leaked %s:\n%s", forbidden, ss)
		}
	}
	if !strings.Contains(ss, `"1.1.1.1"`) {
		t.Fatalf("strict sing-box config missing 1.1.1.1 DNS via proxy")
	}

	pol := &PoolPolicy{
		Tun:            tun,
		Pool1StrictVPN: true,
		Pool1Apps:      []string{`C:\Apps\Chrome\chrome.exe`},
		XrayExePath:    `C:\ProgramData\SNC\xray.exe`,
		VpnServerIPs:   []string{"203.0.113.10"},
		VpnServerPort:  443,
		ExtraPools: []VpnPoolSpec{
			{
				ID:        "pool2",
				StrictVPN: false,
				Tun: TunConfig{
					Name:        "SNC-Pool2-TUN",
					AddressCIDR: "10.240.1.2/24",
					GatewayIP:   "10.240.1.1",
					DNSServers:  []string{"1.1.1.1"},
					MTU:         1500,
					Metric:      510,
				},
				Apps: []string{`C:\Apps\Edge\msedge.exe`},
			},
		},
	}
	if pol.AllVpnPoolsStrict() {
		t.Fatalf("expected AllVpnPoolsStrict() == false when pool2 is non-strict")
	}
	pol.ExtraPools[0].StrictVPN = true
	if !pol.AllVpnPoolsStrict() {
		t.Fatalf("expected AllVpnPoolsStrict() == true when all pools are strict")
	}
}
