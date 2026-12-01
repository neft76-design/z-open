package core

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAllProtocolsAndNoDirectOutbound(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"TestVMess","add":"203.0.113.10","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","path":"/ws","host":"cdn.example.net","tls":"tls","sni":"cdn.example.net"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))

	cases := []struct {
		name       string
		raw        string
		wantProto  string
		wantEngine string
	}{
		{"vless-xhttp", "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com#v1", "vless", "xray"},
		{"vless-reality", "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=reality&pbk=PUBKEY123&sid=ab12&sni=www.microsoft.com#rel", "vless", "xray"},
		{"vmess-ws", vmessURI, "vmess", "xray"},
		{"trojan-tls", "trojan://secretpass@203.0.113.10:443?type=tcp&security=tls&sni=example.com#tr", "trojan", "xray"},
		{"ss", "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secretpw")) + "@203.0.113.10:8388#ss1", "shadowsocks", "xray"},
		{"hy2", "hy2://hy2pass@203.0.113.10:443?sni=example.com&obfs=salamander&obfs-password=obfssec&upmbps=50&downmbps=200#hy", "hysteria2", "singbox"},
		{"tuic", "tuic://11111111-2222-3333-4444-555555555555:tuicpass@203.0.113.10:443?sni=example.com&congestion_control=bbr#tu", "tuic", "singbox"},
		{"wireguard-uri", "wg://PRIVKEY123@203.0.113.10:51820?public_key=PUBKEY456&address=10.7.0.2/32&mtu=1420#wg", "wireguard", "singbox"},
		{"amneziawg-uri", "awg://PRIVKEY123@203.0.113.10:51820?public_key=PUBKEY456&Jc=6&Jmin=12&Jmax=55&S1=20&S2=30&H1=100-200&I1=<b%200x1234>#awg", "amneziawg", "singbox"},
		{"socks5", "socks5://user1:pass1@203.0.113.10:1080#sk", "socks", "xray"},
		{"http-proxy", "http://user1:pass1@203.0.113.10:8080#hp", "http", "xray"},
	}

	tun := DefaultTunConfig()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseVPNURI(tc.raw)
			if err != nil {
				t.Fatalf("ParseVPNURI failed: %v", err)
			}
			if cfg.Protocol != tc.wantProto {
				t.Fatalf("protocol mismatch: got %s, want %s", cfg.Protocol, tc.wantProto)
			}
			if gotEng := EngineForProtocol(cfg); gotEng != tc.wantEngine {
				t.Fatalf("engine mismatch: got %s, want %s", gotEng, tc.wantEngine)
			}
			red := cfg.RedactedString()
			if strings.Contains(red, "secret") || strings.Contains(red, "PRIVKEY") || strings.Contains(red, "203.0.113.10") || strings.Contains(red, "example.com") {
				t.Fatalf("RedactedString leaked secret: %s", red)
			}
			var outJSON []byte
			if tc.wantEngine == "xray" {
				outJSON, err = BuildXrayConfigForPool(tun, "203.0.113.10", cfg)
			} else {
				outJSON, err = BuildSingBoxConfigForPool(tun, "203.0.113.10", cfg)
			}
			if err != nil {
				t.Fatalf("BuildConfig failed: %v", err)
			}
			s := string(outJSON)
			if strings.Contains(s, `"freedom"`) || strings.Contains(s, `"type": "direct"`) {
				t.Fatalf("generated config must NEVER contain freedom/direct outbound: %s", s)
			}
			if !json.Valid(outJSON) {
				t.Fatalf("invalid JSON generated")
			}
		})
	}
}

func TestParseAmneziaWGConfAndMultiImport(t *testing.T) {
	conf := `[Interface]
PrivateKey = PRIVKEY_CONF_TEST
Address = 10.8.0.2/24
MTU = 1380
Jc = 7
Jmin = 50
Jmax = 1000
S1 = 15
S2 = 25
H1 = 10-20
I1 = <r 64>

[Peer]
PublicKey = PUBKEY_CONF_TEST
PresharedKey = PSK_CONF_TEST
Endpoint = 203.0.113.20:51820
AllowedIPs = 0.0.0.0/0`

	cfg, err := ParseVPNURI(conf)
	if err != nil {
		t.Fatalf("ParseWireGuardConf failed: %v", err)
	}
	if cfg.Protocol != "amneziawg" || cfg.Amnezia == nil || cfg.Amnezia.Jc != 7 || cfg.Amnezia.H1 != "10-20" || cfg.Amnezia.I1 != "<r 64>" {
		t.Fatalf("unexpected AmneziaWG parsed config: %+v", cfg)
	}
	sbJSON, err := BuildSingBoxConfigForPool(DefaultTunConfig(), "203.0.113.20", cfg)
	if err != nil {
		t.Fatalf("BuildSingBoxConfigForPool failed: %v", err)
	}
	if !strings.Contains(string(sbJSON), `"amnezia"`) || !strings.Contains(string(sbJSON), `"jc": 7`) {
		t.Fatalf("expected amnezia block in sing-box config: %s", string(sbJSON))
	}

	subRaw := base64.StdEncoding.EncodeToString([]byte(
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls#n1\n" +
			"hy2://pw123@203.0.113.11:443#n2\n",
	))
	items, err := ParseMultiImport(subRaw)
	if err != nil || len(items) != 2 {
		t.Fatalf("expected 2 imported servers from base64 subscription, got %d err=%v", len(items), err)
	}
}
