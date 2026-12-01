//go:build windows

package main

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
)

func TestSingBoxWorker_ParsesAmneziaAndHysteria2Options(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{
			name: "hysteria2",
			cfg: `{
  "log": {"level": "warn"},
  "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "SNC-Test-TUN", "address": ["10.240.9.2/24"], "mtu": 1500, "auto_route": false, "stack": "gvisor"}],
  "outbounds": [{"type": "hysteria2", "tag": "proxy", "server": "203.0.113.10", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "example.com"}}, {"type": "block", "tag": "block"}],
  "route": {"final": "proxy", "rules": [{"inbound": ["tun-in"], "outbound": "proxy"}]}
}`,
		},
		{
			name: "amneziawg-endpoint",
			cfg: `{
  "log": {"level": "warn"},
  "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "SNC-Test-AWG", "address": ["10.240.10.2/24"], "mtu": 1420, "auto_route": false, "stack": "gvisor"}],
  "endpoints": [{"type": "wireguard", "tag": "proxy", "address": ["10.8.0.2/24"], "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "mtu": 1420, "peers": [{"address": "203.0.113.20", "port": 51820, "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "allowed_ips": ["0.0.0.0/0"]}], "amnezia": {"jc": 5, "jmin": 10, "jmax": 50, "s1": 15, "s2": 20, "h1": "100-200"}}],
  "outbounds": [{"type": "block", "tag": "block"}],
  "route": {"final": "proxy", "rules": [{"inbound": ["tun-in"], "outbound": "proxy"}]}
}`,
		},
		{
			name: "domain-routing-groups-and-split-dns",
			cfg: `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "dns-proxy", "server": "1.1.1.1", "detour": "proxy"},
      {"type": "udp", "tag": "dns-direct", "server": "77.88.8.8"}
    ],
    "rules": [
      {"domain_suffix": ["vk.com"], "server": "dns-proxy"},
      {"domain_suffix": ["xn--p1ai", "ru", "yastatic.net"], "server": "dns-direct"}
    ],
    "final": "dns-proxy"
  },
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "interface_name": "SNC-Test-Dom", "address": ["10.240.11.2/24"], "mtu": 1500, "auto_route": false, "stack": "gvisor"},
    {"type": "socks", "tag": "relay-in", "listen": "127.0.0.1", "listen_port": 10812}
  ],
  "outbounds": [
    {"type": "hysteria2", "tag": "proxy", "server": "203.0.113.10", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "example.com"}},
    {"type": "block", "tag": "block"},
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "pool1", "server": "127.0.0.1", "server_port": 10811, "version": "5"}
  ],
  "route": {
    "final": "proxy",
    "rules": [
      {"inbound": ["relay-in"], "outbound": "proxy"},
      {"action": "sniff"},
      {"inbound": ["tun-in"], "protocol": "dns", "action": "hijack-dns"},
      {"inbound": ["tun-in"], "domain_suffix": ["vk.com"], "outbound": "pool1"},
      {"inbound": ["tun-in"], "domain_suffix": ["yastatic.net", "ozonusercontent.com"], "outbound": "direct"},
      {"inbound": ["tun-in"], "domain_suffix": ["xn--p1ai", "ru"], "outbound": "direct"},
      {"inbound": ["tun-in"], "ip_cidr": ["127.0.0.0/8"], "outbound": "direct"},
      {"inbound": ["tun-in"], "outbound": "proxy"}
    ]
  }
}`,
		},
		{
			name: "system-wide-uplink-and-direct-process-path",
			cfg: `{
  "log": {"level": "warn"},
  "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "SNC-Test-SW", "address": ["10.240.12.2/24"], "mtu": 1500, "auto_route": false, "stack": "gvisor"}],
  "outbounds": [
    {"type": "hysteria2", "tag": "proxy", "server": "203.0.113.10", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "example.com"}},
    {"type": "block", "tag": "block"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "default_interface": "Ethernet",
    "final": "proxy",
    "rules": [
      {"action": "sniff"},
      {"inbound": ["tun-in"], "process_path": ["C:\\Apps\\direct.exe"], "outbound": "direct"},
      {"inbound": ["tun-in"], "outbound": "proxy"}
    ]
  }
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, boxCtx, err := parseBoxOptions(context.Background(), []byte(tc.cfg))
			if err != nil {
				t.Fatalf("parseBoxOptions failed: %v", err)
			}
			inst, err := box.New(box.Options{
				Context:           boxCtx,
				Options:           opts,
				PlatformLogWriter: &stderrLogWriter{},
			})
			if err != nil {
				t.Fatalf("box.New failed: %v", err)
			}
			_ = inst.Close()
		})
	}
}
