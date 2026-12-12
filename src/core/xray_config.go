package core

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// BuildXrayConfig generates a strict fail-closed Xray-core JSON configuration
// for Pool 1: Wintun inbound without global 0.0.0.0/0 takeover + VLESS XHTTP TLS outbound.
// There is NO freedom/direct outbound in this configuration.
func BuildXrayConfig(pol *PoolPolicy, vless *VLESSXHTTPConfig) ([]byte, error) {
	if err := pol.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy: %w", err)
	}
	if vless == nil {
		return nil, fmt.Errorf("nil VLESS config")
	}
	return BuildXrayConfigForPool(pol.Tun, pol.VpnServerIPs[0], vless.ToVPNOutbound())
}

// BuildXrayConfigForPool generates a strict fail-closed Xray-core JSON configuration
// for a single isolated Wintun pool and outbound protocol without any freedom/direct outbound.
func BuildXrayConfigForPool(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig) ([]byte, error) {
	return BuildXrayConfigWithRouting(tun, serverAddr, outbound, nil, "pool1", nil)
}

// RoutingEngineOptions controls physical uplink interface binding and system-wide mode behavior
// so transport engines never create routing loops when pool1 carries 0.0.0.0/1 + 128.0.0.0/1 routes.
type RoutingEngineOptions struct {
	UplinkInterface   string
	SystemWideDefault bool
	DirectApps        []string
	StrictVPN         bool
}

// BuildXrayConfigWithRouting generates an Xray-core JSON config with optional domain-zone
// and site-exception routing, cross-pool loopback SOCKS5 relays, and conditional direct outbound.
func BuildXrayConfigWithRouting(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig, dr *DomainRoutingConfig, selfPoolID string, relayPorts map[string]uint16) ([]byte, error) {
	return BuildXrayConfigWithOptions(tun, serverAddr, outbound, dr, selfPoolID, relayPorts, RoutingEngineOptions{})
}

// BuildXrayConfigWithOptions generates an Xray-core JSON config with domain routing and uplink binding options.
func BuildXrayConfigWithOptions(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig, dr *DomainRoutingConfig, selfPoolID string, relayPorts map[string]uint16, opts RoutingEngineOptions) ([]byte, error) {
	if outbound == nil {
		return nil, fmt.Errorf("nil VPN outbound config")
	}
	if strings.TrimSpace(tun.Name) == "" {
		return nil, fmt.Errorf("empty TUN name")
	}
	if len(tun.DNSServers) > 0 && strings.TrimSpace(tun.DNSServers[0]) == "" {
		return nil, fmt.Errorf("invalid empty DNS server")
	}
	srvIP := strings.TrimSpace(serverAddr)
	if srvIP == "" {
		srvIP = outbound.Address
	}

	var outSettings map[string]any
	switch outbound.Protocol {
	case "vless":
		user := map[string]any{
			"id":         outbound.Credential,
			"encryption": "none",
			"level":      0,
		}
		if outbound.Flow != "" {
			user["flow"] = outbound.Flow
		}
		outSettings = map[string]any{
			"vnext": []any{
				map[string]any{
					"address": srvIP,
					"port":    outbound.Port,
					"users":   []any{user},
				},
			},
		}
	case "vmess":
		user := map[string]any{
			"id":       outbound.Credential,
			"alterId":  outbound.AlterID,
			"security": outbound.Method,
			"level":    0,
		}
		if outbound.Method == "" {
			user["security"] = "auto"
		}
		outSettings = map[string]any{
			"vnext": []any{
				map[string]any{
					"address": srvIP,
					"port":    outbound.Port,
					"users":   []any{user},
				},
			},
		}
	case "trojan":
		outSettings = map[string]any{
			"servers": []any{
				map[string]any{
					"address":  srvIP,
					"port":     outbound.Port,
					"password": outbound.Credential,
					"level":    0,
				},
			},
		}
	case "shadowsocks":
		outSettings = map[string]any{
			"servers": []any{
				map[string]any{
					"address":  srvIP,
					"port":     outbound.Port,
					"method":   outbound.Method,
					"password": outbound.Credential,
				},
			},
		}
	case "socks":
		srv := map[string]any{
			"address": srvIP,
			"port":    outbound.Port,
		}
		if outbound.Username != "" || outbound.Credential != "" {
			srv["users"] = []any{
				map[string]any{
					"user": outbound.Username,
					"pass": outbound.Credential,
				},
			}
		}
		outSettings = map[string]any{
			"servers": []any{srv},
		}
	case "http":
		srv := map[string]any{
			"address": srvIP,
			"port":    outbound.Port,
		}
		if outbound.Username != "" || outbound.Credential != "" {
			srv["users"] = []any{
				map[string]any{
					"user": outbound.Username,
					"pass": outbound.Credential,
				},
			}
		}
		outSettings = map[string]any{
			"servers": []any{srv},
		}
	default:
		return nil, fmt.Errorf("unsupported xray outbound protocol %q", outbound.Protocol)
	}

	streamSettings := map[string]any{
		"network": outbound.Transport,
	}
	switch outbound.Security {
	case "tls":
		tlsSettings := map[string]any{
			"serverName":    outbound.ServerName,
			"allowInsecure": outbound.AllowInsecure,
		}
		if len(outbound.ALPN) > 0 {
			tlsSettings["alpn"] = outbound.ALPN
		}
		if outbound.Fingerprint != "" {
			tlsSettings["fingerprint"] = outbound.Fingerprint
		}
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = tlsSettings
	case "reality":
		fp := outbound.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		streamSettings["security"] = "reality"
		streamSettings["realitySettings"] = map[string]any{
			"serverName":  outbound.ServerName,
			"fingerprint": fp,
			"publicKey":   outbound.PublicKey,
			"shortId":     outbound.ShortID,
		}
	case "none":
		streamSettings["security"] = "none"
	}

	switch outbound.Transport {
	case "xhttp":
		xhttpSettings := map[string]any{
			"path": outbound.Path,
			"mode": outbound.Mode,
		}
		if outbound.Host != "" {
			xhttpSettings["host"] = outbound.Host
		}
		if outbound.Extra != "" {
			var extraObj any
			if err := json.Unmarshal([]byte(outbound.Extra), &extraObj); err == nil {
				xhttpSettings["extra"] = extraObj
			}
		}
		streamSettings["xhttpSettings"] = xhttpSettings
	case "ws":
		wsSettings := map[string]any{
			"path": outbound.Path,
		}
		if outbound.Host != "" {
			wsSettings["headers"] = map[string]any{"Host": outbound.Host}
		}
		streamSettings["wsSettings"] = wsSettings
	case "httpupgrade":
		hu := map[string]any{
			"path": outbound.Path,
		}
		if outbound.Host != "" {
			hu["host"] = outbound.Host
		}
		streamSettings["httpupgradeSettings"] = hu
	case "grpc":
		streamSettings["grpcSettings"] = map[string]any{
			"serviceName": outbound.ServiceName,
		}
	}

	uplinkIface := strings.TrimSpace(opts.UplinkInterface)
	sockopt := map[string]any{
		"tcpKeepAliveIdle":     30,
		"tcpKeepAliveInterval": 15,
	}
	if uplinkIface != "" {
		sockopt["interface"] = uplinkIface
	}
	streamSettings["sockopt"] = sockopt

	selfID := strings.ToLower(strings.TrimSpace(selfPoolID))
	if selfID == "" {
		selfID = "pool1"
	}
	resolveTag := func(target string) string {
		t := strings.ToLower(strings.TrimSpace(target))
		if t == "direct" {
			return "direct"
		}
		if t == "" || t == selfID {
			return "proxy"
		}
		if _, ok := relayPorts[t]; ok {
			return t
		}
		return "proxy"
	}
	hasPeerRelay := false
	for pid, port := range relayPorts {
		if pid != selfID && port > 0 {
			hasPeerRelay = true
			break
		}
	}

	inbounds := []any{
		map[string]any{
			"tag":      "tun-in",
			"protocol": "tun",
			"settings": map[string]any{
				"name":                   tun.Name,
				"mtu":                    tun.MTU,
				"gateway":                []string{tun.AddressCIDR},
				"dns":                    tun.DNSServers,
				"autoSystemRoutingTable": []string{},
				"userLevel":              0,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    false,
			},
		},
	}

	outbounds := []any{
		map[string]any{
			"tag":            "proxy",
			"protocol":       outbound.Protocol,
			"settings":       outSettings,
			"streamSettings": streamSettings,
		},
		map[string]any{
			"tag":      "block",
			"protocol": "blackhole",
			"settings": map[string]any{},
		},
	}

	rules := []any{}
	var dnsBlock map[string]any
	if opts.StrictVPN {
		selfPort := relayPorts[selfID]
		if selfPort > 0 && hasPeerRelay {
			inbounds = append(inbounds, map[string]any{
				"tag":      "relay-in",
				"listen":   "127.0.0.1",
				"port":     selfPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
				},
			})
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{"relay-in"},
				"outboundTag": "proxy",
			})
		}
		outbounds = append(outbounds, map[string]any{
			"tag":      "dns-out",
			"protocol": "dns",
		})
		dnsBlock = map[string]any{
			"servers": []any{
				map[string]any{
					"address": "1.1.1.1",
					"tag":     "dns-proxy",
				},
			},
			"queryStrategy": "UseIPv4",
		}
		rules = append(rules,
			map[string]any{
				"type":        "field",
				"inboundTag":  []string{"dns-proxy"},
				"outboundTag": "proxy",
			},
			map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tun-in"},
				"port":        "53",
				"network":     "udp,tcp",
				"outboundTag": "dns-out",
			},
			map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tun-in"},
				"outboundTag": "proxy",
			},
		)
	} else if dr != nil && dr.Enabled {
		drCopy := *dr
		drCopy.NormalizeDefaults()

		selfPort := relayPorts[selfID]
		if selfPort > 0 && hasPeerRelay {
			inbounds = append(inbounds, map[string]any{
				"tag":      "relay-in",
				"listen":   "127.0.0.1",
				"port":     selfPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
				},
			})
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{"relay-in"},
				"outboundTag": "proxy",
			})
		}
		if drCopy.HasDirectRules() {
			directOut := map[string]any{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{},
			}
			if uplinkIface != "" {
				directOut["streamSettings"] = map[string]any{
					"sockopt": map[string]any{
						"interface": uplinkIface,
					},
				}
			}
			outbounds = append(outbounds,
				directOut,
				map[string]any{
					"tag":      "dns-out",
					"protocol": "dns",
				},
			)
			directDoms, nonDirectOverrides := drCopy.CollectSplitDNSDomains()
			prefixDomain := func(list []string) []string {
				out := make([]string, len(list))
				for i, d := range list {
					out[i] = "domain:" + d
				}
				return out
			}
			var dnsServers []any
			if len(nonDirectOverrides) > 0 {
				dnsServers = append(dnsServers, map[string]any{
					"address": "1.1.1.1",
					"tag":     "dns-proxy",
					"domains": prefixDomain(nonDirectOverrides),
				})
			}
			if len(directDoms) > 0 {
				dnsServers = append(dnsServers, map[string]any{
					"address": "77.88.8.8",
					"tag":     "dns-direct",
					"domains": prefixDomain(directDoms),
				})
			}
			dnsServers = append(dnsServers, map[string]any{
				"address": "1.1.1.1",
				"tag":     "dns-proxy",
			})
			dnsBlock = map[string]any{
				"servers":       dnsServers,
				"queryStrategy": "UseIPv4",
			}
			rules = append(rules,
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"dns-direct"},
					"outboundTag": "direct",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"dns-proxy"},
					"outboundTag": "proxy",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"tun-in"},
					"port":        "53",
					"network":     "udp,tcp",
					"outboundTag": "dns-out",
				},
			)
		}
		var otherIDs []string
		for pid, port := range relayPorts {
			if pid != selfID && port > 0 {
				otherIDs = append(otherIDs, pid)
			}
		}
		sort.Strings(otherIDs)
		for _, pid := range otherIDs {
			outbounds = append(outbounds, map[string]any{
				"tag":      pid,
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []any{
						map[string]any{
							"address": "127.0.0.1",
							"port":    relayPorts[pid],
						},
					},
				},
			})
		}

		for _, r := range drCopy.SiteRules {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tun-in"},
				"domain":      []string{"domain:" + r.Pattern},
				"outboundTag": resolveTag(r.Target),
			})
		}
		for _, g := range drCopy.Groups {
			if !g.Enabled || len(g.Domains) == 0 {
				continue
			}
			doms := make([]string, len(g.Domains))
			for i, d := range g.Domains {
				doms[i] = "domain:" + d
			}
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tun-in"},
				"domain":      doms,
				"outboundTag": resolveTag(g.Target),
			})
		}
		for _, r := range drCopy.ZoneRules {
			tag := resolveTag(r.Target)
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tun-in"},
				"domain":      []string{"domain:" + r.Pattern},
				"outboundTag": tag,
			})
			if r.Pattern == "localhost" {
				rules = append(rules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{"tun-in"},
					"ip":          []string{"127.0.0.0/8"},
					"outboundTag": tag,
				})
			}
		}

		defaultTag := "proxy"
		if selfID == "pool1" {
			defaultTag = resolveTag(drCopy.DefaultTarget)
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-in"},
			"outboundTag": defaultTag,
		})
	} else {
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-in"},
			"outboundTag": "proxy",
		})
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"handshake":    8,
					"connIdle":     120,
					"uplinkOnly":   2,
					"downlinkOnly": 5,
				},
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}
	if dnsBlock != nil {
		cfg["dns"] = dnsBlock
	}

	return json.MarshalIndent(cfg, "", "  ")
}
