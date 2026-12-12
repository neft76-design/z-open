package core

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// BuildSingBoxConfigForPool generates a strict fail-closed sing-box JSON configuration
// for a single isolated Wintun pool (Hysteria2, TUIC, WireGuard, AmneziaWG 1.0/2.0, etc.).
// There is NO direct/freedom outbound in this configuration.
func BuildSingBoxConfigForPool(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig) ([]byte, error) {
	return BuildSingBoxConfigWithRouting(tun, serverAddr, outbound, nil, "pool1", nil)
}

// BuildSingBoxConfigWithRouting generates a sing-box JSON configuration with optional domain-zone
// and site-exception routing, cross-pool loopback SOCKS5 relays, and conditional direct outbound.
func BuildSingBoxConfigWithRouting(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig, dr *DomainRoutingConfig, selfPoolID string, relayPorts map[string]uint16) ([]byte, error) {
	return BuildSingBoxConfigWithOptions(tun, serverAddr, outbound, dr, selfPoolID, relayPorts, RoutingEngineOptions{})
}

// BuildSingBoxConfigWithOptions generates a sing-box JSON configuration with domain routing and uplink binding options.
func BuildSingBoxConfigWithOptions(tun TunConfig, serverAddr string, outbound *VPNOutboundConfig, dr *DomainRoutingConfig, selfPoolID string, relayPorts map[string]uint16, opts RoutingEngineOptions) ([]byte, error) {
	if outbound == nil {
		return nil, fmt.Errorf("nil VPN outbound config")
	}
	if strings.TrimSpace(tun.Name) == "" {
		return nil, fmt.Errorf("empty TUN name")
	}
	srvIP := strings.TrimSpace(serverAddr)
	if srvIP == "" {
		srvIP = outbound.Address
	}

	tunIn := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": tun.Name,
		"address":        []string{tun.AddressCIDR},
		"mtu":            tun.MTU,
		"auto_route":     false,
		"strict_route":   false,
		"stack":          "gvisor",
	}

	var endpoints []any
	var outbounds []any

	switch outbound.Protocol {
	case "wireguard", "amneziawg":
		addrs := normalizeWGPrefixes(outbound.WGAddresses)
		if len(addrs) == 0 {
			addrs = []string{"10.0.0.2/32"}
		}
		allowed := outbound.WGAllowedIPs
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0"}
		}
		peer := map[string]any{
			"address":     srvIP,
			"port":        outbound.Port,
			"public_key":  outbound.WGPublicKey,
			"allowed_ips": allowed,
		}
		if outbound.WGPresharedKey != "" {
			peer["pre_shared_key"] = outbound.WGPresharedKey
		}
		if len(outbound.WGReserved) > 0 {
			peer["reserved"] = outbound.WGReserved
		}
		ep := map[string]any{
			"type":        "wireguard",
			"tag":         "proxy",
			"address":     addrs,
			"private_key": outbound.WGPrivateKey,
			"peers":       []any{peer},
		}
		if outbound.WGMTU > 0 {
			ep["mtu"] = outbound.WGMTU
		} else {
			ep["mtu"] = tun.MTU
		}
		if outbound.Protocol == "amneziawg" && outbound.Amnezia != nil {
			am := map[string]any{}
			if outbound.Amnezia.Jc != 0 {
				am["jc"] = outbound.Amnezia.Jc
			}
			if outbound.Amnezia.Jmin != 0 {
				am["jmin"] = outbound.Amnezia.Jmin
			}
			if outbound.Amnezia.Jmax != 0 {
				am["jmax"] = outbound.Amnezia.Jmax
			}
			if outbound.Amnezia.S1 != 0 {
				am["s1"] = outbound.Amnezia.S1
			}
			if outbound.Amnezia.S2 != 0 {
				am["s2"] = outbound.Amnezia.S2
			}
			if outbound.Amnezia.S3 != 0 {
				am["s3"] = outbound.Amnezia.S3
			}
			if outbound.Amnezia.S4 != 0 {
				am["s4"] = outbound.Amnezia.S4
			}
			if outbound.Amnezia.H1 != "" {
				am["h1"] = outbound.Amnezia.H1
			}
			if outbound.Amnezia.H2 != "" {
				am["h2"] = outbound.Amnezia.H2
			}
			if outbound.Amnezia.H3 != "" {
				am["h3"] = outbound.Amnezia.H3
			}
			if outbound.Amnezia.H4 != "" {
				am["h4"] = outbound.Amnezia.H4
			}
			if outbound.Amnezia.I1 != "" {
				am["i1"] = outbound.Amnezia.I1
			}
			if outbound.Amnezia.I2 != "" {
				am["i2"] = outbound.Amnezia.I2
			}
			if outbound.Amnezia.I3 != "" {
				am["i3"] = outbound.Amnezia.I3
			}
			if outbound.Amnezia.I4 != "" {
				am["i4"] = outbound.Amnezia.I4
			}
			if outbound.Amnezia.I5 != "" {
				am["i5"] = outbound.Amnezia.I5
			}
			if outbound.Amnezia.J1 != "" {
				am["j1"] = outbound.Amnezia.J1
			}
			if outbound.Amnezia.J2 != "" {
				am["j2"] = outbound.Amnezia.J2
			}
			if outbound.Amnezia.J3 != "" {
				am["j3"] = outbound.Amnezia.J3
			}
			if outbound.Amnezia.Itime != 0 {
				am["itime"] = outbound.Amnezia.Itime
			}
			if len(am) > 0 {
				ep["amnezia"] = am
			}
		}
		endpoints = append(endpoints, ep)
	case "hysteria2":
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         "proxy",
			"server":      srvIP,
			"server_port": outbound.Port,
			"password":    outbound.Credential,
			"tls":         buildSingBoxTLS(outbound, srvIP),
		}
		if outbound.UpMbps > 0 {
			ob["up_mbps"] = outbound.UpMbps
		}
		if outbound.DownMbps > 0 {
			ob["down_mbps"] = outbound.DownMbps
		}
		if outbound.ObfsType != "" {
			ob["obfs"] = map[string]any{
				"type":     outbound.ObfsType,
				"password": outbound.ObfsPassword,
			}
		}
		outbounds = append(outbounds, ob)
	case "tuic":
		ob := map[string]any{
			"type":               "tuic",
			"tag":                "proxy",
			"server":             srvIP,
			"server_port":        outbound.Port,
			"uuid":               outbound.Username,
			"password":           outbound.Credential,
			"congestion_control": outbound.CongestionControl,
			"udp_relay_mode":     outbound.UDPRelayMode,
			"tls":                buildSingBoxTLS(outbound, srvIP),
		}
		outbounds = append(outbounds, ob)
	default:
		return nil, fmt.Errorf("unsupported sing-box outbound protocol %q", outbound.Protocol)
	}

	outbounds = append(outbounds, map[string]any{
		"type": "block",
		"tag":  "block",
	})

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

	inbounds := []any{tunIn}
	rules := []any{}
	finalTag := "proxy"
	var dnsBlock map[string]any
	hasDirectOut := false
	ensureDirectOut := func() {
		if hasDirectOut {
			return
		}
		outbounds = append(outbounds, map[string]any{
			"type": "direct",
			"tag":  "direct",
		})
		hasDirectOut = true
	}

	if opts.StrictVPN {
		selfPort := relayPorts[selfID]
		if selfPort > 0 && hasPeerRelay {
			inbounds = append(inbounds, map[string]any{
				"type":        "socks",
				"tag":         "relay-in",
				"listen":      "127.0.0.1",
				"listen_port": selfPort,
			})
			rules = append(rules, map[string]any{
				"inbound":  []string{"relay-in"},
				"outbound": "proxy",
			})
		}
		rules = append(rules, map[string]any{
			"action": "sniff",
		})
		dnsBlock = map[string]any{
			"servers": []any{
				map[string]any{
					"type":   "udp",
					"tag":    "dns-proxy",
					"server": "1.1.1.1",
					"detour": "proxy",
				},
			},
			"final": "dns-proxy",
		}
		rules = append(rules,
			map[string]any{
				"inbound":  []string{"tun-in"},
				"protocol": "dns",
				"action":   "hijack-dns",
			},
			map[string]any{
				"inbound":  []string{"tun-in"},
				"outbound": "proxy",
			},
		)
	} else if dr != nil && dr.Enabled {
		drCopy := *dr
		drCopy.NormalizeDefaults()

		selfPort := relayPorts[selfID]
		if selfPort > 0 && hasPeerRelay {
			inbounds = append(inbounds, map[string]any{
				"type":        "socks",
				"tag":         "relay-in",
				"listen":      "127.0.0.1",
				"listen_port": selfPort,
			})
			rules = append(rules, map[string]any{
				"inbound":  []string{"relay-in"},
				"outbound": "proxy",
			})
		}
		rules = append(rules, map[string]any{
			"action": "sniff",
		})
		if opts.SystemWideDefault && selfID == "pool1" && len(opts.DirectApps) > 0 {
			ensureDirectOut()
			rules = append(rules, map[string]any{
				"inbound":      []string{"tun-in"},
				"process_path": opts.DirectApps,
				"outbound":     "direct",
			})
		}
		if drCopy.HasDirectRules() {
			ensureDirectOut()
			directDoms, nonDirectOverrides := drCopy.CollectSplitDNSDomains()
			var dnsRules []any
			if len(nonDirectOverrides) > 0 {
				dnsRules = append(dnsRules, map[string]any{
					"domain_suffix": nonDirectOverrides,
					"server":        "dns-proxy",
				})
			}
			if len(directDoms) > 0 {
				dnsRules = append(dnsRules, map[string]any{
					"domain_suffix": directDoms,
					"server":        "dns-direct",
				})
			}
			dnsBlock = map[string]any{
				"servers": []any{
					map[string]any{
						"type":   "udp",
						"tag":    "dns-proxy",
						"server": "1.1.1.1",
						"detour": "proxy",
					},
					map[string]any{
						"type":   "udp",
						"tag":    "dns-direct",
						"server": "77.88.8.8",
					},
				},
				"rules": dnsRules,
				"final": "dns-proxy",
			}
			rules = append(rules, map[string]any{
				"inbound":  []string{"tun-in"},
				"protocol": "dns",
				"action":   "hijack-dns",
			})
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
				"type":        "socks",
				"tag":         pid,
				"server":      "127.0.0.1",
				"server_port": relayPorts[pid],
				"version":     "5",
			})
		}

		for _, r := range drCopy.SiteRules {
			rules = append(rules, map[string]any{
				"inbound":       []string{"tun-in"},
				"domain_suffix": []string{r.Pattern},
				"outbound":      resolveTag(r.Target),
			})
		}
		for _, g := range drCopy.Groups {
			if !g.Enabled || len(g.Domains) == 0 {
				continue
			}
			rules = append(rules, map[string]any{
				"inbound":       []string{"tun-in"},
				"domain_suffix": g.Domains,
				"outbound":      resolveTag(g.Target),
			})
		}
		for _, r := range drCopy.ZoneRules {
			tag := resolveTag(r.Target)
			rules = append(rules, map[string]any{
				"inbound":       []string{"tun-in"},
				"domain_suffix": []string{r.Pattern},
				"outbound":      tag,
			})
			if r.Pattern == "localhost" {
				rules = append(rules, map[string]any{
					"inbound":  []string{"tun-in"},
					"ip_cidr":  []string{"127.0.0.0/8"},
					"outbound": tag,
				})
			}
		}

		if selfID == "pool1" {
			finalTag = resolveTag(drCopy.DefaultTarget)
		}
		rules = append(rules, map[string]any{
			"inbound":  []string{"tun-in"},
			"outbound": finalTag,
		})
	} else {
		rules = append(rules, map[string]any{
			"action": "sniff",
		})
		if opts.SystemWideDefault && selfID == "pool1" && len(opts.DirectApps) > 0 {
			ensureDirectOut()
			rules = append(rules, map[string]any{
				"inbound":      []string{"tun-in"},
				"process_path": opts.DirectApps,
				"outbound":     "direct",
			})
		}
		rules = append(rules, map[string]any{
			"inbound":  []string{"tun-in"},
			"outbound": "proxy",
		})
	}

	routeObj := map[string]any{
		"final": finalTag,
		"rules": rules,
	}
	if uplink := strings.TrimSpace(opts.UplinkInterface); uplink != "" {
		routeObj["default_interface"] = uplink
	} else if opts.SystemWideDefault {
		routeObj["auto_detect_interface"] = true
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": false,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     routeObj,
	}
	if dnsBlock != nil {
		cfg["dns"] = dnsBlock
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func buildSingBoxTLS(outbound *VPNOutboundConfig, fallbackSNI string) map[string]any {
	sni := outbound.ServerName
	if sni == "" {
		sni = fallbackSNI
	}
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
		"insecure":    outbound.AllowInsecure,
	}
	if len(outbound.ALPN) > 0 {
		tlsObj["alpn"] = outbound.ALPN
	}
	if outbound.Fingerprint != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": outbound.Fingerprint,
		}
	}
	return tlsObj
}

func normalizeWGPrefixes(addrs []string) []string {
	var out []string
	for _, s := range addrs {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if p, err := netip.ParsePrefix(t); err == nil {
			out = append(out, p.String())
			continue
		}
		if a, err := netip.ParseAddr(t); err == nil {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(a.Unmap(), bits).String())
		}
	}
	return out
}
