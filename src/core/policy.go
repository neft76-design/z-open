package core

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

const MaxVpnPools = 4

// TunConfig defines an isolated Wintun adapter configuration for a VPN pool.
type TunConfig struct {
	Name        string   `json:"name"`
	AddressCIDR string   `json:"address_cidr"`
	GatewayIP   string   `json:"gateway_ip"`
	DNSServers  []string `json:"dns_servers"`
	MTU         int      `json:"mtu"`
	Metric      int      `json:"metric"`
}

// LocalIP returns the bare IPv4 address from TunConfig.AddressCIDR.
func (t TunConfig) LocalIP() (string, error) {
	ip, _, err := net.ParseCIDR(strings.TrimSpace(t.AddressCIDR))
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("invalid tun.address_cidr %q", t.AddressCIDR)
	}
	return ip.To4().String(), nil
}

// VpnPoolSpec describes one isolated VPN pool (its own Wintun interface, app/service allowlist,
// and optional per-pool encrypted credential/endpoint override).
type VpnPoolSpec struct {
	ID             string    `json:"id"`
	DisplayName    string    `json:"display_name,omitempty"`
	Color          string    `json:"color,omitempty"`
	ProtocolHint   string    `json:"protocol_hint,omitempty"`
	StrictVPN      bool      `json:"strict_vpn,omitempty"`
	Tun            TunConfig `json:"tun"`
	Apps           []string  `json:"apps"`
	Services       []string  `json:"services,omitempty"`
	VlessDpapiFile string    `json:"vless_dpapi_file,omitempty"`
	VpnServerIPs   []string  `json:"vpn_server_ips,omitempty"`
	VpnServerPort  uint16    `json:"vpn_server_port,omitempty"`
}

// PoolPolicy defines primary Pool 1 (strictly isolated via VPN), optional ExtraPools,
// explicit Direct Pool apps, optional domain-zone routing, and the locked-down Xray/sing-box binaries.
type PoolPolicy struct {
	Tun                        TunConfig               `json:"tun"`
	SystemWideDefault          bool                    `json:"system_wide_default,omitempty"`
	SystemWideStrictKillSwitch bool                    `json:"system_wide_strict_kill_switch,omitempty"`
	DPIDirectOnly              bool                    `json:"dpi_direct_only,omitempty"`
	Pool1StrictVPN             bool                    `json:"pool1_strict_vpn,omitempty"`
	Pool1Apps                  []string                `json:"pool1_apps"`
	Pool1Services     []string                `json:"pool1_services"`
	Pool2Apps         []string                `json:"pool2_explicit_apps,omitempty"`
	ExtraPools        []VpnPoolSpec           `json:"extra_pools,omitempty"`
	DomainRouting     *DomainRoutingConfig    `json:"domain_routing,omitempty"`
	DynamicAppPreset  *DynamicAppPresetConfig `json:"dynamic_app_preset,omitempty"`
	Zapret            *ZapretPolicyConfig     `json:"zapret,omitempty"`
	XrayExePath       string                  `json:"xray_exe_path"`
	SingBoxExePath    string                  `json:"singbox_exe_path,omitempty"`
	VpnServerIPs      []string                `json:"vpn_server_ips"`
	VpnServerPort     uint16                  `json:"vpn_server_port"`
	BlockIPv6ForPool  bool                    `json:"block_ipv6_for_pool1"`
}

// IsDPIDirectOnly reports whether the controller runs solely in standalone DPI-Direct mode without VPN pools.
func (p *PoolPolicy) IsDPIDirectOnly() bool {
	return p != nil && p.DPIDirectOnly
}

// HasActiveDomainRouting reports whether domain-zone/site-exception routing is enabled.
func (p *PoolPolicy) HasActiveDomainRouting() bool {
	return p != nil && p.DomainRouting != nil && p.DomainRouting.Enabled
}

// HasDomainDirectRules reports whether active domain routing can send any domain/site to DIRECT or DPI-Direct.
func (p *PoolPolicy) HasDomainDirectRules() bool {
	return p.HasActiveDomainRouting() && p.DomainRouting.HasDirectRules()
}

// HasZapretActive reports whether the parallel DPI-Direct (Flowseal/zapret) contour is enabled.
func (p *PoolPolicy) HasZapretActive() bool {
	return p != nil && p.Zapret != nil && p.Zapret.Enabled
}

// EffectiveDirectApps returns the deduplicated union of Pool2Apps (DIRECT) and Zapret.Apps (DPI-Direct),
// because both bypass VPN Wintun adapters and exit directly via the physical uplink adapter.
func (p *PoolPolicy) EffectiveDirectApps() []string {
	if p == nil {
		return nil
	}
	seen := make(map[string]bool, len(p.Pool2Apps))
	out := make([]string, 0, len(p.Pool2Apps))
	add := func(list []string) {
		for _, raw := range list {
			c := filepath.Clean(strings.TrimSpace(raw))
			if c == "" {
				continue
			}
			k := strings.ToLower(c)
			if !seen[k] {
				seen[k] = true
				out = append(out, c)
			}
		}
	}
	add(p.Pool2Apps)
	if p.Zapret != nil {
		add(p.Zapret.Apps)
	}
	return out
}

// DefaultTunConfig returns the recommended non-default-route Pool 1 TUN configuration.
func DefaultTunConfig() TunConfig {
	return TunConfig{
		Name:        "SNC-Pool1-TUN",
		AddressCIDR: "10.240.0.2/24",
		GatewayIP:   "10.240.0.1",
		DNSServers:  []string{"10.240.0.1"},
		MTU:         1500,
		Metric:      500,
	}
}

// AllVpnPools returns the ordered slice of configured VPN pools starting with primary "pool1".
// When DPIDirectOnly is true, no VPN pools are active.
func (p *PoolPolicy) AllVpnPools() []VpnPoolSpec {
	if p == nil || p.DPIDirectOnly {
		return nil
	}
	out := make([]VpnPoolSpec, 0, 1+len(p.ExtraPools))
	out = append(out, VpnPoolSpec{
		ID:            "pool1",
		StrictVPN:     p.Pool1StrictVPN,
		Tun:           p.Tun,
		Apps:          p.Pool1Apps,
		Services:      p.Pool1Services,
		VpnServerIPs:  p.VpnServerIPs,
		VpnServerPort: p.VpnServerPort,
	})
	for _, ep := range p.ExtraPools {
		spec := ep
		spec.ID = strings.TrimSpace(ep.ID)
		if len(spec.VpnServerIPs) == 0 {
			spec.VpnServerIPs = p.VpnServerIPs
		}
		if spec.VpnServerPort == 0 {
			spec.VpnServerPort = p.VpnServerPort
		}
		out = append(out, spec)
	}
	return out
}

// AllVpnPoolsStrict reports whether at least one VPN pool exists and every VPN pool disables DIRECT/DPI-Direct.
func (p *PoolPolicy) AllVpnPoolsStrict() bool {
	pools := p.AllVpnPools()
	if len(pools) == 0 {
		return false
	}
	for _, vp := range pools {
		if !vp.StrictVPN {
			return false
		}
	}
	return true
}

// Validate checks paths, IP/CIDR formats, cross-pool uniqueness, and fail-closed invariants.
func (p *PoolPolicy) Validate() error {
	if p == nil {
		return errors.New("nil policy")
	}
	if p.DPIDirectOnly {
		if p.Zapret == nil || !p.Zapret.Enabled {
			return errors.New("dpi_direct_only policy requires zapret.enabled=true")
		}
		if strings.TrimSpace(p.Zapret.InstallDir) == "" {
			return errors.New("dpi_direct_only policy requires zapret.install_dir")
		}
		for _, app := range p.Zapret.Apps {
			if err := validateWindowsExePath(app); err != nil {
				return fmt.Errorf("invalid zapret.apps entry %q: %w", app, err)
			}
		}
		return nil
	}
	if err := validateWindowsExePath(p.XrayExePath); err != nil {
		return fmt.Errorf("invalid xray_exe_path: %w", err)
	}
	if strings.TrimSpace(p.SingBoxExePath) != "" {
		if err := validateWindowsExePath(p.SingBoxExePath); err != nil {
			return fmt.Errorf("invalid singbox_exe_path: %w", err)
		}
	}
	for _, app := range p.Pool2Apps {
		if err := validateWindowsExePath(app); err != nil {
			return fmt.Errorf("invalid pool2_explicit_apps entry %q: %w", app, err)
		}
	}
	if p.Zapret != nil {
		for _, app := range p.Zapret.Apps {
			if err := validateWindowsExePath(app); err != nil {
				return fmt.Errorf("invalid zapret.apps entry %q: %w", app, err)
			}
		}
	}

	pools := p.AllVpnPools()
	if len(pools) > MaxVpnPools {
		return fmt.Errorf("too many VPN pools (%d > max %d)", len(pools), MaxVpnPools)
	}
	validPoolIDs := make([]string, 0, len(pools))
	for _, pool := range pools {
		if strings.TrimSpace(pool.ID) != "" {
			validPoolIDs = append(validPoolIDs, strings.ToLower(strings.TrimSpace(pool.ID)))
		}
	}
	if p.DomainRouting != nil && p.DomainRouting.Enabled {
		if err := p.DomainRouting.Validate(validPoolIDs); err != nil {
			return err
		}
	}

	seenIDs := make(map[string]bool)
	seenTuns := make(map[string]bool)
	var seenNets []*net.IPNet
	seenApps := make(map[string]string)

	for i, pool := range pools {
		if pool.ID == "" {
			return fmt.Errorf("pool #%d id must not be empty", i)
		}
		idKey := strings.ToLower(pool.ID)
		if seenIDs[idKey] {
			return fmt.Errorf("duplicate VPN pool id %q", pool.ID)
		}
		seenIDs[idKey] = true

		tunName := strings.TrimSpace(pool.Tun.Name)
		if tunName == "" {
			return fmt.Errorf("pool %q: tun.name must not be empty", pool.ID)
		}
		if seenTuns[strings.ToLower(tunName)] {
			return fmt.Errorf("duplicate tun.name %q across VPN pools", tunName)
		}
		seenTuns[strings.ToLower(tunName)] = true

		ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(pool.Tun.AddressCIDR))
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("pool %q: invalid IPv4 tun.address_cidr %q", pool.ID, pool.Tun.AddressCIDR)
		}
		for _, prev := range seenNets {
			if prev.Contains(ipNet.IP) || ipNet.Contains(prev.IP) {
				return fmt.Errorf("pool %q: tun.address_cidr %q overlaps with %q", pool.ID, pool.Tun.AddressCIDR, prev.String())
			}
		}
		seenNets = append(seenNets, ipNet)

		gw := net.ParseIP(strings.TrimSpace(pool.Tun.GatewayIP))
		if gw == nil || gw.To4() == nil || !ipNet.Contains(gw) {
			return fmt.Errorf("pool %q: tun.gateway_ip %q must be an IPv4 address inside %s", pool.ID, pool.Tun.GatewayIP, pool.Tun.AddressCIDR)
		}
		if pool.Tun.MTU < 576 || pool.Tun.MTU > 9000 {
			return fmt.Errorf("pool %q: invalid tun.mtu %d", pool.ID, pool.Tun.MTU)
		}
		if len(pool.Tun.DNSServers) == 0 {
			return fmt.Errorf("pool %q: tun.dns_servers must contain at least one IP", pool.ID)
		}
		for _, d := range pool.Tun.DNSServers {
			if net.ParseIP(strings.TrimSpace(d)) == nil {
				return fmt.Errorf("pool %q: invalid tun.dns_servers IP %q", pool.ID, d)
			}
		}

		if len(pool.Apps) == 0 && len(pool.Services) == 0 {
			allowSystemWidePrimary := i == 0 && p.SystemWideDefault
			allowDomainOnlyExtra := i > 0 && p.HasActiveDomainRouting() && p.DomainRouting.IsPoolTargeted(pool.ID)
			if !allowSystemWidePrimary && !allowDomainOnlyExtra {
				return fmt.Errorf("pool %q: at least one app or service entry is required", pool.ID)
			}
		}
		for _, app := range pool.Apps {
			if err := validateWindowsExePath(app); err != nil {
				return fmt.Errorf("pool %q: invalid app entry %q: %w", pool.ID, app, err)
			}
			norm := strings.ToLower(filepath.Clean(strings.TrimSpace(app)))
			if owner, dup := seenApps[norm]; dup {
				return fmt.Errorf("app %q cannot belong to both pool %q and pool %q", app, owner, pool.ID)
			}
			seenApps[norm] = pool.ID
		}
		for _, svc := range pool.Services {
			if strings.TrimSpace(svc) == "" || strings.ContainsAny(svc, `/\`) {
				return fmt.Errorf("pool %q: invalid service name %q", pool.ID, svc)
			}
		}
		if len(pool.VpnServerIPs) == 0 {
			return fmt.Errorf("pool %q: vpn_server_ips must not be empty (required to lock xray.exe in WFP)", pool.ID)
		}
		for _, s := range pool.VpnServerIPs {
			parsed := net.ParseIP(strings.TrimSpace(s))
			if parsed == nil || parsed.To4() == nil {
				return fmt.Errorf("pool %q: invalid IPv4 vpn_server_ips entry %q", pool.ID, s)
			}
		}
		if pool.VpnServerPort == 0 {
			return fmt.Errorf("pool %q: vpn_server_port must be 1..65535", pool.ID)
		}
	}
	return nil
}

// TunLocalIP returns the bare IPv4 address from Tun.AddressCIDR.
func (p *PoolPolicy) TunLocalIP() (string, error) {
	if p == nil {
		return "", errors.New("nil policy")
	}
	return p.Tun.LocalIP()
}

func validateWindowsExePath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("empty path")
	}
	if len(trimmed) < 3 || trimmed[1] != ':' || (trimmed[2] != '\\' && trimmed[2] != '/') {
		return errors.New("must be an absolute drive-letter Windows path")
	}
	if !strings.EqualFold(filepath.Ext(trimmed), ".exe") {
		return errors.New("must point to an .exe file")
	}
	return nil
}
