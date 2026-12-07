//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vital/snc/core"
)

const DefaultClientDir = `C:\ProgramData\SNC-Client`

// ServerProfile stores ONLY redacted display metadata plus a LocalMachine DPAPI-encrypted blob.
// Plaintext VPN URIs, UUIDs, passwords, and private keys are NEVER written to disk.
type ServerProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Protocol        string `json:"protocol"`
	Transport       string `json:"transport"`
	Security        string `json:"security"`
	Engine          string `json:"engine"` // "xray" | "singbox"
	RedactedSummary string `json:"redacted_summary"`
	Port            uint16 `json:"port"`
	AddressHash     string `json:"address_hash"`
	SubscriptionID  string `json:"subscription_id,omitempty"`
	LatencyMs       int    `json:"latency_ms"` // -1 untested/error, >=0 ms
	SecretDPAPI     string `json:"secret_dpapi"`
	AddedAt         string `json:"added_at"`
}

// SubscriptionItem tracks a subscription URL without leaking raw keys in logs.
type SubscriptionItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URLRedacted string `json:"url_redacted"`
	URLDPAPI  string `json:"url_dpapi"`
	Count     int    `json:"count"`
	UpdatedAt string `json:"updated_at"`
}

// PoolSpecState stores user-managed pool settings in the client vault.
type PoolSpecState struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"display_name"`
	Color       string   `json:"color"` // cyan | violet | emerald | amber
	StrictVPN   bool     `json:"strict_vpn,omitempty"`
	TunName     string   `json:"tun_name"`
	AddressCIDR string   `json:"address_cidr"`
	GatewayIP   string   `json:"gateway_ip"`
	Metric      int      `json:"metric"`
	ServerID    string   `json:"server_id"`
	Apps        []string `json:"apps"`
	Services    []string `json:"services,omitempty"`
}

// VaultData is persisted at C:\ProgramData\SNC-Client\vault.json without plaintext secrets.
type VaultData struct {
	UIMode                     string                    `json:"ui_mode,omitempty"`      // "auto" | "expert"
	VPNEnabled                 *bool                     `json:"vpn_enabled,omitempty"`  // nil => true
	SystemWideStrictKillSwitch bool                      `json:"system_wide_strict_kill_switch,omitempty"`
	Servers                    []ServerProfile           `json:"servers"`
	Subscriptions         []SubscriptionItem        `json:"subscriptions"`
	Pools                 []PoolSpecState           `json:"pools"`
	DirectApps            []string                  `json:"direct_apps"`
	DomainRouting         *core.DomainRoutingConfig `json:"domain_routing,omitempty"`
	Zapret                *core.ZapretPolicyConfig  `json:"zapret,omitempty"`
	SystemWideDefault     *bool                     `json:"system_wide_default,omitempty"`
	WhitelistAppsEnabled  *bool                     `json:"whitelist_apps_enabled,omitempty"`
	WhitelistAppsExcluded []string                  `json:"whitelist_apps_excluded,omitempty"`
	WhitelistAppsCustom   []string                  `json:"whitelist_apps_custom,omitempty"`
	PendingApply          bool                      `json:"pending_apply"`
}

// EffectiveUIMode returns "expert" when explicitly selected, otherwise "auto".
func (d VaultData) EffectiveUIMode() string {
	if strings.EqualFold(strings.TrimSpace(d.UIMode), "expert") {
		return "expert"
	}
	return "auto"
}

// IsVPNEnabled reports whether VPN pools are enabled (default: true).
func (d VaultData) IsVPNEnabled() bool {
	if d.VPNEnabled == nil {
		return true
	}
	return *d.VPNEnabled
}

// IsSystemWide reports whether all Windows traffic defaults into pool1 on startup (default: true).
func (d VaultData) IsSystemWide() bool {
	if d.SystemWideDefault == nil {
		return true
	}
	return *d.SystemWideDefault
}

// EnsureZapretConfig returns a non-nil DPI-Direct Zapret config with safe defaults (no built-in domain presets).
func (d *VaultData) EnsureZapretConfig() *core.ZapretPolicyConfig {
	if d.Zapret == nil {
		d.Zapret = &core.ZapretPolicyConfig{
			Enabled:         false,
			CheckFreeze16KB: true,
			AutoApplyBest:   false,
			Apps:            []string{},
			ProbeTestURLs:   []string{},
		}
	}
	if d.Zapret.Apps == nil {
		d.Zapret.Apps = []string{}
	}
	if d.Zapret.ProbeTestURLs == nil {
		d.Zapret.ProbeTestURLs = []string{}
	}
	return d.Zapret
}

// IsWhitelistAppsEnabled reports whether the built-in Russian desktop apps preset is active (default: true).
func (d VaultData) IsWhitelistAppsEnabled() bool {
	if d.WhitelistAppsEnabled == nil {
		return true
	}
	return *d.WhitelistAppsEnabled
}

// ManualServerInput describes fields submitted from the futuristic manual server creator UI.
type ManualServerInput struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Credential    string `json:"credential"` // UUID, password, or WG private key
	Username      string `json:"username"`
	Method        string `json:"method"`
	Transport     string `json:"transport"`
	Security      string `json:"security"`
	SNI           string `json:"sni"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	Mode          string `json:"mode"`
	Fingerprint   string `json:"fingerprint"`
	ALPN          string `json:"alpn"`
	Flow          string `json:"flow"`
	PublicKey     string `json:"public_key"` // Reality pbk or WireGuard peer public key
	ShortID       string `json:"short_id"`
	PresharedKey  string `json:"preshared_key"`
	WGAddress     string `json:"wg_address"`
	WGAllowedIPs  string `json:"wg_allowed_ips"`
	WGMTU         int    `json:"wg_mtu"`
	ObfsType      string `json:"obfs_type"`
	ObfsPassword  string `json:"obfs_password"`
	UpMbps        int    `json:"up_mbps"`
	DownMbps      int    `json:"down_mbps"`
	AllowInsecure bool   `json:"allow_insecure"`
	RawConf       string `json:"raw_conf"` // Optional raw WireGuard/AmneziaWG .conf override
	// AmneziaWG 1.0/2.0 params
	Jc    int    `json:"jc"`
	Jmin  int    `json:"jmin"`
	Jmax  int    `json:"jmax"`
	S1    int    `json:"s1"`
	S2    int    `json:"s2"`
	H1    string `json:"h1"`
	H2    string `json:"h2"`
	H3    string `json:"h3"`
	H4    string `json:"h4"`
	I1    string `json:"i1"`
}

// ImportResult summarizes a clipboard/text/file/subscription import.
type ImportResult struct {
	Added        int    `json:"added"`
	Updated      int    `json:"updated"`
	LastServerID string `json:"last_server_id,omitempty"`
	Message      string `json:"message"`
}

type VaultStore struct {
	mu      sync.Mutex
	dir     string
	path    string
	data    VaultData
	logHook func(string)
}

func NewVaultStore(dataDir string, logHook func(string)) (*VaultStore, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultClientDir
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, err
	}
	v := &VaultStore{
		dir:     dataDir,
		path:    filepath.Join(dataDir, "vault.json"),
		logHook: logHook,
	}
	if err := v.loadOrInitLocked(); err != nil {
		return nil, err
	}
	return v, nil
}

func defaultInitialVault() VaultData {
	sysWide := true
	wlApps := true
	return VaultData{
		Pools:                 []PoolSpecState{},
		DirectApps:            []string{},
		DomainRouting:         core.DefaultDomainRouting(),
		SystemWideDefault:     &sysWide,
		WhitelistAppsEnabled:  &wlApps,
		WhitelistAppsExcluded: []string{},
		WhitelistAppsCustom:   []string{},
	}
}

func (v *VaultStore) loadOrInitLocked() error {
	raw, err := os.ReadFile(v.path)
	if err != nil {
		v.data = defaultInitialVault()
		return v.saveLocked()
	}
	var d VaultData
	if json.Unmarshal(raw, &d) != nil {
		v.data = defaultInitialVault()
		return v.saveLocked()
	}
	if d.Pools == nil {
		d.Pools = []PoolSpecState{}
	}
	if d.DirectApps == nil {
		d.DirectApps = []string{}
	}
	if d.DomainRouting == nil {
		d.DomainRouting = core.DefaultDomainRouting()
		v.data = d
		v.data.DomainRouting.NormalizeDefaults()
		return v.saveLocked()
	}
	prevGroupsLen := len(d.DomainRouting.Groups)
	d.DomainRouting.EnsureBuiltInGroups()
	d.DomainRouting.NormalizeDefaults()
	v.data = d
	if len(d.DomainRouting.Groups) != prevGroupsLen {
		return v.saveLocked()
	}
	return nil
}

func (v *VaultStore) saveLocked() error {
	b, err := json.MarshalIndent(v.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, v.path)
}

func (v *VaultStore) Snapshot() VaultData {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, _ := json.Marshal(v.data)
	var cp VaultData
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (v *VaultStore) ImportText(raw, subID string) (ImportResult, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ImportResult{}, errors.New("вставленный текст пуст")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "https://") || strings.HasPrefix(strings.ToLower(trimmed), "http://") {
		if !strings.Contains(trimmed, "\n") && !strings.Contains(trimmed, "@") {
			return v.ImportSubscriptionURL(trimmed)
		}
	}
	parsedList, err := core.ParseMultiImport(trimmed)
	if err != nil {
		return ImportResult{}, fmt.Errorf("не удалось распознать VPN-ключ: %w", err)
	}
	return v.upsertServers(parsedList, subID)
}

func (v *VaultStore) ImportSubscriptionURL(rawURL string) (ImportResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ImportResult{}, errors.New("укажите корректную HTTPS/HTTP ссылку подписки")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ImportResult{}, err
	}
	req.Header.Set("User-Agent", "Z-Open/"+AppVersion)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return ImportResult{}, fmt.Errorf("ошибка загрузки подписки: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return ImportResult{}, err
	}
	if resp.StatusCode >= 400 {
		return ImportResult{}, fmt.Errorf("сервер подписки вернул HTTP %d", resp.StatusCode)
	}
	items, err := core.ParseMultiImport(string(body))
	if err != nil {
		return ImportResult{}, fmt.Errorf("подписка загружена, но ключи не распознаны: %w", err)
	}
	urlBlob, err := core.ProtectLocalMachine([]byte(u.String()))
	if err != nil {
		return ImportResult{}, err
	}
	subID := shortDigest("sub|" + u.String())
	subName := u.Hostname()
	if cd := resp.Header.Get("Profile-Title"); cd != "" {
		subName = strings.TrimSpace(cd)
	}
	res, err := v.upsertServers(items, subID)
	if err != nil {
		return res, err
	}
	v.mu.Lock()
	found := false
	for i := range v.data.Subscriptions {
		if v.data.Subscriptions[i].ID == subID {
			v.data.Subscriptions[i].Count = len(items)
			v.data.Subscriptions[i].UpdatedAt = time.Now().Format(time.RFC3339)
			v.data.Subscriptions[i].URLDPAPI = base64.StdEncoding.EncodeToString(urlBlob)
			found = true
			break
		}
	}
	if !found {
		v.data.Subscriptions = append(v.data.Subscriptions, SubscriptionItem{
			ID:          subID,
			Name:        subName,
			URLRedacted: u.Scheme + "://[redacted]",
			URLDPAPI:    base64.StdEncoding.EncodeToString(urlBlob),
			Count:       len(items),
			UpdatedAt:   time.Now().Format(time.RFC3339),
		})
	}
	_ = v.saveLocked()
	v.mu.Unlock()
	if v.logHook != nil {
		v.logHook(fmt.Sprintf("Подписка «%s» обновлена: %d серверов", subName, len(items)))
	}
	return res, nil
}

func (v *VaultStore) RefreshSubscription(subID string) (ImportResult, error) {
	v.mu.Lock()
	var enc string
	for _, s := range v.data.Subscriptions {
		if s.ID == subID {
			enc = s.URLDPAPI
			break
		}
	}
	v.mu.Unlock()
	if enc == "" {
		return ImportResult{}, errors.New("подписка не найдена")
	}
	cipher, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ImportResult{}, err
	}
	plain, err := core.UnprotectLocalMachine(cipher)
	if err != nil {
		return ImportResult{}, err
	}
	return v.ImportSubscriptionURL(string(plain))
}

func (v *VaultStore) upsertServers(items []core.ImportedServer, subID string) (ImportResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	res := ImportResult{}
	for _, it := range items {
		rawBytes := []byte(it.Raw)
		blob, err := core.ProtectLocalMachine(rawBytes)
		clear(rawBytes)
		if err != nil {
			return res, fmt.Errorf("DPAPI защита ключа: %w", err)
		}
		id := shortDigest(it.Raw)
		displayName := strings.TrimSpace(it.Config.Remark)
		if displayName == "" {
			displayName = strings.ToUpper(it.Config.Protocol) + " :" + strconv.Itoa(int(it.Config.Port))
		}
		prof := ServerProfile{
			ID:              id,
			Name:            sanitizeName(displayName),
			Protocol:        it.Config.Protocol,
			Transport:       it.Config.Transport,
			Security:        it.Config.Security,
			Engine:          core.EngineForProtocol(it.Config),
			RedactedSummary: it.Config.RedactedString(),
			Port:            it.Config.Port,
			AddressHash:     shortDigest(it.Config.Address),
			SubscriptionID:  subID,
			LatencyMs:       -1,
			SecretDPAPI:     base64.StdEncoding.EncodeToString(blob),
			AddedAt:         time.Now().Format(time.RFC3339),
		}
		replaced := false
		for i := range v.data.Servers {
			if v.data.Servers[i].ID == id {
				prof.LatencyMs = v.data.Servers[i].LatencyMs
				v.data.Servers[i] = prof
				res.Updated++
				replaced = true
				break
			}
		}
		if !replaced {
			v.data.Servers = append(v.data.Servers, prof)
			res.Added++
		}
		if res.LastServerID == "" {
			res.LastServerID = prof.ID
		}
		// Automatically attach first imported server to pool1 if pool1 has no server yet.
		if len(v.data.Pools) > 0 && v.data.Pools[0].ServerID == "" {
			v.data.Pools[0].ServerID = prof.ID
			v.data.PendingApply = true
		}
	}
	if err := v.saveLocked(); err != nil {
		return res, err
	}
	res.Message = fmt.Sprintf("Импортировано: +%d новых, обновлено %d", res.Added, res.Updated)
	if v.logHook != nil {
		v.logHook(res.Message)
	}
	return res, nil
}

func (v *VaultStore) UnprotectServerRaw(serverID string) ([]byte, *core.VPNOutboundConfig, error) {
	v.mu.Lock()
	var enc string
	for _, s := range v.data.Servers {
		if s.ID == serverID {
			enc = s.SecretDPAPI
			break
		}
	}
	v.mu.Unlock()
	if enc == "" {
		return nil, nil, fmt.Errorf("сервер %q не выбран или удалён", serverID)
	}
	cipher, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, nil, err
	}
	plain, err := core.UnprotectLocalMachine(cipher)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := core.ParseVPNURI(string(plain))
	if err != nil {
		clear(plain)
		return nil, nil, err
	}
	return plain, cfg, nil
}

func (v *VaultStore) DeleteServer(serverID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	filtered := v.data.Servers[:0]
	for _, s := range v.data.Servers {
		if s.ID != serverID {
			filtered = append(filtered, s)
		}
	}
	v.data.Servers = filtered
	for i := range v.data.Pools {
		if v.data.Pools[i].ServerID == serverID {
			v.data.Pools[i].ServerID = ""
			v.data.PendingApply = true
		}
	}
	return v.saveLocked()
}

func (v *VaultStore) PingServer(serverID string) (int, error) {
	plain, cfg, err := v.UnprotectServerRaw(serverID)
	if err != nil {
		return -1, err
	}
	clear(plain)
	addr := net.JoinHostPort(cfg.Address, strconv.Itoa(int(cfg.Port)))
	start := time.Now()
	c, dErr := net.DialTimeout("tcp", addr, 3*time.Second)
	ms := int(time.Since(start).Milliseconds())
	if dErr != nil {
		ms = -1
	} else {
		_ = c.Close()
		if ms == 0 {
			ms = 1
		}
	}
	v.mu.Lock()
	for i := range v.data.Servers {
		if v.data.Servers[i].ID == serverID {
			v.data.Servers[i].LatencyMs = ms
			break
		}
	}
	_ = v.saveLocked()
	v.mu.Unlock()
	return ms, dErr
}

// BuildManualURI builds a canonical URI or WireGuard/AmneziaWG .conf from ManualServerInput.
func BuildManualURI(in ManualServerInput) (string, error) {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if strings.TrimSpace(in.RawConf) != "" && (proto == "wireguard" || proto == "amneziawg") {
		if _, err := core.ParseWireGuardConf(in.RawConf); err != nil {
			return "", err
		}
		return strings.TrimSpace(in.RawConf), nil
	}
	host := strings.TrimSpace(in.Address)
	if host == "" {
		return "", errors.New("укажите адрес сервера")
	}
	if in.Port < 1 || in.Port > 65535 {
		return "", errors.New("порт должен быть от 1 до 65535")
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(in.Port))
	remark := strings.TrimSpace(in.Name)
	q := url.Values{}

	switch proto {
	case "vless":
		u := url.URL{Scheme: "vless", User: url.User(strings.TrimSpace(in.Credential)), Host: hostPort, Fragment: remark}
		if in.Transport != "" {
			q.Set("type", in.Transport)
		} else {
			q.Set("type", "tcp")
		}
		if in.Security != "" {
			q.Set("security", in.Security)
		} else {
			q.Set("security", "tls")
		}
		if in.SNI != "" {
			q.Set("sni", in.SNI)
		}
		if in.Host != "" {
			q.Set("host", in.Host)
		}
		if in.Path != "" {
			q.Set("path", in.Path)
		}
		if in.Mode != "" {
			q.Set("mode", in.Mode)
		}
		if in.Fingerprint != "" {
			q.Set("fp", in.Fingerprint)
		}
		if in.ALPN != "" {
			q.Set("alpn", in.ALPN)
		}
		if in.Flow != "" {
			q.Set("flow", in.Flow)
		}
		if in.PublicKey != "" {
			q.Set("pbk", in.PublicKey)
		}
		if in.ShortID != "" {
			q.Set("sid", in.ShortID)
		}
		if in.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	case "vmess":
		obj := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": in.Port,
			"id": strings.TrimSpace(in.Credential), "aid": 0, "scy": firstStr(in.Method, "auto"),
			"net": firstStr(in.Transport, "tcp"), "path": in.Path, "host": in.Host,
			"tls": func() string {
				if in.Security == "tls" {
					return "tls"
				}
				return ""
			}(),
			"sni": in.SNI,
		}
		b, _ := json.Marshal(obj)
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
	case "trojan":
		u := url.URL{Scheme: "trojan", User: url.User(strings.TrimSpace(in.Credential)), Host: hostPort, Fragment: remark}
		q.Set("type", firstStr(in.Transport, "tcp"))
		q.Set("security", firstStr(in.Security, "tls"))
		if in.SNI != "" {
			q.Set("sni", in.SNI)
		}
		if in.Path != "" {
			q.Set("path", in.Path)
		}
		if in.Host != "" {
			q.Set("host", in.Host)
		}
		if in.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	case "shadowsocks", "ss":
		cred := base64.StdEncoding.EncodeToString([]byte(firstStr(in.Method, "aes-256-gcm") + ":" + strings.TrimSpace(in.Credential)))
		u := url.URL{Scheme: "ss", User: url.User(cred), Host: hostPort, Fragment: remark}
		return u.String(), nil
	case "hysteria2", "hy2":
		u := url.URL{Scheme: "hy2", User: url.User(strings.TrimSpace(in.Credential)), Host: hostPort, Fragment: remark}
		if in.SNI != "" {
			q.Set("sni", in.SNI)
		}
		if in.ALPN != "" {
			q.Set("alpn", in.ALPN)
		}
		if in.ObfsType != "" {
			q.Set("obfs", in.ObfsType)
		}
		if in.ObfsPassword != "" {
			q.Set("obfs-password", in.ObfsPassword)
		}
		if in.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(in.UpMbps))
		}
		if in.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(in.DownMbps))
		}
		if in.AllowInsecure {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	case "tuic":
		u := url.URL{Scheme: "tuic", User: url.UserPassword(strings.TrimSpace(in.Username), strings.TrimSpace(in.Credential)), Host: hostPort, Fragment: remark}
		if in.SNI != "" {
			q.Set("sni", in.SNI)
		}
		q.Set("congestion_control", firstStr(in.Mode, "bbr"))
		q.Set("udp_relay_mode", "native")
		if in.AllowInsecure {
			q.Set("allow_insecure", "1")
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	case "wireguard", "amneziawg":
		scheme := "wg"
		if proto == "amneziawg" {
			scheme = "awg"
		}
		u := url.URL{Scheme: scheme, Host: hostPort, Fragment: remark}
		q.Set("private_key", strings.TrimSpace(in.Credential))
		q.Set("public_key", strings.TrimSpace(in.PublicKey))
		if in.PresharedKey != "" {
			q.Set("pre_shared_key", strings.TrimSpace(in.PresharedKey))
		}
		q.Set("address", firstStr(in.WGAddress, "10.0.0.2/32"))
		q.Set("allowed_ips", firstStr(in.WGAllowedIPs, "0.0.0.0/0"))
		if in.WGMTU > 0 {
			q.Set("mtu", strconv.Itoa(in.WGMTU))
		}
		if proto == "amneziawg" {
			if in.Jc > 0 {
				q.Set("Jc", strconv.Itoa(in.Jc))
			}
			if in.Jmin > 0 {
				q.Set("Jmin", strconv.Itoa(in.Jmin))
			}
			if in.Jmax > 0 {
				q.Set("Jmax", strconv.Itoa(in.Jmax))
			}
			if in.S1 > 0 {
				q.Set("S1", strconv.Itoa(in.S1))
			}
			if in.S2 > 0 {
				q.Set("S2", strconv.Itoa(in.S2))
			}
			if in.H1 != "" {
				q.Set("H1", in.H1)
			}
			if in.H2 != "" {
				q.Set("H2", in.H2)
			}
			if in.H3 != "" {
				q.Set("H3", in.H3)
			}
			if in.H4 != "" {
				q.Set("H4", in.H4)
			}
			if in.I1 != "" {
				q.Set("I1", in.I1)
			}
		}
		u.RawQuery = q.Encode()
		return u.String(), nil
	case "socks", "socks5":
		u := url.URL{Scheme: "socks5", Host: hostPort, Fragment: remark}
		if in.Username != "" || in.Credential != "" {
			u.User = url.UserPassword(in.Username, in.Credential)
		}
		return u.String(), nil
	case "http", "https":
		sch := "http"
		if in.Security == "tls" || proto == "https" {
			sch = "https"
		}
		u := url.URL{Scheme: sch, Host: hostPort, Fragment: remark}
		if in.Username != "" || in.Credential != "" {
			u.User = url.UserPassword(in.Username, in.Credential)
		}
		return u.String(), nil
	default:
		return "", fmt.Errorf("неподдерживаемый протокол %q", in.Protocol)
	}
}

func firstStr(vals ...string) string {
	for _, s := range vals {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func shortDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

var ipv4SanitizeRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func sanitizeName(name string) string {
	return ipv4SanitizeRe.ReplaceAllString(name, "Node")
}
