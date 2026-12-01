//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
)

func loadPolicyFile(path string) (*core.PoolPolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var pol core.PoolPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := pol.Validate(); err != nil {
		return nil, err
	}
	return &pol, nil
}

func savePolicyAtomic(path string, pol *core.PoolPolicy) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// assignAppToPool moves or adds exePath cleanly into targetPoolID ("pool1", "pool2", ..., or "direct").
func assignAppToPool(pol *core.PoolPolicy, targetPoolID string, exePath string) error {
	if pol == nil {
		return fmt.Errorf("nil policy")
	}
	cleaned := filepath.Clean(strings.TrimSpace(exePath))
	if !strings.EqualFold(filepath.Ext(cleaned), ".exe") {
		return fmt.Errorf("выбранный файл должен быть .exe")
	}
	norm := strings.ToLower(cleaned)

	// Remove from existing pool lists first so one binary never sits in two pools.
	pol.Pool1Apps = removePathFold(pol.Pool1Apps, norm)
	pol.Pool2Apps = removePathFold(pol.Pool2Apps, norm)
	for i := range pol.ExtraPools {
		pol.ExtraPools[i].Apps = removePathFold(pol.ExtraPools[i].Apps, norm)
	}

	target := strings.ToLower(strings.TrimSpace(targetPoolID))
	switch target {
	case "", "pool1":
		pol.Pool1Apps = append(pol.Pool1Apps, cleaned)
	case "direct":
		pol.Pool2Apps = append(pol.Pool2Apps, cleaned)
	default:
		found := false
		for i := range pol.ExtraPools {
			if strings.EqualFold(pol.ExtraPools[i].ID, target) {
				pol.ExtraPools[i].Apps = append(pol.ExtraPools[i].Apps, cleaned)
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("неизвестный пул %q", targetPoolID)
		}
	}
	return pol.Validate()
}

// addExtraPoolSpec allocates the next isolated Wintun pool (up to core.MaxVpnPools) with initialAppExe.
func addExtraPoolSpec(pol *core.PoolPolicy, initialAppExe string) (core.VpnPoolSpec, error) {
	if pol == nil {
		return core.VpnPoolSpec{}, fmt.Errorf("nil policy")
	}
	nextIdx := 1 + len(pol.ExtraPools)
	if nextIdx >= core.MaxVpnPools {
		return core.VpnPoolSpec{}, fmt.Errorf("достигнут максимум (%d) одновременных VPN-пулов", core.MaxVpnPools)
	}
	cleaned := filepath.Clean(strings.TrimSpace(initialAppExe))
	if !strings.EqualFold(filepath.Ext(cleaned), ".exe") {
		return core.VpnPoolSpec{}, fmt.Errorf("для нового пула выберите .exe файл")
	}
	norm := strings.ToLower(cleaned)
	pol.Pool1Apps = removePathFold(pol.Pool1Apps, norm)
	pol.Pool2Apps = removePathFold(pol.Pool2Apps, norm)
	for i := range pol.ExtraPools {
		pol.ExtraPools[i].Apps = removePathFold(pol.ExtraPools[i].Apps, norm)
	}

	num := nextIdx + 1
	spec := core.VpnPoolSpec{
		ID: fmt.Sprintf("pool%d", num),
		Tun: core.TunConfig{
			Name:        fmt.Sprintf("SNC-Pool%d-TUN", num),
			AddressCIDR: fmt.Sprintf("10.240.%d.2/24", nextIdx),
			GatewayIP:   fmt.Sprintf("10.240.%d.1", nextIdx),
			DNSServers:  []string{"1.1.1.1", "8.8.8.8"},
			MTU:         1500,
			Metric:      500 + 10*nextIdx,
		},
		Apps: []string{cleaned},
	}
	pol.ExtraPools = append(pol.ExtraPools, spec)
	if err := pol.Validate(); err != nil {
		pol.ExtraPools = pol.ExtraPools[:len(pol.ExtraPools)-1]
		return core.VpnPoolSpec{}, err
	}
	return spec, nil
}

func removePathFold(items []string, normTarget string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if strings.ToLower(filepath.Clean(strings.TrimSpace(item))) != normTarget {
			out = append(out, item)
		}
	}
	return out
}

func formatStatusReport(resp *ipc.ControlResponse, pol *core.PoolPolicy, policyPath string, lastMsg string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Политика: %s\r\n", policyPath))
	if lastMsg != "" {
		b.WriteString(fmt.Sprintf("Событие: %s\r\n", lastMsg))
	}
	b.WriteString("------------------------------------------------------------\r\n")

	if resp == nil {
		b.WriteString("Служба SNCNetworkController (Named Pipe): нет ответа / не запущена\r\n")
	} else {
		if !resp.OK && resp.Error != "" {
			b.WriteString(fmt.Sprintf("Ошибка контроллера: %s\r\n", resp.Error))
		}
		if resp.WFP != nil {
			b.WriteString(fmt.Sprintf("Ядро WFP: provider=%v sublayer=%v | BOOTTIME=%d PERSISTENT=%d TUNNEL=%d (всего=%d)\r\n",
				resp.WFP.ProviderPresent, resp.WFP.SubLayerPresent,
				resp.WFP.BootTimeFilters, resp.WFP.PersistentFilters,
				resp.WFP.TunnelFilters, resp.WFP.TotalSNCFilters))
		}
		b.WriteString("\r\nАктивные VPN-пулы:\r\n")
		for _, p := range resp.Pools {
			state := "DOWN (Fail-Closed)"
			if p.Paused {
				state = "PAUSED (Fail-Closed)"
			} else if p.Up {
				state = "UP"
			}
			b.WriteString(fmt.Sprintf("  [%s] %s | TUN=%s (if=%d) | IP=%s | xrayPID=%d | TX=%d B / RX=%d B\r\n",
				p.ID, state, p.TunName, p.IfIndex, p.LocalIP, p.XrayPID, p.TxBytes, p.RxBytes))
		}
	}

	if pol != nil {
		b.WriteString("\r\nНазначения приложений (Policy):\r\n")
		for _, pool := range pol.AllVpnPools() {
			b.WriteString(fmt.Sprintf("  %s (%s):\r\n", pool.ID, pool.Tun.Name))
			for _, app := range pool.Apps {
				b.WriteString(fmt.Sprintf("    - %s\r\n", app))
			}
			for _, svcName := range pool.Services {
				b.WriteString(fmt.Sprintf("    - [Service] %s\r\n", svcName))
			}
		}
		b.WriteString("  DIRECT (Pool2 Explicit):\r\n")
		for _, app := range pol.Pool2Apps {
			b.WriteString(fmt.Sprintf("    - %s\r\n", app))
		}
	}
	return b.String()
}
