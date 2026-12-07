//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vital/snc/core"
	"github.com/vital/snc/ipc"
	"github.com/vital/snc/transports/xray"
)

// ZapretManager supervises Flowseal's winws.exe + WinDivert64.sys strictly bound
// to the physical uplink adapter (--wf-iface) in parallel with SNC VPN pools.
type ZapretManager struct {
	mu          sync.Mutex
	pol         *core.PoolPolicy
	runtimeDir  string
	physIfIndex int
	allVpnIPs   []string

	enabled      bool
	installDir   string
	strategyID   string
	strategyName string
	customArgs   string
	lastErr      string
	domainCount  int

	cmd   *exec.Cmd
	pid   uint32
	probing bool

	probeMu     sync.Mutex
	probeCancel context.CancelFunc
	probeStatus ipc.ZapretProbeStatus
}

func NewZapretManager(pol *core.PoolPolicy, physIfIndex int, allVpnIPs []string) *ZapretManager {
	runtimeDir := ""
	if pol != nil && strings.TrimSpace(pol.XrayExePath) != "" {
		runtimeDir = filepath.Join(filepath.Dir(pol.XrayExePath), "zapret-runtime")
	} else if pol != nil && pol.Zapret != nil && strings.TrimSpace(pol.Zapret.InstallDir) != "" {
		runtimeDir = filepath.Join(filepath.Dir(pol.Zapret.InstallDir), "zapret-runtime")
	} else {
		exeSelf, _ := os.Executable()
		runtimeDir = filepath.Join(filepath.Dir(exeSelf), "zapret-runtime")
	}
	zm := &ZapretManager{
		pol:         pol,
		runtimeDir:  runtimeDir,
		physIfIndex: physIfIndex,
		allVpnIPs:   append([]string(nil), allVpnIPs...),
	}
	if pol != nil && pol.Zapret != nil {
		zm.enabled = pol.Zapret.Enabled
		zm.installDir = strings.TrimSpace(pol.Zapret.InstallDir)
		zm.strategyID = strings.TrimSpace(pol.Zapret.StrategyID)
		zm.customArgs = strings.TrimSpace(pol.Zapret.CustomArgs)
	}
	return zm
}

// UpdatePhysicalUplink updates the physical NIC index used by subsequent winws/winws2 launches.
func (z *ZapretManager) UpdatePhysicalUplink(ifIndex int) {
	if z == nil || ifIndex <= 0 {
		return
	}
	z.mu.Lock()
	z.physIfIndex = ifIndex
	z.mu.Unlock()
}

// Start launches winws.exe if DPI-Direct is enabled in policy.
func (z *ZapretManager) Start() error {
	z.mu.Lock()
	defer z.mu.Unlock()
	if !z.enabled {
		return nil
	}
	return z.startLocked(z.strategyID, z.customArgs, nil)
}

// Stop terminates winws.exe and cleanly unloads WinDivert.
func (z *ZapretManager) Stop() {
	z.CancelProbe()
	z.mu.Lock()
	defer z.mu.Unlock()
	z.stopWinwsLocked(true)
}

// SetEnabled enables or disables the DPI-Direct contour live without touching VPN pools.
func (z *ZapretManager) SetEnabled(enabled bool) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.enabled = enabled
	if !enabled {
		z.lastErr = ""
		z.stopWinwsLocked(true)
		return nil
	}
	return z.startLocked(z.strategyID, z.customArgs, nil)
}

// ApplyStrategy switches the active Flowseal strategy or custom args live (~1s).
func (z *ZapretManager) ApplyStrategy(strategyID, customArgs string) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.strategyID = strings.TrimSpace(strategyID)
	z.customArgs = strings.TrimSpace(customArgs)
	if !z.enabled {
		z.lastErr = ""
		return nil
	}
	return z.startLocked(z.strategyID, z.customArgs, nil)
}

// Status returns a live runtime snapshot for IPC / dashboard UI.
func (z *ZapretManager) Status() *ipc.ZapretRuntimeStatus {
	z.mu.Lock()
	defer z.mu.Unlock()
	running := z.isRunningLocked()
	pid := z.pid
	if !running {
		pid = 0
	}
	return &ipc.ZapretRuntimeStatus{
		Enabled:        z.enabled,
		Running:        running,
		WinwsPID:       pid,
		StrategyID:     z.strategyID,
		StrategyName:   z.strategyName,
		WinDivertState: queryWinDivertState(),
		PhysIfIndex:    z.physIfIndex,
		DomainCount:    z.domainCount,
		LastError:      z.lastErr,
	}
}

func (z *ZapretManager) ensurePhysIfIndexLocked() (int, error) {
	if z.physIfIndex > 0 {
		return z.physIfIndex, nil
	}
	up, err := xray.DetectPhysicalUplink()
	if err != nil || up == nil || up.Index <= 0 {
		return 0, fmt.Errorf("физический сетевой адаптер не найден: %v", err)
	}
	z.physIfIndex = up.Index
	return z.physIfIndex, nil
}

func (z *ZapretManager) resolveInstallDirLocked() string {
	if z.installDir != "" {
		return z.installDir
	}
	return filepath.Join(filepath.Dir(z.pol.XrayExePath), "zapret")
}

func (z *ZapretManager) startLocked(strategyID, customArgs string, overrideHostlist []string) error {
	z.stopWinwsLocked(false)

	physIdx, err := z.ensurePhysIfIndexLocked()
	if err != nil {
		z.lastErr = err.Error()
		return err
	}

	installDir := z.resolveInstallDirLocked()
	winwsExe, isV2, hasWinws := core.ResolveWinwsBinary(installDir)
	if !hasWinws {
		z.lastErr = "компонент Zapret (Flowseal) не установлен — скачайте его в настройках DPI-Direct"
		return errors.New(z.lastErr)
	}

	var preset *core.ZapretStrategyPreset
	if strings.TrimSpace(customArgs) == "" {
		presets, err := core.ParseFlowsealStrategiesDir(installDir)
		if err != nil || len(presets) == 0 {
			z.lastErr = fmt.Sprintf("не удалось загрузить стратегии Flowseal из %s: %v", installDir, err)
			return errors.New(z.lastErr)
		}
		for i := range presets {
			if strings.EqualFold(presets[i].ID, strings.TrimSpace(strategyID)) {
				preset = &presets[i]
				break
			}
		}
		if preset == nil {
			preset = &presets[0]
		}
		z.strategyID = preset.ID
		z.strategyName = preset.Name
	} else {
		z.strategyName = "Пользовательские флаги"
	}

	hostlistPath, exHostPath, exIpsetPath, targetDomains, err := z.writeScopedListsLocked(installDir, overrideHostlist)
	if err != nil {
		z.lastErr = err.Error()
		return err
	}
	domCount := len(targetDomains)
	if overrideHostlist == nil {
		z.domainCount = domCount
		hasApps := z.pol != nil && z.pol.Zapret != nil && (len(z.pol.Zapret.Apps) > 0 || (z.pol.Zapret.AppPreset != nil && z.pol.Zapret.AppPreset.Enabled && len(z.pol.Zapret.AppPreset.Rules) > 0))
		if domCount == 0 && !hasApps {
			z.lastErr = "добавьте домены или приложения в пул DPI-Direct"
			return nil
		}
	}

	enableDiscordVoice := core.HasDiscordDomains(targetDomains)
	args, needsTS, err := core.BuildIsolatedWinwsArgsWithOptions(preset, customArgs, physIdx, hostlistPath, exHostPath, exIpsetPath, core.WinwsBuildOptions{
		BinDir:             filepath.Join(installDir, "bin"),
		LuaDir:             filepath.Join(installDir, "lua"),
		EnableDiscordVoice: enableDiscordVoice,
	})
	if err != nil {
		z.lastErr = err.Error()
		return err
	}

	if needsTS {
		enableWindowsTCPTimestamps()
	}

	exeName := filepath.Base(winwsExe)
	cmd := exec.Command(winwsExe, args...)
	cmd.Dir = filepath.Join(installDir, "bin")
	if isV2 {
		cmd.Env = append(os.Environ(), "EXEDIR="+filepath.Join(installDir, "bin"))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		z.lastErr = fmt.Sprintf("запуск %s: %v", exeName, err)
		return err
	}
	z.cmd = cmd
	if cmd.Process != nil {
		z.pid = uint32(cmd.Process.Pid)
	}
	go func(c *exec.Cmd) {
		_ = c.Wait()
	}(cmd)

	// Wait briefly to confirm winws/winws2 did not exit immediately (e.g. AV block on WinDivert64.sys).
	time.Sleep(800 * time.Millisecond)
	if !z.isRunningLocked() {
		z.lastErr = fmt.Sprintf("%s завершился сразу после запуска (возможно, антивирус заблокировал WinDivert64.sys или не загрузился Lua-скрипт)", exeName)
		return errors.New(z.lastErr)
	}
	z.lastErr = ""
	log.Printf("DPI-Direct %s started (pid=%d, ifIndex=%d, v2=%v, strategy=%q, domains=%d)", exeName, z.pid, physIdx, isV2, z.strategyID, domCount)
	return nil
}

func (z *ZapretManager) writeScopedListsLocked(installDir string, overrideHostlist []string) (hostlistPath, exHostPath, exIpsetPath string, targetDomains []string, err error) {
	if err = os.MkdirAll(z.runtimeDir, 0755); err != nil {
		return "", "", "", nil, err
	}

	// 1. Target hostlist: either explicit probe hosts or user's dpi-direct domains.
	if overrideHostlist != nil {
		targetDomains = overrideHostlist
	} else if z.pol != nil && z.pol.DomainRouting != nil {
		targetDomains = z.pol.DomainRouting.CollectDomainsForTarget(core.TargetDPIDirect)
	}
	if len(targetDomains) > 0 {
		hostlistPath = filepath.Join(z.runtimeDir, "dpi-hostlist.txt")
		if err = os.WriteFile(hostlistPath, []byte(strings.Join(targetDomains, "\n")+"\n"), 0644); err != nil {
			return "", "", "", nil, err
		}
	}

	// 2. Excluded hostlist: Flowseal list-exclude.txt + SNC direct (RU whitelist) domains.
	exSeen := make(map[string]bool)
	var exDomains []string
	addEx := func(raw string) {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || strings.HasPrefix(s, "#") || exSeen[s] {
			return
		}
		// Do not exclude hosts that the user explicitly targeted into dpi-direct or current probe!
		for _, td := range targetDomains {
			if strings.EqualFold(td, s) {
				return
			}
		}
		exSeen[s] = true
		exDomains = append(exDomains, s)
	}
	if rawEx, rErr := os.ReadFile(filepath.Join(installDir, "lists", "list-exclude.txt")); rErr == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(rawEx), "\r\n", "\n"), "\n") {
			addEx(line)
		}
	}
	if z.pol != nil && z.pol.DomainRouting != nil {
		for _, d := range z.pol.DomainRouting.CollectDomainsForTarget("direct") {
			addEx(d)
		}
	}
	sort.Strings(exDomains)
	if len(exDomains) > 0 {
		exHostPath = filepath.Join(z.runtimeDir, "dpi-exclude-hostlist.txt")
		if err = os.WriteFile(exHostPath, []byte(strings.Join(exDomains, "\n")+"\n"), 0644); err != nil {
			return "", "", "", nil, err
		}
	}

	// 3. Excluded IPSet: private ranges + SNC Wintun subnets + local DNS + all VPN server IPs.
	ipLines := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"10.240.0.0/16",
		"77.88.8.8/32",
	}
	seenIP := make(map[string]bool)
	for _, vip := range z.allVpnIPs {
		t := strings.TrimSpace(vip)
		if t != "" && !seenIP[t] {
			seenIP[t] = true
			ipLines = append(ipLines, t+"/32")
		}
	}
	if z.pol != nil {
		for _, pool := range z.pol.AllVpnPools() {
			for _, vip := range pool.VpnServerIPs {
				t := strings.TrimSpace(vip)
				if t != "" && !seenIP[t] {
					seenIP[t] = true
					ipLines = append(ipLines, t+"/32")
				}
			}
		}
	}
	exIpsetPath = filepath.Join(z.runtimeDir, "dpi-exclude-ipset.txt")
	if err = os.WriteFile(exIpsetPath, []byte(strings.Join(ipLines, "\n")+"\n"), 0644); err != nil {
		return "", "", "", nil, err
	}
	return hostlistPath, exHostPath, exIpsetPath, targetDomains, nil
}

func (z *ZapretManager) isRunningLocked() bool {
	if z.cmd == nil || z.cmd.Process == nil {
		return false
	}
	if z.cmd.ProcessState != nil && z.cmd.ProcessState.Exited() {
		return false
	}
	return true
}

func (z *ZapretManager) stopWinwsLocked(unloadDriver bool) {
	if z.cmd != nil && z.cmd.Process != nil {
		_ = z.cmd.Process.Kill()
	}
	z.cmd = nil
	z.pid = 0
	// Ensure no stale winws.exe / winws2.exe child remains holding WinDivert handle.
	runHiddenQuick("taskkill.exe", "/F", "/IM", "winws.exe")
	runHiddenQuick("taskkill.exe", "/F", "/IM", "winws2.exe")
	if unloadDriver {
		time.Sleep(250 * time.Millisecond)
		runHiddenQuick("sc.exe", "stop", "WinDivert")
		time.Sleep(400 * time.Millisecond)
		runHiddenQuick("sc.exe", "delete", "WinDivert")
	}
}

func enableWindowsTCPTimestamps() {
	runHiddenQuick("netsh.exe", "interface", "tcp", "set", "global", "timestamps=enabled")
}

func queryWinDivertState() string {
	out := runHiddenQuick("sc.exe", "query", "WinDivert")
	upper := strings.ToUpper(out)
	switch {
	case strings.Contains(upper, "RUNNING"):
		return "RUNNING"
	case strings.Contains(upper, "STOPPED"):
		return "STOPPED"
	case strings.Contains(upper, "1060"):
		return "Absent"
	default:
		return "Absent"
	}
}

func runHiddenQuick(exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	out, _ := cmd.CombinedOutput()
	return string(out)
}
