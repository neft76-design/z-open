//go:build windows

package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/vital/snc/core"
	"github.com/vital/snc/drivers/wfp"
	"github.com/vital/snc/ipc"
	"github.com/vital/snc/transports/xray"
	wailsrt "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const sncServiceName = "SNCNetworkController"

var (
	clipUser32           = windows.NewLazySystemDLL("user32.dll")
	clipKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	shell32Dll           = windows.NewLazySystemDLL("shell32.dll")
	procOpenClipboard    = clipUser32.NewProc("OpenClipboard")
	procCloseClipboard   = clipUser32.NewProc("CloseClipboard")
	procGetClipboardData = clipUser32.NewProc("GetClipboardData")
	procGlobalLock       = clipKernel32.NewProc("GlobalLock")
	procGlobalUnlock     = clipKernel32.NewProc("GlobalUnlock")
	procGlobalSize       = clipKernel32.NewProc("GlobalSize")
	procRtlMoveMemory    = clipKernel32.NewProc("RtlMoveMemory")
	procShellExecuteW    = shell32Dll.NewProc("ShellExecuteW")
)

type EngineHealth struct {
	XrayPresent     bool `json:"xray_present"`
	SingBoxPresent  bool `json:"singbox_present"`
	ServicePresent  bool `json:"service_present"`
	WintunPresent   bool `json:"wintun_present"`
	EnvGuardPresent bool `json:"env_guard_present"`
	ZapretPresent   bool `json:"zapret_present"`
}

type PoolView struct {
	PoolSpecState
	ServerName     string `json:"server_name"`
	ServerProtocol string `json:"server_protocol"`
	ServerEngine   string `json:"server_engine"`
	Up             bool   `json:"up"`
	Paused         bool   `json:"paused"`
	IfIndex        int    `json:"if_index"`
	XrayPID        uint32 `json:"xray_pid"`
	TxBytes        uint64 `json:"tx_bytes"`
	RxBytes        uint64 `json:"rx_bytes"`
	Reachable      bool   `json:"reachable"`
	Degraded       bool   `json:"degraded"`
	LatencyMs      int    `json:"latency_ms"`
	HealthError    string `json:"health_error,omitempty"`
	LastCheckedAt  string `json:"last_checked_at,omitempty"`
}

type KillSwitchState struct {
	Mode           string   `json:"mode"` // off | armed | triggered | degraded
	Scope          string   `json:"scope"`                     // none | strict_global | pool_fail_closed
	Active         bool     `json:"active"`
	Triggered      bool     `json:"triggered"`
	Reason         string   `json:"reason,omitempty"`
	BlockedPools   []string `json:"blocked_pools,omitempty"`
	BootFilters    int      `json:"boot_filters"`
	PersistFilters int      `json:"persist_filters"`
	TunnelFilters  int      `json:"tunnel_filters"`
}

type UplinkSummary struct {
	Online  bool   `json:"online"`
	Name    string `json:"name,omitempty"`
	IfIndex int    `json:"if_index,omitempty"`
}

type DashboardState struct {
	UIMode                     string                    `json:"ui_mode"`
	VPNEnabled                 bool                      `json:"vpn_enabled"`
	DPIDirectOnlyActive        bool                      `json:"dpi_direct_only_active"`
	Elevated                   bool                      `json:"elevated"`
	ServiceExists              bool                      `json:"service_exists"`
	ServiceRunning             bool                      `json:"service_running"`
	PendingApply               bool                      `json:"pending_apply"`
	SystemWideDefault          bool                      `json:"system_wide_default"`
	SystemWideStrictKillSwitch bool                      `json:"system_wide_strict_kill_switch"`
	WhitelistTarget            string                    `json:"whitelist_target"`
	WhitelistAppsEnabled       bool                      `json:"whitelist_apps_enabled"`
	WhitelistApps              []WhitelistAppView        `json:"whitelist_apps"`
	StaleShieldApps            []string                  `json:"stale_shield_apps,omitempty"`
	KillSwitch                 KillSwitchState           `json:"kill_switch"`
	NetworkUplink              UplinkSummary             `json:"network_uplink"`
	NetworkHealth              *ipc.NetworkHealthStatus  `json:"network_health,omitempty"`
	WFP                        *wfp.BarrierStatus        `json:"wfp"`
	Engines                    EngineHealth              `json:"engines"`
	Pools                      []PoolView                `json:"pools"`
	DirectApps                 []string                  `json:"direct_apps"`
	DomainRouting              *core.DomainRoutingConfig `json:"domain_routing"`
	Zapret                     ZapretClientState         `json:"zapret"`
	AppVersion                 string                    `json:"app_version"`
	AppUpdate                  AppUpdateInfo             `json:"app_update"`
	Servers                    []ServerProfile           `json:"servers"`
	Subscriptions              []SubscriptionItem        `json:"subscriptions"`
	LastError                  string                    `json:"last_error,omitempty"`
}

type SelfCheckResult struct {
	OK               bool     `json:"ok"`
	Elevated         bool     `json:"elevated"`
	ProtocolsTested  int      `json:"protocols_tested"`
	ImportCount      int      `json:"import_count"`
	RunningAppsCount int      `json:"running_apps_count"`
	InstalledCount   int      `json:"installed_apps_count"`
	EdgeFound        bool     `json:"edge_found"`
	PoolsCreated     int      `json:"pools_created"`
	Engines          EngineHealth `json:"engines"`
	WFP              *wfp.BarrierStatus `json:"wfp"`
	Error            string   `json:"error,omitempty"`
}

type NexusApp struct {
	ctx      context.Context
	binDir   string
	dataDir  string
	vault    *VaultStore
	tray     *TrayManager

	wlMu           sync.Mutex
	wlDetected     map[string]string
	wlDetectedInit bool

	zapretMu            sync.Mutex
	zapretUpdate        ZapretUpdateInfo
	zapretDownloading   bool
	zapretDownloadStage string
	zapretReleaseAPI    string
	zapretDetectedApps  map[string]string
	zapretAppsInit      bool

	appUpdMu      sync.Mutex
	appUpdate     AppUpdateInfo
	appReleaseAPI string

	staleMu          sync.Mutex
	staleAppsCache   []string
	staleAppsChecked time.Time

	healthMu           sync.Mutex
	localHealthCache   *ipc.NetworkHealthStatus
	localHealthChecked time.Time
	localHealthProbing bool

	logMu             sync.Mutex
	logs              []string
	sensIPs           []string
	lastErr           string
	disableServiceIPC bool
}

func (a *NexusApp) queryManagedService() (exists bool, running bool) {
	if a.disableServiceIPC || testing.Testing() {
		return false, false
	}
	return queryWinService(sncServiceName)
}

func NewNexusApp(dataDir string) (*NexusApp, error) {
	exe, _ := os.Executable()
	binDir := filepath.Dir(exe)
	app := &NexusApp{
		binDir:  binDir,
		dataDir: dataDir,
	}
	v, err := NewVaultStore(dataDir, app.addLog)
	if err != nil {
		return nil, err
	}
	app.vault = v
	app.addLog("Z Open v" + AppVersion + " инициализирован (рабочая среда: " + dataDir + ")")
	return app, nil
}

func (a *NexusApp) restoreFromTray() {
	if a.ctx == nil {
		return
	}
	wailsrt.WindowShow(a.ctx)
	wailsrt.WindowUnminimise(a.ctx)
	if a.tray != nil {
		a.tray.BringToFront()
	}
}

// HideToTray hides the main window from the taskbar into the Windows system tray.
func (a *NexusApp) HideToTray() error {
	if a.ctx == nil {
		return errors.New("окно GUI не инициализировано")
	}
	if a.tray == nil {
		a.tray = InitWindowTray("Z Open", a.restoreFromTray)
	}
	if a.tray == nil || !a.tray.Ensure() {
		return errors.New("значок в системном трее недоступен")
	}
	wailsrt.WindowHide(a.ctx)
	return nil
}

func (a *NexusApp) startup(ctx context.Context) {
	a.ctx = ctx
	a.tray = InitWindowTray("Z Open", a.restoreFromTray)
	// Non-blocking background update checks for Zapret (Flowseal) and Z Open on startup.
	go func() {
		time.Sleep(2500 * time.Millisecond)
		if _, installed := a.readZapretMeta(); installed {
			_, _ = a.CheckZapretUpdate()
		}
	}()
	go func() {
		time.Sleep(3000 * time.Millisecond)
		_, _ = a.CheckAppUpdate()
	}()
}

func (a *NexusApp) shutdown(ctx context.Context) {
	if a.tray != nil {
		a.tray.Remove()
	}
}

func (a *NexusApp) addLog(msg string) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	clean := sanitizeLogMessage(msg, a.sensIPs)
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), clean)
	a.logs = append(a.logs, line)
	if len(a.logs) > 400 {
		a.logs = a.logs[len(a.logs)-400:]
	}
	_ = os.MkdirAll(a.dataDir, 0755)
	if f, err := os.OpenFile(filepath.Join(a.dataDir, "client-ui.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
		_, _ = f.WriteString(line + "\r\n")
		_ = f.Close()
	}
}

func (a *NexusApp) addSensitiveIP(ip string) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	for _, e := range a.sensIPs {
		if e == ip {
			return
		}
	}
	a.sensIPs = append(a.sensIPs, ip)
}

func (a *NexusApp) IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func (a *NexusApp) RelaunchElevated() error {
	if a.IsElevated() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	dirPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	r1, _, callErr := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(filePtr)), 0, uintptr(unsafe.Pointer(dirPtr)), 1)
	if r1 <= 32 {
		return fmt.Errorf("запрос прав администратора отклонён (%d: %v)", r1, callErr)
	}
	if a.ctx != nil {
		wailsrt.Quit(a.ctx)
	}
	return nil
}

func (a *NexusApp) GetDashboardState() DashboardState {
	snap := a.vault.Snapshot()
	svcExists, svcRun := a.queryManagedService()
	var ctl *ipc.ControlResponse
	if svcRun {
		ctl, _ = ipc.SendControlCommand(ipc.ControlRequest{Cmd: "status"}, 1200*time.Millisecond)
	}
	var vb *wfp.BarrierStatus
	if ctl != nil && ctl.OK && ctl.WFP != nil {
		vb = ctl.WFP
	} else {
		vb, _ = wfp.NewManager().VerifyBarriers()
	}
	srvMap := make(map[string]ServerProfile, len(snap.Servers))
	for i := range snap.Servers {
		snap.Servers[i].SecretDPAPI = "" // NEVER pass DPAPI blobs to frontend UI
		srvMap[snap.Servers[i].ID] = snap.Servers[i]
	}
	for i := range snap.Subscriptions {
		snap.Subscriptions[i].URLDPAPI = ""
	}
	runtimeByID := make(map[string]ipc.PoolRuntimeStatus)
	if ctl != nil && ctl.OK {
		for _, rp := range ctl.Pools {
			runtimeByID[strings.ToLower(rp.ID)] = rp
		}
	}

	views := make([]PoolView, 0, len(snap.Pools))
	for _, p := range snap.Pools {
		pv := PoolView{PoolSpecState: p}
		if srv, ok := srvMap[p.ServerID]; ok {
			pv.ServerName = srv.Name
			pv.ServerProtocol = srv.Protocol
			pv.ServerEngine = srv.Engine
		}
		if rp, ok := runtimeByID[strings.ToLower(p.ID)]; ok {
			pv.Up = rp.Up
			pv.Paused = rp.Paused
			pv.IfIndex = rp.IfIndex
			pv.XrayPID = rp.XrayPID
			pv.TxBytes = rp.TxBytes
			pv.RxBytes = rp.RxBytes
			pv.Reachable = rp.Reachable
			pv.Degraded = rp.Degraded
			pv.LatencyMs = rp.LatencyMs
			pv.HealthError = rp.HealthError
			pv.LastCheckedAt = rp.LastCheckedAt
		}
		views = append(views, pv)
	}

	wlTarget := "direct"
	if snap.DomainRouting != nil {
		wlTarget = snap.DomainRouting.WhitelistTarget()
	}
	wlViews, _ := buildWhitelistAppViews(snap, a.getDetectedWhitelistApps(false), wlTarget)

	sysWide := snap.IsSystemWide()
	vpnEn := snap.IsVPNEnabled()
	dpiOnly := ctl != nil && ctl.OK && ctl.DPIDirectOnly

	var netHealth *ipc.NetworkHealthStatus
	if svcRun && ctl != nil && ctl.OK && ctl.Health != nil {
		netHealth = ctl.Health
	} else if !testing.Testing() {
		netHealth = a.getCachedLocalNetworkHealth()
	}

	var uplink UplinkSummary
	if netHealth != nil {
		uplink = UplinkSummary{
			Online:  netHealth.UplinkOnline,
			Name:    netHealth.UplinkName,
			IfIndex: netHealth.UplinkIfIndex,
		}
	} else {
		uplink = detectUplinkSummary()
	}

	ksState := evaluateKillSwitchStateWithHealth(sysWide, snap.SystemWideStrictKillSwitch, vpnEn, dpiOnly, svcRun, vb, views, netHealth)

	return DashboardState{
		UIMode:                     snap.EffectiveUIMode(),
		VPNEnabled:                 vpnEn,
		DPIDirectOnlyActive:        dpiOnly,
		Elevated:                   a.IsElevated(),
		ServiceExists:              svcExists,
		ServiceRunning:             svcRun,
		PendingApply:               snap.PendingApply,
		SystemWideDefault:          sysWide,
		SystemWideStrictKillSwitch: snap.SystemWideStrictKillSwitch,
		WhitelistTarget:            wlTarget,
		WhitelistAppsEnabled:       snap.IsWhitelistAppsEnabled(),
		WhitelistApps:              wlViews,
		StaleShieldApps:            a.detectStaleShieldProcessesCached(),
		KillSwitch:                 ksState,
		NetworkUplink:              uplink,
		NetworkHealth:              netHealth,
		WFP:                        vb,
		Engines:                    a.checkEngines(),
		Pools:                      views,
		DirectApps:                 snap.DirectApps,
		DomainRouting:              snap.DomainRouting,
		Zapret:                     a.buildZapretClientState(snap, ctl),
		AppVersion:                 AppVersion,
		AppUpdate:                  a.getAppUpdateSnapshot(),
		Servers:                    snap.Servers,
		Subscriptions:              snap.Subscriptions,
		LastError:                  a.lastErr,
	}
}

func evaluateKillSwitchState(sysWide, strictKS, vpnEnabled, dpiOnlyActive, svcRunning bool, wfpStatus *wfp.BarrierStatus, pools []PoolView) KillSwitchState {
	return evaluateKillSwitchStateWithHealth(sysWide, strictKS, vpnEnabled, dpiOnlyActive, svcRunning, wfpStatus, pools, nil)
}

func evaluateKillSwitchStateWithHealth(sysWide, strictKS, vpnEnabled, dpiOnlyActive, svcRunning bool, wfpStatus *wfp.BarrierStatus, pools []PoolView, health *ipc.NetworkHealthStatus) KillSwitchState {
	hasStatic := wfpStatus != nil && (wfpStatus.BootTimeFilters > 0 || wfpStatus.PersistentFilters > 0)
	if !hasStatic {
		return KillSwitchState{
			Mode:  "off",
			Scope: "none",
		}
	}
	scope := "pool_fail_closed"
	if sysWide && strictKS {
		scope = "strict_global"
	}
	st := KillSwitchState{
		Scope:          scope,
		Active:         true,
		BootFilters:    wfpStatus.BootTimeFilters,
		PersistFilters: wfpStatus.PersistentFilters,
		TunnelFilters:  wfpStatus.TunnelFilters,
	}

	if !svcRunning {
		st.Mode = "triggered"
		st.Triggered = true
		for _, p := range pools {
			st.BlockedPools = append(st.BlockedPools, p.ID)
		}
		if len(st.BlockedPools) == 0 && scope == "strict_global" {
			st.BlockedPools = []string{"system"}
		}
		if scope == "strict_global" {
			st.Reason = "Служба SNCNetworkController остановлена — глобальный WFP Kill-Switch блокирует утечку трафика мимо туннеля"
		} else {
			st.Reason = "Служба остановлена — WFP fail-closed барьер удерживает изолированные пулы от утечки напрямую"
		}
		return st
	}

	if svcRunning && !dpiOnlyActive && vpnEnabled {
		var downPools []string
		var degradedPools []string
		var degradedErr string
		pool1Down := false
		hasPool1 := false
		for _, p := range pools {
			if strings.EqualFold(p.ID, "pool1") {
				hasPool1 = true
			}
			if !p.Up {
				downPools = append(downPools, p.ID)
				if strings.EqualFold(p.ID, "pool1") {
					pool1Down = true
				}
			} else if p.Degraded {
				degradedPools = append(degradedPools, p.ID)
				if degradedErr == "" && p.HealthError != "" {
					degradedErr = p.HealthError
				}
			}
		}
		if !hasPool1 || len(pools) == 0 || wfpStatus.TunnelFilters == 0 {
			pool1Down = true
		}

		if scope == "strict_global" && pool1Down {
			st.Mode = "triggered"
			st.Triggered = true
			if len(downPools) > 0 {
				st.BlockedPools = downPools
			} else {
				st.BlockedPools = []string{"pool1"}
			}
			st.Reason = "Туннель pool1 недоступен — глобальный WFP Kill-Switch заблокировал утечку трафика"
			return st
		}
		if len(downPools) > 0 {
			st.Mode = "triggered"
			st.Triggered = true
			st.BlockedPools = downPools
			st.Reason = fmt.Sprintf("Туннель %s недоступен — WFP-барьер удерживает трафик пула в fail-closed", strings.Join(downPools, ", "))
			return st
		}
		if health != nil && !health.UplinkOnline {
			st.Mode = "triggered"
			st.Triggered = true
			if scope == "strict_global" {
				st.BlockedPools = []string{"system"}
			} else {
				for _, p := range pools {
					st.BlockedPools = append(st.BlockedPools, p.ID)
				}
			}
			st.Reason = "Физический канал сети отключён — WFP Kill-Switch блокирует утечку до восстановления связи"
			return st
		}
		if len(degradedPools) > 0 {
			st.Mode = "degraded"
			st.Triggered = true
			st.BlockedPools = degradedPools
			detail := degradedErr
			if detail == "" {
				detail = "проба доступности туннеля не отвечает"
			}
			st.Reason = fmt.Sprintf("Туннель %s не отвечает (%s) — WFP удерживает трафик от утечки, выполняется автовосстановление", strings.Join(degradedPools, ", "), detail)
			return st
		}

		st.Mode = "armed"
		if scope == "strict_global" {
			st.Reason = "Глобальный WFP Kill-Switch на страже · туннели активны"
		} else {
			st.Reason = "WFP fail-closed барьер активен · туннели работают"
		}
		return st
	}

	st.Mode = "armed"
	st.Reason = "WFP-барьер активен"
	return st
}

func (a *NexusApp) getCachedLocalNetworkHealth() *ipc.NetworkHealthStatus {
	a.healthMu.Lock()
	cached := a.localHealthCache
	stale := cached == nil || time.Since(a.localHealthChecked) >= 6*time.Second
	alreadyProbing := a.localHealthProbing
	if stale && !alreadyProbing {
		a.localHealthProbing = true
		go a.refreshLocalNetworkHealthAsync()
	}
	var out *ipc.NetworkHealthStatus
	if cached != nil {
		cp := *cached
		out = &cp
	}
	a.healthMu.Unlock()
	if out == nil {
		up, _ := xray.DetectPhysicalUplink()
		tcpUsed, udpUsed := xray.CountEphemeralPorts()
		nh := &ipc.NetworkHealthStatus{
			BypassRoutesOK:      true,
			EphemeralTCPUsed:    tcpUsed,
			EphemeralUDPUsed:    udpUsed,
			EphemeralLimit:      xray.DefaultEphemeralLimit,
			PortPressureWarning: tcpUsed >= 12000 || udpUsed >= 12000,
			CheckedAt:           time.Now().Format("15:04:05"),
		}
		if up != nil {
			nh.UplinkOnline = true
			nh.UplinkName = up.Name
			nh.UplinkIfIndex = up.Index
			nh.UplinkGateway = up.GatewayIP
			if luid, err := xray.LookupInterfaceLUIDByIndex(up.Index); err == nil {
				nh.UplinkTxBytes, nh.UplinkRxBytes = xray.QueryInterfaceOctets(luid)
			}
		}
		return nh
	}
	return out
}

func (a *NexusApp) refreshLocalNetworkHealthAsync() {
	defer func() {
		a.healthMu.Lock()
		a.localHealthProbing = false
		a.healthMu.Unlock()
	}()
	up, upErr := xray.DetectPhysicalUplink()
	online := upErr == nil && up != nil && up.Index > 0
	tcpUsed, udpUsed := xray.CountEphemeralPorts()
	nh := &ipc.NetworkHealthStatus{
		UplinkOnline:        online,
		BypassRoutesOK:      true,
		EphemeralTCPUsed:    tcpUsed,
		EphemeralUDPUsed:    udpUsed,
		EphemeralLimit:      xray.DefaultEphemeralLimit,
		PortPressureWarning: tcpUsed >= 12000 || udpUsed >= 12000,
		CheckedAt:           time.Now().Format("15:04:05"),
	}
	if online {
		nh.UplinkName = up.Name
		nh.UplinkIfIndex = up.Index
		nh.UplinkGateway = up.GatewayIP
		if luid, err := xray.LookupInterfaceLUIDByIndex(up.Index); err == nil {
			nh.UplinkTxBytes, nh.UplinkRxBytes = xray.QueryInterfaceOctets(luid)
		}
		lat, dErr := xray.ProbeUDPDNS("ya.ru", "77.88.8.8", 2500*time.Millisecond, up.Index, "")
		if dErr != nil {
			lat, dErr = xray.ProbeUDPDNS("google.com", "8.8.8.8", 2000*time.Millisecond, up.Index, "")
		}
		if dErr == nil {
			nh.DirectReachable = true
			nh.DirectLatencyMs = lat
		} else {
			nh.DirectError = dErr.Error()
		}
	} else if upErr != nil {
		nh.DirectError = upErr.Error()
	}

	a.healthMu.Lock()
	a.localHealthCache = nh
	a.localHealthChecked = time.Now()
	a.healthMu.Unlock()
}

func detectUplinkSummary() UplinkSummary {
	if testing.Testing() {
		return UplinkSummary{
			Online:  true,
			Name:    "Test-Uplink",
			IfIndex: 1,
		}
	}
	up, err := xray.DetectPhysicalUplink()
	if err != nil || up == nil {
		return UplinkSummary{Online: false}
	}
	return UplinkSummary{
		Online:  true,
		Name:    up.Name,
		IfIndex: up.Index,
	}
}

func (a *NexusApp) checkEngines() EngineHealth {
	exists := func(names ...string) bool {
		for _, dir := range []string{a.binDir, a.dataDir} {
			for _, n := range names {
				if st, err := os.Stat(filepath.Join(dir, n)); err == nil && !st.IsDir() {
					return true
				}
			}
		}
		return false
	}
	_, zapretOK := a.readZapretMeta()
	return EngineHealth{
		XrayPresent:     exists("xray.exe"),
		SingBoxPresent:  exists("snc-singbox.exe"),
		ServicePresent:  exists("snc-service.exe"),
		WintunPresent:   exists("wintun.dll"),
		EnvGuardPresent: exists("snc-env-guard.dll") && exists("snc-env-guard-x86.dll"),
		ZapretPresent:   zapretOK,
	}
}

func (a *NexusApp) SetUIMode(mode string) (DashboardState, error) {
	norm := "auto"
	if strings.EqualFold(strings.TrimSpace(mode), "expert") {
		norm = "expert"
	}
	a.vault.mu.Lock()
	a.vault.data.UIMode = norm
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if err != nil {
		return a.GetDashboardState(), err
	}
	a.addLog("Режим интерфейса переключён: " + norm)
	return a.GetDashboardState(), nil
}

func (a *NexusApp) SetVPNEnabled(enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	val := enabled
	a.vault.data.VPNEnabled = &val
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if err != nil {
		return a.GetDashboardState(), err
	}
	if enabled {
		a.addLog("VPN-контур включён")
	} else {
		a.addLog("VPN-контур выключен (возможна автономная работа DPI-Direct)")
	}
	return a.GetDashboardState(), nil
}

// ensureDefaultPool1AndBindServerLocked ensures pool1 exists (preserving any extra pools/rules)
// and binds serverID to pool1 while enabling VPN.
func ensureDefaultPool1AndBindServerLocked(d *VaultData, serverID string) {
	found := false
	for i := range d.Pools {
		if strings.EqualFold(d.Pools[i].ID, "pool1") {
			d.Pools[i].ServerID = serverID
			found = true
			break
		}
	}
	if !found {
		pool1 := PoolSpecState{
			ID:          "pool1",
			DisplayName: "Основной VPN",
			Color:       "cyan",
			TunName:     "SNC-Pool1-TUN",
			AddressCIDR: "10.240.0.2/24",
			GatewayIP:   "10.240.0.1",
			Metric:      500,
			ServerID:    serverID,
			Apps:        []string{},
		}
		d.Pools = append([]PoolSpecState{pool1}, d.Pools...)
	}
	en := true
	d.VPNEnabled = &en
	d.PendingApply = true
}

func (a *NexusApp) AutoConnectKey(raw string) (DashboardState, error) {
	res, err := a.vault.ImportText(raw, "")
	if err != nil {
		return a.GetDashboardState(), err
	}
	a.vault.mu.Lock()
	srvID := res.LastServerID
	if srvID == "" && len(a.vault.data.Servers) > 0 {
		srvID = a.vault.data.Servers[len(a.vault.data.Servers)-1].ID
	}
	if srvID == "" {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), errors.New("не найден ни один сервер после импорта")
	}
	ensureDefaultPool1AndBindServerLocked(&a.vault.data, srvID)
	saveErr := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if saveErr != nil {
		return a.GetDashboardState(), saveErr
	}
	a.addLog("Авто-режим: ключ подключён к pool1 (" + res.Message + ")")
	return a.GetDashboardState(), nil
}

func (a *NexusApp) AutoConnectClipboard() (DashboardState, error) {
	txt, err := readClipboardText()
	if err != nil {
		return a.GetDashboardState(), err
	}
	return a.AutoConnectKey(txt)
}

func (a *NexusApp) AutoConnectFile() (DashboardState, error) {
	if a.ctx == nil {
		return a.GetDashboardState(), errors.New("GUI контекст не инициализирован")
	}
	p, err := wailsrt.OpenFileDialog(a.ctx, wailsrt.OpenDialogOptions{
		Title: "Выберите файл VPN-ключа или WireGuard/AmneziaWG .conf",
		Filters: []wailsrt.FileFilter{
			{DisplayName: "VPN конфиги и ключи (*.conf;*.txt;*.json)", Pattern: "*.conf;*.txt;*.json"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || p == "" {
		return a.GetDashboardState(), err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return a.GetDashboardState(), err
	}
	return a.AutoConnectKey(string(b))
}

func (a *NexusApp) AutoSelectServer(serverID string) (DashboardState, error) {
	id := strings.TrimSpace(serverID)
	if id == "" {
		return a.GetDashboardState(), errors.New("выберите сервер")
	}
	a.vault.mu.Lock()
	exists := false
	srvName := id
	for _, s := range a.vault.data.Servers {
		if s.ID == id {
			exists = true
			srvName = s.Name
			break
		}
	}
	if !exists {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), fmt.Errorf("сервер %q не найден", id)
	}
	ensureDefaultPool1AndBindServerLocked(&a.vault.data, id)
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if err != nil {
		return a.GetDashboardState(), err
	}
	a.addLog("Авто-режим: выбран узел «" + srvName + "»")
	return a.GetDashboardState(), nil
}

func (a *NexusApp) ImportFromText(raw string) (ImportResult, error) {
	return a.vault.ImportText(raw, "")
}

func (a *NexusApp) ImportFromClipboard() (ImportResult, error) {
	txt, err := readClipboardText()
	if err != nil {
		return ImportResult{}, err
	}
	return a.vault.ImportText(txt, "")
}

func (a *NexusApp) ImportFromFile() (ImportResult, error) {
	if a.ctx == nil {
		return ImportResult{}, errors.New("GUI контекст не инициализирован")
	}
	p, err := wailsrt.OpenFileDialog(a.ctx, wailsrt.OpenDialogOptions{
		Title: "Импорт VPN-ключа или WireGuard .conf",
		Filters: []wailsrt.FileFilter{
			{DisplayName: "VPN конфиги и ключи (*.conf;*.txt;*.json)", Pattern: "*.conf;*.txt;*.json"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || p == "" {
		return ImportResult{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ImportResult{}, err
	}
	return a.vault.ImportText(string(b), "")
}

func (a *NexusApp) AddManualServer(in ManualServerInput) (ImportResult, error) {
	raw, err := BuildManualURI(in)
	if err != nil {
		return ImportResult{}, err
	}
	return a.vault.ImportText(raw, "")
}

type KeyPreviewResult struct {
	Valid             bool   `json:"valid"`
	Count             int    `json:"count"`
	Name              string `json:"name"`
	Protocol          string `json:"protocol"`
	Transport         string `json:"transport"`
	Security          string `json:"security"`
	Engine            string `json:"engine"`
	Summary           string `json:"summary"`
	IsSubscriptionURL bool   `json:"is_subscription_url"`
	Error             string `json:"error,omitempty"`
}

type WizardKeyImportResult struct {
	ServerID string           `json:"server_id"`
	Preview  KeyPreviewResult `json:"preview"`
	Message  string           `json:"message"`
}

type CreatePoolRequest struct {
	Name                 string   `json:"name"`
	Color                string   `json:"color"`
	ServerID             string   `json:"server_id"`
	Apps                 []string `json:"apps"`
	DirectApps           []string `json:"direct_apps,omitempty"`
	EnableWhitelist      bool     `json:"enable_whitelist"`
	WhitelistTarget      string   `json:"whitelist_target,omitempty"` // "direct" (default) | "this_pool" | "pool1".."pool4" | "keep"
	WhitelistAppsEnabled *bool    `json:"whitelist_apps_enabled,omitempty"`
	ActivateNow          bool     `json:"activate_now"`
}

func (a *NexusApp) PreviewKeyInput(raw string) KeyPreviewResult {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return KeyPreviewResult{}
	}
	low := strings.ToLower(trimmed)
	if (strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")) && !strings.Contains(trimmed, "\n") && !strings.Contains(trimmed, "@") {
		return KeyPreviewResult{
			Valid:             true,
			Count:             1,
			Name:              "Подписка (URL)",
			Protocol:          "subscription",
			Engine:            "auto",
			Summary:           "Автоопределение протоколов после загрузки подписки",
			IsSubscriptionURL: true,
		}
	}
	parsedList, err := core.ParseMultiImport(trimmed)
	if err != nil || len(parsedList) == 0 {
		msg := "формат ключа не распознан"
		if err != nil {
			msg = err.Error()
		}
		return KeyPreviewResult{Valid: false, Error: msg}
	}
	first := parsedList[0].Config
	dispName := strings.TrimSpace(first.Remark)
	if dispName == "" {
		dispName = strings.ToUpper(first.Protocol) + " :" + strconv.Itoa(int(first.Port))
	}
	return KeyPreviewResult{
		Valid:     true,
		Count:     len(parsedList),
		Name:      dispName,
		Protocol:  first.Protocol,
		Transport: first.Transport,
		Security:  first.Security,
		Engine:    core.EngineForProtocol(first),
		Summary:   first.RedactedString(),
	}
}

func (a *NexusApp) ImportKeyForWizard(raw string) (WizardKeyImportResult, error) {
	prev := a.PreviewKeyInput(raw)
	before := a.vault.Snapshot().Servers
	beforeIDs := make(map[string]bool, len(before))
	for _, s := range before {
		beforeIDs[s.ID] = true
	}
	res, err := a.vault.ImportText(raw, "")
	if err != nil {
		return WizardKeyImportResult{Preview: prev}, err
	}
	after := a.vault.Snapshot().Servers
	var picked *ServerProfile
	for i := len(after) - 1; i >= 0; i-- {
		if !beforeIDs[after[i].ID] {
			cp := after[i]
			picked = &cp
			break
		}
	}
	if picked == nil && prev.Valid && len(after) > 0 {
		for i := len(after) - 1; i >= 0; i-- {
			if after[i].Protocol == prev.Protocol && after[i].Name == prev.Name {
				cp := after[i]
				picked = &cp
				break
			}
		}
	}
	if picked == nil && len(after) > 0 {
		cp := after[len(after)-1]
		picked = &cp
	}
	if picked == nil {
		return WizardKeyImportResult{Preview: prev}, errors.New("не удалось определить импортированный ключ")
	}
	return WizardKeyImportResult{
		ServerID: picked.ID,
		Preview: KeyPreviewResult{
			Valid:     true,
			Count:     len(after),
			Name:      picked.Name,
			Protocol:  picked.Protocol,
			Transport: picked.Transport,
			Security:  picked.Security,
			Engine:    picked.Engine,
			Summary:   picked.RedactedSummary,
		},
		Message: res.Message,
	}, nil
}

func (a *NexusApp) ImportClipboardForWizard() (WizardKeyImportResult, error) {
	txt, err := readClipboardText()
	if err != nil {
		return WizardKeyImportResult{}, err
	}
	return a.ImportKeyForWizard(txt)
}

func (a *NexusApp) ImportFileForWizard() (WizardKeyImportResult, error) {
	if a.ctx == nil {
		return WizardKeyImportResult{}, errors.New("GUI контекст не инициализирован")
	}
	p, err := wailsrt.OpenFileDialog(a.ctx, wailsrt.OpenDialogOptions{
		Title: "Выберите файл VPN-ключа или WireGuard/AmneziaWG .conf",
		Filters: []wailsrt.FileFilter{
			{DisplayName: "VPN конфиги и ключи (*.conf;*.txt;*.json)", Pattern: "*.conf;*.txt;*.json"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || p == "" {
		return WizardKeyImportResult{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return WizardKeyImportResult{}, err
	}
	return a.ImportKeyForWizard(string(b))
}

func (a *NexusApp) AddManualServerForWizard(in ManualServerInput) (WizardKeyImportResult, error) {
	raw, err := BuildManualURI(in)
	if err != nil {
		return WizardKeyImportResult{}, err
	}
	return a.ImportKeyForWizard(raw)
}

func (a *NexusApp) RefreshSubscription(subID string) (ImportResult, error) {
	return a.vault.RefreshSubscription(subID)
}

func (a *NexusApp) DeleteServer(serverID string) error {
	return a.vault.DeleteServer(serverID)
}

func (a *NexusApp) PingServer(serverID string) (int, error) {
	return a.vault.PingServer(serverID)
}

func (a *NexusApp) ListApps() AppDiscoveryPayload {
	return AppDiscoveryPayload{
		Running:   ListRunningApps(),
		Installed: ListInstalledApps(),
	}
}

func (a *NexusApp) BrowseExeFile() (string, error) {
	if a.ctx == nil {
		return "", errors.New("GUI контекст не инициализирован")
	}
	return wailsrt.OpenFileDialog(a.ctx, wailsrt.OpenDialogOptions{
		Title: "Выберите приложение (.exe) для изоляции в пуле",
		Filters: []wailsrt.FileFilter{
			{DisplayName: "Приложения Windows (*.exe)", Pattern: "*.exe"},
		},
	})
}

func (a *NexusApp) CreatePool(name, color, serverID string, apps []string) (DashboardState, error) {
	a.vault.mu.Lock()
	if len(a.vault.data.Pools) >= core.MaxVpnPools {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), fmt.Errorf("достигнут максимум пулов (%d)", core.MaxVpnPools)
	}
	usedIdx := make(map[int]bool)
	for _, p := range a.vault.data.Pools {
		if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(p.ID), "pool")); err == nil {
			usedIdx[n] = true
		}
	}
	nextNum := 1
	for usedIdx[nextNum] {
		nextNum++
	}
	palette := []string{"cyan", "violet", "emerald", "amber"}
	if strings.TrimSpace(color) == "" {
		color = palette[(nextNum-1)%len(palette)]
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Изолированный пул %d", nextNum)
	}
	poolID := fmt.Sprintf("pool%d", nextNum)
	subnetOctet := nextNum - 1
	newPool := PoolSpecState{
		ID:          poolID,
		DisplayName: strings.TrimSpace(name),
		Color:       color,
		TunName:     fmt.Sprintf("SNC-Pool%d-TUN", nextNum),
		AddressCIDR: fmt.Sprintf("10.240.%d.2/24", subnetOctet),
		GatewayIP:   fmt.Sprintf("10.240.%d.1", subnetOctet),
		Metric:      500 + subnetOctet*10,
		ServerID:    serverID,
		Apps:        []string{},
	}
	for _, appPath := range apps {
		clean := filepath.Clean(strings.TrimSpace(appPath))
		if clean != "" {
			removeAppEverywhereLocked(&a.vault.data, clean)
			newPool.Apps = append(newPool.Apps, clean)
		}
	}
	a.vault.data.Pools = append(a.vault.data.Pools, newPool)
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Создан пул %s («%s», %s)", poolID, newPool.DisplayName, newPool.AddressCIDR))
	return a.GetDashboardState(), err
}

func (a *NexusApp) CreatePoolConfigured(req CreatePoolRequest) (DashboardState, error) {
	if _, err := a.CreatePool(req.Name, req.Color, req.ServerID, req.Apps); err != nil {
		return a.GetDashboardState(), err
	}
	a.vault.mu.Lock()
	createdPoolID := "pool1"
	if n := len(a.vault.data.Pools); n > 0 {
		createdPoolID = a.vault.data.Pools[n-1].ID
	}
	for _, da := range req.DirectApps {
		clean := filepath.Clean(strings.TrimSpace(da))
		if clean != "" && strings.EqualFold(filepath.Ext(clean), ".exe") {
			removeAppEverywhereLocked(&a.vault.data, clean)
			a.vault.data.DirectApps = append(a.vault.data.DirectApps, clean)
		}
	}
	if len(a.vault.data.DirectApps) > 1 {
		sort.Strings(a.vault.data.DirectApps)
	}
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	a.vault.data.DomainRouting.EnsureBuiltInGroups()
	a.vault.data.DomainRouting.NormalizeDefaults()

	wt := strings.ToLower(strings.TrimSpace(req.WhitelistTarget))
	if wt == "this_pool" {
		wt = createdPoolID
	}
	switch {
	case wt == "keep":
		// Keep existing White List target unchanged.
	case wt != "":
		if err := a.vault.data.DomainRouting.SetWhitelistTarget(wt, a.validPoolIDsLocked()); err != nil {
			a.vault.mu.Unlock()
			return a.GetDashboardState(), err
		}
	case req.EnableWhitelist:
		_ = a.vault.data.DomainRouting.SetWhitelistTarget("direct", a.validPoolIDsLocked())
	case len(a.vault.data.Pools) == 1:
		_ = a.vault.data.DomainRouting.SetGroupEnabled(core.BuiltInWhitelistGroupID, false)
	}
	if req.WhitelistAppsEnabled != nil {
		v := *req.WhitelistAppsEnabled
		a.vault.data.WhitelistAppsEnabled = &v
	}
	saveErr := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if saveErr != nil {
		return a.GetDashboardState(), saveErr
	}
	if req.ActivateNow {
		return a.ApplyAndStart()
	}
	return a.GetDashboardState(), nil
}

// SetSystemWideDefault toggles between system-wide VPN at Windows boot (true, default)
// and per-app isolation mode (false).
func (a *NexusApp) SetSystemWideDefault(enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	v := enabled
	a.vault.data.SystemWideDefault = &v
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if enabled {
		a.addLog("Включён глобальный режим: весь трафик Windows при загрузке → pool1 (Белый список и DIRECT — напрямую)")
	} else {
		a.addLog("Включён точечный режим: через VPN идут только явно добавленные приложения")
	}
	return a.GetDashboardState(), err
}

// SetPoolStrictVPN toggles 100% strict VPN mode on a specific pool (disables DIRECT, DPI-Direct, and 77.88.8.8 inside that pool).
func (a *NexusApp) SetPoolStrictVPN(poolID string, strict bool) (DashboardState, error) {
	id := strings.ToLower(strings.TrimSpace(poolID))
	a.vault.mu.Lock()
	found := false
	for i := range a.vault.data.Pools {
		if strings.ToLower(strings.TrimSpace(a.vault.data.Pools[i].ID)) == id {
			a.vault.data.Pools[i].StrictVPN = strict
			found = true
			break
		}
	}
	if !found {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), fmt.Errorf("пул %q не найден", poolID)
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if strict {
		a.addLog(fmt.Sprintf("Пул %s: включён строгий 100%% VPN (DIRECT и DPI-Direct внутри пула отключены)", poolID))
	} else {
		a.addLog(fmt.Sprintf("Пул %s: включены доменные правила (DIRECT / DPI-Direct)", poolID))
	}
	return a.GetDashboardState(), err
}

// SetSystemWideStrictKillSwitch toggles WFP BOOTTIME+PERSISTENT global IPv4 kill-switch in system-wide mode.
func (a *NexusApp) SetSystemWideStrictKillSwitch(enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	a.vault.data.SystemWideStrictKillSwitch = enabled
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if enabled {
		a.addLog("Глобальный строгий WFP Kill-Switch включён (блокировка не-LAN IPv4 при загрузке и сбое TUN)")
	} else {
		a.addLog("Глобальный строгий WFP Kill-Switch выключен")
	}
	return a.GetDashboardState(), err
}

// SetWhitelistTarget routes the built-in Russian White List (group + .ru/.рф) either to "direct"
// (default bypass at startup) or into a chosen VPN pool ("pool1".."pool4").
func (a *NexusApp) SetWhitelistTarget(target string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	if err := a.vault.data.DomainRouting.SetWhitelistTarget(target, a.validPoolIDsLocked()); err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if strings.EqualFold(strings.TrimSpace(target), "direct") {
		a.addLog("Белый список РФ (домены и приложения пресета) возвращён в DIRECT")
	} else {
		a.addLog(fmt.Sprintf("Белый список РФ (домены и приложения пресета) направлен в %s", strings.ToLower(strings.TrimSpace(target))))
	}
	return a.GetDashboardState(), err
}

func (a *NexusApp) getDetectedWhitelistApps(force bool) map[string]string {
	a.wlMu.Lock()
	if a.wlDetectedInit && !force {
		cp := make(map[string]string, len(a.wlDetected))
		for k, v := range a.wlDetected {
			cp[k] = v
		}
		a.wlMu.Unlock()
		return cp
	}
	a.wlMu.Unlock()

	cands := append(ListRunningApps(), ListInstalledApps()...)
	det := detectWhitelistAppsFromCandidates(BuiltInWhitelistAppDefs(), cands, true)

	a.wlMu.Lock()
	a.wlDetected = det
	a.wlDetectedInit = true
	cp := make(map[string]string, len(det))
	for k, v := range det {
		cp[k] = v
	}
	a.wlMu.Unlock()
	return cp
}

// RescanWhitelistApps refreshes auto-detection of Russian White List desktop apps on this PC.
func (a *NexusApp) RescanWhitelistApps() DashboardState {
	det := a.getDetectedWhitelistApps(true)
	a.addLog(fmt.Sprintf("Сканирование приложений Белого списка РФ: найдено %d установленных", len(det)))
	return a.GetDashboardState()
}

// SetWhitelistAppsEnabled toggles the unified Russian desktop apps preset ON or OFF.
func (a *NexusApp) SetWhitelistAppsEnabled(enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	v := enabled
	a.vault.data.WhitelistAppsEnabled = &v
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if enabled {
		a.addLog("Пресет «Приложения Белого списка РФ» включён")
	} else {
		a.addLog("Пресет «Приложения Белого списка РФ» выключен")
	}
	return a.GetDashboardState(), err
}

// SetWhitelistAppExcluded toggles a point exclusion for a single preset app (by preset ID or exe path).
func (a *NexusApp) SetWhitelistAppExcluded(idOrPath string, excluded bool) (DashboardState, error) {
	key := strings.ToLower(strings.TrimSpace(idOrPath))
	if key == "" {
		return a.GetDashboardState(), errors.New("не указано приложение")
	}

	var matchedDef *WhitelistAppPresetDef
	for _, def := range BuiltInWhitelistAppDefs() {
		if strings.ToLower(strings.TrimSpace(def.ID)) == key {
			cp := def
			matchedDef = &cp
			break
		}
	}
	matchesEntry := func(exePath string) bool {
		clean := filepath.Clean(strings.TrimSpace(exePath))
		if clean == "" {
			return false
		}
		if strings.ToLower(clean) == key || strings.ToLower(filepath.Base(clean)) == key {
			return true
		}
		if matchedDef != nil {
			return matchesWhitelistAppDefOrHelper(*matchedDef, clean)
		}
		return false
	}
	filterNotMatching := func(in []string) []string {
		if len(in) == 0 {
			return in
		}
		out := make([]string, 0, len(in))
		for _, item := range in {
			if !matchesEntry(item) {
				out = append(out, item)
			}
		}
		return out
	}

	a.vault.mu.Lock()
	out := make([]string, 0, len(a.vault.data.WhitelistAppsExcluded))
	for _, item := range a.vault.data.WhitelistAppsExcluded {
		if strings.ToLower(strings.TrimSpace(item)) != key {
			out = append(out, item)
		}
	}
	if excluded {
		out = append(out, key)
		// Clear manual DIRECT overrides so excluding from the Russian White List is never shadowed.
		a.vault.data.DirectApps = filterNotMatching(a.vault.data.DirectApps)
	} else {
		// Returning to the White List preset clears explicit pool/direct/DPI-Direct pins that would shadow it.
		for i := range a.vault.data.Pools {
			a.vault.data.Pools[i].Apps = filterNotMatching(a.vault.data.Pools[i].Apps)
		}
		a.vault.data.DirectApps = filterNotMatching(a.vault.data.DirectApps)
		if a.vault.data.Zapret != nil {
			a.vault.data.Zapret.Apps = filterNotMatching(a.vault.data.Zapret.Apps)
		}
	}
	sort.Strings(out)
	a.vault.data.WhitelistAppsExcluded = out
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if excluded {
		a.addLog("Точечное исключение из пресета Белого списка: " + key)
	} else {
		a.addLog("Приложение возвращено в пресет Белого списка: " + key)
	}
	return a.GetDashboardState(), err
}

// AddCustomWhitelistApp adds any user-chosen .exe into the unified White List apps preset.
func (a *NexusApp) AddCustomWhitelistApp(exePath string) (DashboardState, error) {
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" || !strings.EqualFold(filepath.Ext(clean), ".exe") {
		return a.GetDashboardState(), errors.New("укажите корректный путь к .exe файлу")
	}
	norm := strings.ToLower(clean)
	a.vault.mu.Lock()
	exists := false
	for _, c := range a.vault.data.WhitelistAppsCustom {
		if strings.ToLower(filepath.Clean(c)) == norm {
			exists = true
			break
		}
	}
	if !exists {
		a.vault.data.WhitelistAppsCustom = append(a.vault.data.WhitelistAppsCustom, clean)
		sort.Strings(a.vault.data.WhitelistAppsCustom)
	}
	// Ensure it is not marked excluded.
	keptEx := a.vault.data.WhitelistAppsExcluded[:0]
	for _, ex := range a.vault.data.WhitelistAppsExcluded {
		if strings.ToLower(strings.TrimSpace(ex)) != norm {
			keptEx = append(keptEx, ex)
		}
	}
	a.vault.data.WhitelistAppsExcluded = keptEx
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Добавлено приложение в пресет Белого списка: " + filepath.Base(clean))
	return a.GetDashboardState(), err
}

// RemoveCustomWhitelistApp removes a user-added .exe from the White List apps preset.
func (a *NexusApp) RemoveCustomWhitelistApp(exePath string) (DashboardState, error) {
	norm := strings.ToLower(filepath.Clean(strings.TrimSpace(exePath)))
	a.vault.mu.Lock()
	out := make([]string, 0, len(a.vault.data.WhitelistAppsCustom))
	for _, c := range a.vault.data.WhitelistAppsCustom {
		if strings.ToLower(filepath.Clean(c)) != norm {
			out = append(out, c)
		}
	}
	a.vault.data.WhitelistAppsCustom = out
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Удалено пользовательское приложение из пресета Белого списка: " + filepath.Base(exePath))
	return a.GetDashboardState(), err
}

// ResetWhitelistAppOverrides restores all built-in White List preset apps (clearing point exclusions).
func (a *NexusApp) ResetWhitelistAppOverrides() (DashboardState, error) {
	a.vault.mu.Lock()
	v := true
	a.vault.data.WhitelistAppsEnabled = &v
	a.vault.data.WhitelistAppsExcluded = []string{}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Точечные исключения пресета приложений Белого списка сброшены")
	return a.GetDashboardState(), err
}

func (a *NexusApp) UpdatePool(poolID, name, color, serverID string) (DashboardState, error) {
	a.vault.mu.Lock()
	found := false
	for i := range a.vault.data.Pools {
		if strings.EqualFold(a.vault.data.Pools[i].ID, poolID) {
			if strings.TrimSpace(name) != "" {
				a.vault.data.Pools[i].DisplayName = strings.TrimSpace(name)
			}
			if strings.TrimSpace(color) != "" {
				a.vault.data.Pools[i].Color = strings.TrimSpace(color)
			}
			a.vault.data.Pools[i].ServerID = serverID
			a.vault.data.PendingApply = true
			found = true
			break
		}
	}
	var err error
	if found {
		err = a.vault.saveLocked()
	} else {
		err = fmt.Errorf("пул %q не найден", poolID)
	}
	a.vault.mu.Unlock()
	return a.GetDashboardState(), err
}

func (a *NexusApp) DeletePool(poolID string) (DashboardState, error) {
	a.vault.mu.Lock()
	if strings.EqualFold(poolID, "pool1") && len(a.vault.data.Pools) > 1 {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), errors.New("сначала удалите дополнительные пулы или удалите единственный оставшийся pool1")
	}
	out := make([]PoolSpecState, 0, len(a.vault.data.Pools))
	for _, p := range a.vault.data.Pools {
		if !strings.EqualFold(p.ID, poolID) {
			out = append(out, p)
		}
	}
	a.vault.data.Pools = out
	if a.vault.data.DomainRouting != nil {
		a.vault.data.DomainRouting.PurgePool(poolID)
	}
	emptyNow := len(a.vault.data.Pools) == 0
	if emptyNow {
		a.vault.data.PendingApply = false
	} else {
		a.vault.data.PendingApply = true
	}
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Удалён пул " + poolID)
	if err == nil && emptyNow && a.IsElevated() {
		svcExists, svcRun := queryWinService(sncServiceName)
		vb, _ := wfp.NewManager().VerifyBarriers()
		if svcExists || svcRun || (vb != nil && vb.TotalSNCFilters > 0) {
			return a.DeactivateClient()
		}
	}
	return a.GetDashboardState(), err
}

func (a *NexusApp) validPoolIDsLocked() []string {
	if len(a.vault.data.Pools) == 0 {
		return []string{"pool1"}
	}
	ids := make([]string, 0, len(a.vault.data.Pools))
	for _, p := range a.vault.data.Pools {
		if t := strings.ToLower(strings.TrimSpace(p.ID)); t != "" {
			ids = append(ids, t)
		}
	}
	return ids
}

func (a *NexusApp) SetDomainRoutingEnabled(enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	a.vault.data.DomainRouting.Enabled = enabled
	a.vault.data.DomainRouting.NormalizeDefaults()
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if enabled {
		a.addLog("Фильтр доменных зон и исключений включён")
	} else {
		a.addLog("Фильтр доменных зон выключен (только фильтр по приложениям)")
	}
	return a.GetDashboardState(), err
}

func (a *NexusApp) UpsertZoneRule(rawZone, target string) (core.DomainRuleMutationResult, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	res, err := a.vault.data.DomainRouting.UpsertZoneRule(rawZone, target, a.validPoolIDsLocked())
	if err != nil {
		a.vault.mu.Unlock()
		return res, err
	}
	if res.Action != "already_default" {
		a.vault.data.PendingApply = true
	}
	saveErr := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if saveErr != nil {
		return res, saveErr
	}
	a.addLog("Доменная зона: " + res.Message)
	return res, nil
}

func (a *NexusApp) DeleteZoneRule(pattern string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting != nil && a.vault.data.DomainRouting.DeleteZoneRule(pattern) {
		a.vault.data.PendingApply = true
	}
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Удалено правило доменной зоны: " + pattern + " (действует пул по умолчанию)")
	return a.GetDashboardState(), err
}

func (a *NexusApp) UpsertSiteRule(rawSite, target string) (core.DomainRuleMutationResult, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	res, err := a.vault.data.DomainRouting.UpsertSiteRule(rawSite, target, a.validPoolIDsLocked())
	if err != nil {
		a.vault.mu.Unlock()
		return res, err
	}
	if res.Action != "already_matches_zone" {
		a.vault.data.PendingApply = true
	}
	saveErr := a.vault.saveLocked()
	a.vault.mu.Unlock()
	if saveErr != nil {
		return res, saveErr
	}
	a.addLog("Исключение сайта: " + res.Message)
	return res, nil
}

func (a *NexusApp) DeleteSiteRule(pattern string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting != nil && a.vault.data.DomainRouting.DeleteSiteRule(pattern) {
		a.vault.data.PendingApply = true
	}
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Удалено исключение сайта: " + pattern)
	return a.GetDashboardState(), err
}

func (a *NexusApp) ResetDomainRoutingDefaults() (DashboardState, error) {
	a.vault.mu.Lock()
	a.vault.data.DomainRouting = core.DefaultDomainRouting()
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Доменные правила сброшены по умолчанию (.ru, .рф, localhost -> DIRECT; остальное -> pool1)")
	return a.GetDashboardState(), err
}

func (a *NexusApp) TestDomainMatch(rawHost string) core.DomainMatchResult {
	snap := a.vault.Snapshot()
	if snap.DomainRouting == nil {
		return core.DefaultDomainRouting().Resolve(rawHost)
	}
	return snap.DomainRouting.Resolve(rawHost)
}

func (a *NexusApp) UpsertDomainGroup(id, name, description, target string, enabled bool, rawDomainsText string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	grp, err := a.vault.data.DomainRouting.UpsertGroup(id, name, description, target, enabled, rawDomainsText, a.validPoolIDsLocked())
	if err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	saveErr := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Группа доменов «%s» (%d доменов -> %s)", grp.Name, len(grp.Domains), grp.Target))
	return a.GetDashboardState(), saveErr
}

func (a *NexusApp) SetDomainGroupTarget(id, target string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	if err := a.vault.data.DomainRouting.SetGroupTarget(id, target, a.validPoolIDsLocked()); err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Группа %s назначена в %s", id, target))
	return a.GetDashboardState(), err
}

func (a *NexusApp) SetDomainGroupEnabled(id string, enabled bool) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	if err := a.vault.data.DomainRouting.SetGroupEnabled(id, enabled); err != nil {
		a.vault.mu.Unlock()
		return a.GetDashboardState(), err
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Группа %s: enabled=%v", id, enabled))
	return a.GetDashboardState(), err
}

func (a *NexusApp) DeleteDomainGroup(id string) (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting != nil {
		if err := a.vault.data.DomainRouting.DeleteGroup(id); err != nil {
			a.vault.mu.Unlock()
			return a.GetDashboardState(), err
		}
		a.vault.data.PendingApply = true
	}
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog("Удалена группа доменов " + id)
	return a.GetDashboardState(), err
}

func (a *NexusApp) ResetBuiltInWhitelist() (DashboardState, error) {
	a.vault.mu.Lock()
	if a.vault.data.DomainRouting == nil {
		a.vault.data.DomainRouting = core.DefaultDomainRouting()
	}
	err := a.vault.data.DomainRouting.ResetBuiltInGroup(core.BuiltInWhitelistGroupID)
	if err == nil {
		a.vault.data.PendingApply = true
		err = a.vault.saveLocked()
	}
	a.vault.mu.Unlock()
	a.addLog("Встроенный «Белый список РФ» восстановлен по умолчанию")
	return a.GetDashboardState(), err
}

func (a *NexusApp) ImportDomainGroupFromFile(target string) (DashboardState, error) {
	if a.ctx == nil {
		return a.GetDashboardState(), errors.New("GUI контекст не инициализирован")
	}
	selected, err := wailsrt.OpenFileDialog(a.ctx, wailsrt.OpenDialogOptions{
		Title: "Выберите текстовый список доменов (.txt / .list)",
		Filters: []wailsrt.FileFilter{
			{DisplayName: "Списки доменов (*.txt;*.list)", Pattern: "*.txt;*.list"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || selected == "" {
		return a.GetDashboardState(), err
	}
	raw, err := os.ReadFile(selected)
	if err != nil {
		return a.GetDashboardState(), err
	}
	base := strings.TrimSuffix(filepath.Base(selected), filepath.Ext(selected))
	if strings.TrimSpace(base) == "" {
		base = "Импорт из файла"
	}
	if strings.TrimSpace(target) == "" {
		target = "direct"
	}
	return a.UpsertDomainGroup("", base, "Импорт из "+filepath.Base(selected), target, true, string(raw))
}

func (a *NexusApp) AssignAppToPool(exePath, targetPoolID string) (DashboardState, error) {
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" || !strings.EqualFold(filepath.Ext(clean), ".exe") {
		return a.GetDashboardState(), errors.New("укажите корректный .exe путь")
	}
	a.vault.mu.Lock()
	removeAppEverywhereLocked(&a.vault.data, clean)
	tgt := strings.ToLower(strings.TrimSpace(targetPoolID))
	switch tgt {
	case "", "none":
	case "direct":
		a.vault.data.DirectApps = append(a.vault.data.DirectApps, clean)
		sort.Strings(a.vault.data.DirectApps)
	case core.TargetDPIDirect:
		zc := a.vault.data.EnsureZapretConfig()
		zc.Apps = append(zc.Apps, clean)
		sort.Strings(zc.Apps)
	default:
		found := false
		for i := range a.vault.data.Pools {
			if strings.EqualFold(a.vault.data.Pools[i].ID, tgt) {
				a.vault.data.Pools[i].Apps = append(a.vault.data.Pools[i].Apps, clean)
				sort.Strings(a.vault.data.Pools[i].Apps)
				found = true
				break
			}
		}
		if !found {
			a.vault.mu.Unlock()
			return a.GetDashboardState(), fmt.Errorf("пул %q не найден", targetPoolID)
		}
		// Keep built-in White List preset exclusions synced when user manually assigns a preset app into a VPN pool.
		for _, def := range BuiltInWhitelistAppDefs() {
			if matchesWhitelistAppDefOrHelper(def, clean) {
				idLow := strings.ToLower(strings.TrimSpace(def.ID))
				alreadyExcl := false
				for _, ex := range a.vault.data.WhitelistAppsExcluded {
					if strings.ToLower(strings.TrimSpace(ex)) == idLow {
						alreadyExcl = true
						break
					}
				}
				if !alreadyExcl {
					a.vault.data.WhitelistAppsExcluded = append(a.vault.data.WhitelistAppsExcluded, idLow)
					sort.Strings(a.vault.data.WhitelistAppsExcluded)
				}
			}
		}
	}
	a.vault.data.PendingApply = true
	err := a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.addLog(fmt.Sprintf("Приложение %s -> %s", filepath.Base(clean), targetPoolID))
	return a.GetDashboardState(), err
}

func removeAppEverywhereLocked(d *VaultData, exePath string) {
	norm := strings.ToLower(filepath.Clean(exePath))
	filter := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, item := range in {
			if strings.ToLower(filepath.Clean(item)) != norm {
				out = append(out, item)
			}
		}
		return out
	}
	d.DirectApps = filter(d.DirectApps)
	if d.Zapret != nil {
		d.Zapret.Apps = filter(d.Zapret.Apps)
	}
	for i := range d.Pools {
		d.Pools[i].Apps = filter(d.Pools[i].Apps)
	}
}

func appendUniqueAppPaths(dst []string, items []string) []string {
	seen := make(map[string]bool, len(dst))
	for _, x := range dst {
		seen[strings.ToLower(filepath.Clean(x))] = true
	}
	for _, x := range items {
		c := filepath.Clean(strings.TrimSpace(x))
		if c == "" {
			continue
		}
		k := strings.ToLower(c)
		if !seen[k] {
			seen[k] = true
			dst = append(dst, c)
		}
	}
	return dst
}

func (a *NexusApp) buildZapretPolicySection(snap VaultData) *core.ZapretPolicyConfig {
	if snap.Zapret == nil {
		return nil
	}
	cp := *snap.Zapret
	cp.InstallDir = a.zapretDir()
	cp.Apps = append([]string(nil), snap.Zapret.Apps...)
	cp.ProbeTestURLs = append([]string(nil), snap.Zapret.ProbeTestURLs...)

	// Attach dynamic path-independent desktop app rules (Discord, YouTube Music, FreeTube)
	// matching whichever built-in DPI-Direct presets are currently enabled.
	ytPresetOn, dcPresetOn := false, false
	if snap.DomainRouting != nil {
		for _, g := range snap.DomainRouting.Groups {
			if !g.Enabled || !strings.EqualFold(g.Target, core.TargetDPIDirect) {
				continue
			}
			if strings.EqualFold(g.ID, core.BuiltInDPIYouTubeGroupID) {
				ytPresetOn = true
			}
			if strings.EqualFold(g.ID, core.BuiltInDPIDiscordGroupID) {
				dcPresetOn = true
			}
		}
	}
	dpiRules := core.DefaultZapretAppRules(ytPresetOn, dcPresetOn)
	if len(dpiRules) > 0 {
		cp.AppPreset = &core.DynamicAppPresetConfig{
			Enabled: true,
			Target:  "direct",
			Rules:   dpiRules,
		}
		// Also include currently installed preset apps directly so static WFP knows them at startup.
		det := a.getDetectedZapretApps(false)
		var detectedPaths []string
		for _, r := range dpiRules {
			if p := det[r.ID]; p != "" {
				detectedPaths = append(detectedPaths, p)
			}
		}
		if len(detectedPaths) > 0 {
			cp.Apps = appendUniqueAppPaths(cp.Apps, detectedPaths)
		}
	}
	return &cp
}

func (a *NexusApp) buildPolicyAndSecrets() (*core.PoolPolicy, string, error) {
	snap := a.vault.Snapshot()
	if err := os.MkdirAll(a.dataDir, 0755); err != nil {
		return nil, "", err
	}

	zapretPol := a.buildZapretPolicySection(snap)
	useVPN := snap.IsVPNEnabled() && len(snap.Pools) > 0
	dpiEnabled := snap.Zapret != nil && snap.Zapret.Enabled

	if !useVPN {
		if !dpiEnabled {
			if len(snap.Pools) == 0 {
				return nil, "", errors.New("активация невозможна: введите VPN-ключ/подписку или включите DPI-Direct")
			}
			return nil, "", errors.New("активация невозможна: включите VPN или DPI-Direct")
		}
		if _, ok := a.readZapretMeta(); !ok {
			return nil, "", errors.New("сначала скачайте компонент Zapret (Flowseal) в разделе DPI-Direct")
		}
		pol := &core.PoolPolicy{
			DPIDirectOnly: true,
			DomainRouting: snap.DomainRouting,
			Zapret:        zapretPol,
		}
		if err := pol.Validate(); err != nil {
			return nil, "", err
		}
		return pol, "", nil
	}

	var extraPools []core.VpnPoolSpec
	var primaryTun core.TunConfig
	var primaryApps, primarySvcs, primaryIPs []string
	var primaryPort uint16
	var primaryStrict bool
	primaryDpapi := filepath.Join(a.dataDir, "pool1.dpapi")

	sysWide := snap.IsSystemWide()
	wlTarget := "direct"
	if snap.DomainRouting != nil {
		wlTarget = snap.DomainRouting.WhitelistTarget()
	}
	_, wlPresetPaths := buildWhitelistAppViews(snap, a.getDetectedWhitelistApps(false), wlTarget)
	directAppsMerged := append([]string(nil), snap.DirectApps...)
	if wlTarget == "direct" && len(wlPresetPaths) > 0 {
		directAppsMerged = appendUniqueAppPaths(directAppsMerged, wlPresetPaths)
	}

	for i, p := range snap.Pools {
		if strings.TrimSpace(p.ServerID) == "" {
			return nil, "", fmt.Errorf("выберите VPN-сервер для пула %s («%s»)", p.ID, p.DisplayName)
		}
		poolApps := append([]string(nil), p.Apps...)
		if strings.EqualFold(p.ID, wlTarget) && len(wlPresetPaths) > 0 {
			poolApps = appendUniqueAppPaths(poolApps, wlPresetPaths)
		}
		if len(poolApps) == 0 && len(p.Services) == 0 {
			allowSystemWidePrimary := i == 0 && sysWide
			allowDomainOnlyExtra := i > 0 && snap.DomainRouting != nil && snap.DomainRouting.Enabled && snap.DomainRouting.IsPoolTargeted(p.ID)
			if !allowSystemWidePrimary && !allowDomainOnlyExtra {
				return nil, "", fmt.Errorf("добавьте хотя бы одно приложение в пул %s («%s»)", p.ID, p.DisplayName)
			}
		}
		plain, cfg, err := a.vault.UnprotectServerRaw(p.ServerID)
		if err != nil {
			return nil, "", fmt.Errorf("пул %s: %w", p.ID, err)
		}
		ips, err := resolveHostIPv4(cfg.Address)
		if err != nil {
			clear(plain)
			return nil, "", fmt.Errorf("пул %s: %w", p.ID, err)
		}
		for _, ip := range ips {
			a.addSensitiveIP(ip)
		}
		blob, err := core.ProtectLocalMachine(plain)
		clear(plain)
		if err != nil {
			return nil, "", err
		}
		dpPath := filepath.Join(a.dataDir, fmt.Sprintf("%s.dpapi", strings.ToLower(p.ID)))
		if err := core.WriteSystemAdminFile(dpPath, blob); err != nil {
			return nil, "", fmt.Errorf("запись DPAPI файла пула %s: %w", p.ID, err)
		}

		tun := core.TunConfig{
			Name:        p.TunName,
			AddressCIDR: p.AddressCIDR,
			GatewayIP:   p.GatewayIP,
			DNSServers:  []string{"1.1.1.1", "8.8.8.8"},
			MTU:         1500,
			Metric:      p.Metric,
		}
		if i == 0 {
			primaryTun = tun
			primaryApps = poolApps
			primarySvcs = p.Services
			primaryIPs = ips
			primaryPort = cfg.Port
			primaryDpapi = dpPath
			primaryStrict = p.StrictVPN
		} else {
			extraPools = append(extraPools, core.VpnPoolSpec{
				ID:             p.ID,
				DisplayName:    p.DisplayName,
				Color:          p.Color,
				ProtocolHint:   cfg.Protocol,
				StrictVPN:      p.StrictVPN,
				Tun:            tun,
				Apps:           poolApps,
				Services:       p.Services,
				VlessDpapiFile: dpPath,
				VpnServerIPs:   ips,
				VpnServerPort:  cfg.Port,
			})
		}
	}

	xrayExe := a.resolveBin("xray.exe")
	sbExe := a.resolveBin("snc-singbox.exe")
	dynPreset := &core.DynamicAppPresetConfig{
		Enabled:     snap.IsWhitelistAppsEnabled(),
		Target:      wlTarget,
		ExcludedIDs: append([]string(nil), snap.WhitelistAppsExcluded...),
		CustomExes:  append([]string(nil), snap.WhitelistAppsCustom...),
		Rules:       core.DefaultRussianAppRules(),
	}
	pol := &core.PoolPolicy{
		Tun:                        primaryTun,
		SystemWideDefault:          sysWide,
		SystemWideStrictKillSwitch: snap.SystemWideStrictKillSwitch,
		Pool1StrictVPN:             primaryStrict,
		Pool1Apps:                  primaryApps,
		Pool1Services:     primarySvcs,
		Pool2Apps:         directAppsMerged,
		ExtraPools:        extraPools,
		DomainRouting:     snap.DomainRouting,
		DynamicAppPreset:  dynPreset,
		Zapret:            zapretPol,
		XrayExePath:       xrayExe,
		SingBoxExePath:    sbExe,
		VpnServerIPs:      primaryIPs,
		VpnServerPort:     primaryPort,
		BlockIPv6ForPool:  true,
	}
	if err := pol.Validate(); err != nil {
		return nil, "", err
	}
	return pol, primaryDpapi, nil
}

func (a *NexusApp) resolveBin(name string) string {
	p1 := filepath.Join(a.dataDir, name)
	if st, err := os.Stat(p1); err == nil && !st.IsDir() {
		return p1
	}
	return filepath.Join(a.binDir, name)
}

func (a *NexusApp) stageRuntimeBinaries() error {
	cleanupStaleOldFiles(a.dataDir)
	reqFiles := []string{
		"snc-service.exe", "xray.exe", "wintun.dll",
		"snc-env-guard.dll", "snc-env-guard-x64.dll", "snc-env-guard-x86.dll",
		"snc-inject-x64.exe", "snc-inject-x86.exe",
	}
	optFiles := []string{"snc-singbox.exe"}
	for _, f := range reqFiles {
		src := filepath.Join(a.binDir, f)
		dst := filepath.Join(a.dataDir, f)
		if filepath.Clean(src) == filepath.Clean(dst) {
			continue
		}
		if _, err := os.Stat(src); err == nil {
			if err := copyFileIfChanged(src, dst); err != nil {
				return err
			}
		}
	}
	for _, f := range optFiles {
		src := filepath.Join(a.binDir, f)
		dst := filepath.Join(a.dataDir, f)
		if filepath.Clean(src) != filepath.Clean(dst) {
			if _, err := os.Stat(src); err == nil {
				_ = copyFileIfChanged(src, dst)
			}
		}
	}
	_, _ = runHiddenTimeout(15*time.Second, "icacls.exe", a.dataDir, "/grant", "*S-1-5-19:(OI)(CI)RX", "/grant", "*S-1-15-2-1:(OI)(CI)RX", "/grant", "*S-1-15-2-2:(OI)(CI)RX")
	return nil
}

func (a *NexusApp) ApplyAndStart() (DashboardState, error) {
	if !a.IsElevated() {
		return a.GetDashboardState(), errors.New("для управления службой и WFP требуются права Администратора")
	}
	a.addLog("Применение политики и запуск SNCNetworkController...")
	if err := a.stageRuntimeBinaries(); err != nil {
		a.lastErr = err.Error()
		return a.GetDashboardState(), err
	}
	pol, primaryDpapi, err := a.buildPolicyAndSecrets()
	if err != nil {
		a.lastErr = err.Error()
		return a.GetDashboardState(), err
	}
	polPath := filepath.Join(a.dataDir, "policy.json")
	b, _ := json.MarshalIndent(pol, "", "  ")
	if err := os.WriteFile(polPath, b, 0600); err != nil {
		a.lastErr = err.Error()
		return a.GetDashboardState(), err
	}
	svcExe := a.resolveBin("snc-service.exe")
	valArgs := []string{"--mode=validate-config", "--policy=" + polPath}
	if primaryDpapi != "" {
		valArgs = append(valArgs, "--vless-dpapi-file="+primaryDpapi)
	}
	if out, err := runHiddenTimeout(25*time.Second, svcExe, valArgs...); err != nil {
		msg := sanitizeLogMessage(out, a.sensIPs)
		a.lastErr = "ошибка валидации конфигурации: " + msg
		a.addLog(a.lastErr)
		return a.GetDashboardState(), errors.New(a.lastErr)
	}

	if exists, _ := queryWinService(sncServiceName); exists {
		_, _ = runHiddenTimeout(25*time.Second, svcExe, "--mode=uninstall")
		if !waitForServiceRemoved(sncServiceName, 4*time.Second) {
			if killedSvc := terminateManagedServiceProcesses(a.dataDir, a.binDir); killedSvc > 0 {
				a.addLog(fmt.Sprintf("Завершён зависший процесс snc-service.exe (%d)", killedSvc))
			}
			_, _ = runHiddenTimeout(15*time.Second, svcExe, "--mode=uninstall")
			_ = waitForServiceRemoved(sncServiceName, 5*time.Second)
		}
	}
	instArgs := []string{"--mode=install", "--policy=" + polPath}
	if primaryDpapi != "" {
		instArgs = append(instArgs, "--vless-dpapi-file="+primaryDpapi)
	}
	if out, err := runHiddenTimeout(15*time.Second, svcExe, instArgs...); err != nil {
		msg := sanitizeLogMessage(out, a.sensIPs)
		a.lastErr = msg
		return a.GetDashboardState(), fmt.Errorf("install службы: %s", msg)
	}
	if err := startWinServiceWait(sncServiceName, 15*time.Second); err != nil {
		msg := err.Error()
		if detail := readLastServiceStopError(filepath.Join(a.dataDir, "snc-service.log")); detail != "" {
			cleanDetail := sanitizeLogMessage(detail, a.sensIPs)
			msg = fmt.Sprintf("%s: %s", msg, cleanDetail)
		}
		a.lastErr = msg
		a.addLog("Ошибка запуска службы: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	a.vault.mu.Lock()
	a.vault.data.PendingApply = false
	_ = a.vault.saveLocked()
	a.vault.mu.Unlock()
	a.lastErr = ""
	if pol.IsDPIDirectOnly() {
		a.addLog("Служба SNCNetworkController запущена в режиме «Только DPI-Direct» (без VPN и без WFP-барьеров)")
	} else if pol.HasZapretActive() {
		a.addLog("Служба SNCNetworkController запущена: VPN-пулы + DPI-Direct (Zapret) активны")
	} else {
		a.addLog("Служба SNCNetworkController запущена, пулы и WFP-барьеры активны")
	}
	if stale := a.refreshStaleShieldProcessesCache(); len(stale) > 0 {
		a.addLog("Внимание: обнаружены процессы со старой версией модуля snc-env-guard (" + strings.Join(stale, ", ") + ") — полностью закройте и заново откройте их для обновления изоляции")
	}
	return a.GetDashboardState(), nil
}

func (a *NexusApp) TogglePool(poolID string, start bool) (DashboardState, error) {
	cmdName := "stop-pool"
	if start {
		cmdName = "start-pool"
	}
	resp, err := ipc.SendControlCommand(ipc.ControlRequest{Cmd: cmdName, PoolID: poolID}, 15*time.Second)
	if err != nil {
		return a.GetDashboardState(), err
	}
	if !resp.OK {
		return a.GetDashboardState(), errors.New(resp.Error)
	}
	a.addLog(fmt.Sprintf("Команда %s(%s): OK", cmdName, poolID))
	return a.GetDashboardState(), nil
}

func (a *NexusApp) StopAll() (DashboardState, error) {
	if _, run := queryWinService(sncServiceName); run {
		_, _ = runHiddenTimeout(15*time.Second, "sc.exe", "stop", sncServiceName)
	}
	a.addLog("Служба SNCNetworkController остановлена (WFP fail-closed сохраняется до снятия барьеров)")
	return a.GetDashboardState(), nil
}

func (a *NexusApp) UninstallAndClearWFP() (DashboardState, error) {
	return a.DeactivateClient()
}

// DeactivateClient stops and removes the SNCNetworkController service, closes managed transport
// workers (xray.exe / snc-singbox.exe) so Wintun TUN adapters tear down cleanly, clears all
// SNC BOOTTIME/PERSISTENT WFP filters, and verifies standard Windows network readiness.
func (a *NexusApp) DeactivateClient() (DashboardState, error) {
	if !a.IsElevated() {
		return a.GetDashboardState(), errors.New("для деактивации службы и снятия WFP-фильтров требуются права Администратора")
	}

	svcExe := a.resolveBin("snc-service.exe")
	if _, err := os.Stat(svcExe); err == nil {
		out, _ := runHiddenTimeout(25*time.Second, svcExe, "--mode=uninstall", "--remove-barrier")
		if clean := strings.TrimSpace(sanitizeLogMessage(out, a.sensIPs)); clean != "" {
			a.addLog("Удаление службы и барьеров: " + clean)
		}
	}

	killed := terminateManagedTransportWorkers(a.dataDir, a.binDir)
	_, _ = runHiddenTimeout(5*time.Second, "taskkill.exe", "/F", "/IM", "winws.exe")
	_, _ = runHiddenTimeout(5*time.Second, "taskkill.exe", "/F", "/IM", "winws2.exe")
	_, _ = runHiddenTimeout(5*time.Second, "sc.exe", "stop", "WinDivert")
	_, _ = runHiddenTimeout(5*time.Second, "sc.exe", "delete", "WinDivert")

	mgr := wfp.NewManager()
	_ = mgr.ClearAll()

	deadline := time.Now().Add(3 * time.Second)
	svcExists, svcRunning := queryWinService(sncServiceName)
	for (svcExists || svcRunning) && time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		svcExists, svcRunning = queryWinService(sncServiceName)
	}
	if svcExists || svcRunning {
		if killedSvc := terminateManagedServiceProcesses(a.dataDir, a.binDir); killedSvc > 0 {
			a.addLog(fmt.Sprintf("Принудительно завершён зависший snc-service.exe (%d)", killedSvc))
		}
		if _, err := os.Stat(svcExe); err == nil {
			_, _ = runHiddenTimeout(10*time.Second, svcExe, "--mode=uninstall", "--remove-barrier")
			_ = mgr.ClearAll()
		}
		_ = waitForServiceRemoved(sncServiceName, 4*time.Second)
		svcExists, svcRunning = queryWinService(sncServiceName)
	}

	st, verifyErr := mgr.VerifyBarriers()
	if verifyErr != nil {
		a.lastErr = verifyErr.Error()
		a.addLog("Ошибка проверки WFP после деактивации: " + a.lastErr)
		return a.GetDashboardState(), verifyErr
	}
	if svcExists || svcRunning || st.TotalSNCFilters > 0 || st.ProviderPresent || st.SubLayerPresent {
		msg := fmt.Sprintf(
			"неполная деактивация: service_exists=%v service_running=%v wfp_filters=%d provider=%v sublayer=%v",
			svcExists, svcRunning, st.TotalSNCFilters, st.ProviderPresent, st.SubLayerPresent,
		)
		a.lastErr = msg
		a.addLog("Внимание: " + msg)
		return a.GetDashboardState(), errors.New(msg)
	}

	a.vault.mu.Lock()
	a.vault.data.PendingApply = false
	_ = a.vault.saveLocked()
	a.vault.mu.Unlock()

	a.lastErr = ""
	a.invalidateStaleShieldCache()
	a.addLog(fmt.Sprintf("Клиент деактивирован: служба удалена, WFP-фильтры=0, остановлено воркеров=%d. Штатная сеть и перезапуск Windows восстановлены (vault.json сохранён).", killed))
	return a.GetDashboardState(), nil
}

func isManagedExeInDirs(exePath string, allowedNames []string, allowedDirs ...string) bool {
	cleaned := strings.TrimSpace(exePath)
	if cleaned == "" {
		return false
	}
	cleaned = filepath.Clean(cleaned)
	base := strings.ToLower(filepath.Base(cleaned))
	matchedName := false
	for _, n := range allowedNames {
		if base == strings.ToLower(strings.TrimSpace(n)) {
			matchedName = true
			break
		}
	}
	if !matchedName {
		return false
	}
	dir := strings.ToLower(filepath.Dir(cleaned))
	for _, allowed := range allowedDirs {
		t := strings.TrimSpace(allowed)
		if t == "" {
			continue
		}
		if strings.ToLower(filepath.Clean(t)) == dir {
			return true
		}
	}
	return false
}

func terminateManagedExesInDirs(allowedNames []string, allowedDirs ...string) int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return 0
	}
	selfPID := uint32(os.Getpid())
	var killed int
	for {
		pid := pe.ProcessID
		if pid > 4 && pid != selfPID {
			if exePath, ok := queryExePath(pid); ok && isManagedExeInDirs(exePath, allowedNames, allowedDirs...) {
				if h, oErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); oErr == nil {
					if windows.TerminateProcess(h, 1) == nil {
						killed++
					}
					_ = windows.CloseHandle(h)
				}
			}
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
	return killed
}

func isManagedTransportExe(exePath string, allowedDirs ...string) bool {
	return isManagedExeInDirs(exePath, []string{"xray.exe", "snc-singbox.exe"}, allowedDirs...)
}

func terminateManagedTransportWorkers(allowedDirs ...string) int {
	return terminateManagedExesInDirs([]string{"xray.exe", "snc-singbox.exe"}, allowedDirs...)
}

func isManagedServiceExe(exePath string, allowedDirs ...string) bool {
	return isManagedExeInDirs(exePath, []string{"snc-service.exe"}, allowedDirs...)
}

func terminateManagedServiceProcesses(allowedDirs ...string) int {
	return terminateManagedExesInDirs([]string{"snc-service.exe"}, allowedDirs...)
}

func waitForServiceRemoved(name string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		exists, running := queryWinService(name)
		if !exists && !running {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (a *NexusApp) GetSanitizedLogs() string {
	a.logMu.Lock()
	lines := append([]string(nil), a.logs...)
	sens := append([]string(nil), a.sensIPs...)
	a.logMu.Unlock()
	if raw, err := os.ReadFile(filepath.Join(a.dataDir, "snc-service.log")); err == nil {
		s := sanitizeLogMessage(string(raw), sens)
		if len(s) > 4000 {
			s = s[len(s)-4000:]
		}
		lines = append(lines, "--- snc-service.log ---", s)
	}
	return strings.Join(lines, "\n")
}

func (a *NexusApp) ExportLogsZip() (string, error) {
	if a.ctx == nil {
		return "", errors.New("GUI контекст не инициализирован")
	}
	dest, err := wailsrt.SaveFileDialog(a.ctx, wailsrt.SaveDialogOptions{
		Title:           "Сохранить журнал диагностики (без секретов)",
		DefaultFilename: fmt.Sprintf("Z-Open-Logs-%s.zip", time.Now().Format("20060102-150405")),
		Filters:         []wailsrt.FileFilter{{DisplayName: "ZIP Archives (*.zip)", Pattern: "*.zip"}},
	})
	if err != nil || dest == "" {
		return "", err
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.Create("diagnostics.txt")
	if err == nil {
		_, _ = io.WriteString(w, a.GetSanitizedLogs())
	}
	_ = zw.Close()
	return dest, nil
}

// RunSelfCheck runs offline automated checks inside the VM without touching host networks.
func (a *NexusApp) RunSelfCheck() (SelfCheckResult, error) {
	res := SelfCheckResult{
		Elevated: a.IsElevated(),
		Engines:  a.checkEngines(),
	}
	// 1. Validate parsing & config generation across protocols
	sample := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=example.com#n1\n" +
		"hy2://pw123@203.0.113.11:443?sni=example.com#n2\n" +
		"awg://PRIVKEY123@203.0.113.12:51820?public_key=PUBKEY456&Jc=5&Jmin=10&Jmax=50&S1=15&H1=100-200#n3"
	imp, err := a.vault.ImportText(sample, "")
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	res.ImportCount = imp.Added + imp.Updated
	res.ProtocolsTested = 3

	// 2. Discover running & installed apps
	running := ListRunningApps()
	installed := ListInstalledApps()
	res.RunningAppsCount = len(running)
	res.InstalledCount = len(installed)
	for _, appItem := range installed {
		if strings.EqualFold(filepath.Base(appItem.ExePath), "msedge.exe") {
			res.EdgeFound = true
			break
		}
	}

	// 3. Create Pool 1 + Pool 2 + assign app cleanly
	snap := a.vault.Snapshot()
	if len(snap.Pools) == 0 && len(snap.Servers) >= 1 {
		_, _ = a.CreatePool("Основной VPN-пул", "cyan", snap.Servers[0].ID, nil)
		snap = a.vault.Snapshot()
	}
	if len(snap.Pools) < 2 && len(snap.Servers) >= 2 {
		_, _ = a.CreatePool("Изолированный SingBox", "violet", snap.Servers[1].ID, []string{`C:\Windows\notepad.exe`})
	}
	if len(snap.Servers) >= 1 {
		_, _ = a.UpdatePool("pool1", "", "", snap.Servers[0].ID)
	}
	_, _ = a.AssignAppToPool(`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "pool1")
	res.PoolsCreated = len(a.vault.Snapshot().Pools)

	// 4. Read-only WFP status check
	res.WFP, _ = wfp.NewManager().VerifyBarriers()
	res.OK = res.ImportCount > 0 && res.PoolsCreated >= 2 && res.InstalledCount > 0
	return res, nil
}

var uriRedactor = regexp.MustCompile(`(?i)(vless|vmess|trojan|ss|hy2|hysteria2|tuic|wg|wireguard|awg|socks5?|https?)://[^\s"'<>]+`)

func sanitizeLogMessage(text string, ips []string) string {
	out := uriRedactor.ReplaceAllString(text, `$1://[redacted]`)
	for _, ip := range ips {
		t := strings.TrimSpace(ip)
		if t != "" && t != "127.0.0.1" {
			out = strings.ReplaceAll(out, t, "[redacted-ip]")
		}
	}
	return out
}

func resolveHostIPv4(host string) ([]string, error) {
	t := strings.TrimSpace(host)
	if ip := net.ParseIP(t); ip != nil && ip.To4() != nil {
		return []string{ip.To4().String()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, t)
	if err != nil {
		return nil, fmt.Errorf("DNS разрешение сервера: %w", err)
	}
	var out []string
	seen := make(map[string]bool)
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("IPv4 адрес сервера не найден")
	}
	return out, nil
}

func readClipboardText() (string, error) {
	var opened bool
	for i := 0; i < 5; i++ {
		r1, _, _ := procOpenClipboard.Call(0)
		if r1 != 0 {
			opened = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !opened {
		return "", errors.New("не удалось открыть буфер обмена")
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(13)
	if h == 0 {
		return "", errors.New("буфер обмена не содержит текст")
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return "", errors.New("ошибка блокировки буфера")
	}
	sz, _, _ := procGlobalSize.Call(h)
	if sz < 2 {
		_, _, _ = procGlobalUnlock.Call(h)
		return "", errors.New("буфер обмена пуст")
	}
	if sz > 512*1024 {
		sz = 512 * 1024
	}
	buf := make([]uint16, sz/2)
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	_, _, _ = procGlobalUnlock.Call(h)
	return strings.TrimSpace(windows.UTF16ToString(buf)), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readClientPESizeOfImage(path string) (uint32, bool) {
	if strings.TrimSpace(path) == "" {
		return 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()

	var dos [64]byte
	if _, err := f.ReadAt(dos[:], 0); err != nil {
		return 0, false
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return 0, false
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[0x3C:0x40]))
	if peOff <= 0 || peOff > 1024*1024 {
		return 0, false
	}
	var hdr [24 + 64]byte
	if _, err := f.ReadAt(hdr[:], peOff); err != nil {
		return 0, false
	}
	if hdr[0] != 'P' || hdr[1] != 'E' || hdr[2] != 0 || hdr[3] != 0 {
		return 0, false
	}
	optMagic := binary.LittleEndian.Uint16(hdr[24:26])
	if optMagic != 0x10B && optMagic != 0x20B {
		return 0, false
	}
	soi := binary.LittleEndian.Uint32(hdr[24+56 : 24+60])
	if soi == 0 {
		return 0, false
	}
	return soi, true
}

func (a *NexusApp) expectedShieldSizeOfImage(isX86 bool) (uint32, bool) {
	names := []string{"snc-env-guard-x64.dll", "snc-env-guard.dll"}
	if isX86 {
		names = []string{"snc-env-guard-x86.dll"}
	}
	for _, dir := range []string{a.dataDir, a.binDir} {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		for _, n := range names {
			if soi, ok := readClientPESizeOfImage(filepath.Join(dir, n)); ok {
				return soi, true
			}
		}
	}
	return 0, false
}

func (a *NexusApp) invalidateStaleShieldCache() {
	a.staleMu.Lock()
	a.staleAppsChecked = time.Time{}
	a.staleAppsCache = nil
	a.staleMu.Unlock()
}

func (a *NexusApp) refreshStaleShieldProcessesCache() []string {
	list := a.detectStaleShieldProcesses()
	a.staleMu.Lock()
	a.staleAppsCache = append([]string(nil), list...)
	a.staleAppsChecked = time.Now()
	a.staleMu.Unlock()
	return list
}

func (a *NexusApp) detectStaleShieldProcessesCached() []string {
	if testing.Testing() {
		return nil
	}
	a.staleMu.Lock()
	fresh := !a.staleAppsChecked.IsZero() && time.Since(a.staleAppsChecked) < 30*time.Second
	cached := append([]string(nil), a.staleAppsCache...)
	a.staleMu.Unlock()
	if fresh {
		return cached
	}
	return a.refreshStaleShieldProcessesCache()
}

// detectStaleShieldProcesses scans running processes in read-only mode for any mapped
// snc-env-guard*.dll loaded from an .old. path or whose SizeOfImage mismatches disk.
func (a *NexusApp) detectStaleShieldProcesses() []string {
	soi64, has64 := a.expectedShieldSizeOfImage(false)
	soi86, has86 := a.expectedShieldSizeOfImage(true)
	if !has64 && !has86 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if windows.Process32First(snap, &pe) != nil {
		return nil
	}
	selfPID := uint32(os.Getpid())
	seen := make(map[string]bool)
	var out []string
	for {
		pid := pe.ProcessID
		if pid > 4 && pid != selfPID {
			mSnap, mErr := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
			if mErr == nil {
				var me windows.ModuleEntry32
				me.Size = uint32(unsafe.Sizeof(me))
				if windows.Module32First(mSnap, &me) == nil {
					for {
						mod := strings.ToLower(windows.UTF16ToString(me.Module[:]))
						if strings.HasPrefix(mod, "snc-env-guard") {
							exePath := strings.ToLower(windows.UTF16ToString(me.ExePath[:]))
							stale := strings.Contains(exePath, ".old.")
							if !stale {
								if strings.Contains(mod, "x86") {
									if has86 && me.ModBaseSize != soi86 {
										stale = true
									}
								} else if has64 && me.ModBaseSize != soi64 {
									stale = true
								}
							}
							if stale {
								procName := windows.UTF16ToString(pe.ExeFile[:])
								k := strings.ToLower(procName)
								if procName != "" && !seen[k] {
									seen[k] = true
									out = append(out, procName)
								}
							}
							break
						}
						if windows.Module32Next(mSnap, &me) != nil {
							break
						}
					}
				}
				_ = windows.CloseHandle(mSnap)
			}
		}
		if windows.Process32Next(snap, &pe) != nil {
			break
		}
	}
	sort.Strings(out)
	return out
}

func cleanupStaleOldFiles(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.Contains(name, ".old.") || strings.Contains(name, ".tmp.") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func scheduleDeleteOnReboot(path string) {
	if p, err := windows.UTF16PtrFromString(path); err == nil {
		_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
}

func copyFileIfChanged(src, dst string) error {
	sInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if dInfo, dErr := os.Stat(dst); dErr == nil && dInfo.Size() == sInfo.Size() {
		if dInfo.ModTime().Equal(sInfo.ModTime()) {
			return nil
		}
		if sh, err1 := fileSHA256(src); err1 == nil {
			if dh, err2 := fileSHA256(dst); err2 == nil && sh == dh {
				// Identical payload (e.g. locked DLL after setup reinstall): skip write completely.
				return nil
			}
		}
	}

	writeToPath := func(targetPath string) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		_, cErr := io.Copy(out, in)
		clErr := out.Close()
		if cErr != nil {
			return cErr
		}
		return clErr
	}

	directErr := writeToPath(dst)
	if directErr == nil {
		_ = os.Chtimes(dst, sInfo.ModTime(), sInfo.ModTime())
		return nil
	}

	// If dst is mapped/locked by another running process (e.g., snc-env-guard*.dll),
	// stage into a temp file and hot-swap by renaming the locked file aside.
	if _, statErr := os.Stat(dst); statErr != nil {
		return directErr
	}
	stamp := time.Now().UnixNano()
	tmpPath := fmt.Sprintf("%s.tmp.%d.%d", dst, os.Getpid(), stamp)
	if err := writeToPath(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return directErr
	}
	oldPath := fmt.Sprintf("%s.old.%d", dst, stamp)
	if err := os.Rename(dst, oldPath); err != nil {
		_ = os.Remove(tmpPath)
		return directErr
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Rename(oldPath, dst)
		_ = os.Remove(tmpPath)
		return err
	}
	scheduleDeleteOnReboot(oldPath)
	_ = os.Chtimes(dst, sInfo.ModTime(), sInfo.ModTime())
	return nil
}

func runHiddenTimeout(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func queryWinService(name string) (exists bool, running bool) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(scm)
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, false
	}
	hSvc, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(hSvc)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &st); err != nil {
		return true, false
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING
}

func readLastServiceStopError(logPath string) string {
	raw, err := os.ReadFile(logPath)
	if err != nil || len(raw) == 0 {
		return ""
	}
	if len(raw) > 32*1024 {
		raw = raw[len(raw)-32*1024:]
	}
	const marker = "controller stopped with error:"
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(lines[i])
		if idx := strings.Index(ln, marker); idx >= 0 {
			return strings.TrimSpace(ln[idx+len(marker):])
		}
	}
	return ""
}

func startWinServiceWait(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	startedAt := time.Now()
	dl := startedAt.Add(timeout)
	for time.Now().Before(dl) {
		if st, qErr := s.Query(); qErr == nil {
			if st.State == svc.Running {
				return nil
			}
			if st.State == svc.Stopped && time.Since(startedAt) >= 600*time.Millisecond {
				if st.Win32ExitCode != 0 {
					return fmt.Errorf("служба %s завершилась при запуске (code=%d)", name, st.Win32ExitCode)
				}
				return fmt.Errorf("служба %s остановилась сразу после запуска", name)
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("служба %s не перешла в Running", name)
}
